package generator

import (
	"bytes"
	"fmt"
	"math"
	"math/rand"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"text/template"
	"time"

	"cctp/pkg/model"
)

// GenerateFuzzTests generates fuzz tests for the specified methods
func GenerateFuzzTests(outputDir string, methodInfos map[string]model.MethodInfo, paths map[string][]model.SSAPath, meta *model.SourceMeta) error {
	tmplPath := "pkg/generator/templates/fuzz_template.go.tmpl"
	tmpl, err := template.ParseFiles(tmplPath)
	if err != nil {
		return fmt.Errorf("failed to parse template: %w", err)
	}
	for funcName, method := range methodInfos {
		if method.Receiver == "" {
			continue // skip functions without receivers
		}

		// construct FuzzTemplateData for template rendering
		data, err := buildFuzzTemplateData(meta.ModuleName, meta.PackageName, funcName, method, paths[funcName])
		if err != nil {
			return fmt.Errorf("failed to build template data for %s: %w", funcName, err)
		}

		if data == nil {
			continue
		}

		// write to output file
		outputFile := filepath.Join(outputDir, fmt.Sprintf("fuzz_%s_%s_test.go", method.Receiver, funcName))
		var buf bytes.Buffer
		if err := tmpl.Execute(&buf, data); err != nil {
			return fmt.Errorf("failed to execute template for %s: %w", funcName, err)
		}

		if err := os.WriteFile(outputFile, buf.Bytes(), 0644); err != nil {
			return fmt.Errorf("failed to write fuzz test file %s: %w", outputFile, err)
		}
	}
	return nil
}

// buildFuzzTemplateData constructs the object used in template rendering
func buildFuzzTemplateData(
	modulePath string,
	pkgName string,
	funcName string,
	method model.MethodInfo,
	paths []model.SSAPath,
) (*model.FuzzTemplateData, error) {
	// extract input parameter types and names from AST results
	var inputParamTypes []string
	var inputParamNames []string
	for _, param := range method.Params {
		if strings.Contains(param.Type, "contractapi.TransactionContextInterface") {
			continue
		}
		inputParamTypes = append(inputParamTypes, param.Type)
		inputParamNames = append(inputParamNames, param.Name)
	}

	if len(inputParamTypes) == 0 {
		return nil, nil
	}

	// generate seed argument combinations
	seedArgsList := generateSeedArgCombos(inputParamTypes)
	var fuzzParams []string
	for i, name := range inputParamNames {
		fuzzParams = append(fuzzParams, fmt.Sprintf("%s %s", name, inputParamTypes[i]))
	}
	data := &model.FuzzTemplateData{
		ModulePath:             modulePath,
		PackageName:            pkgName,
		StructName:             method.Receiver,
		FuncName:               funcName,
		ParamList:              strings.Join(fuzzParams, ", "),
		SeedArgs:               seedArgsList,
		StubMockWithAssertions: []model.StubMockWithAssertion{},
	}

	// generate stub calls and assertions
	for _, path := range paths {
		if len(path.Calls) == 0 {
			continue
		}
		stubs := buildStubMockWithAssertion(path)
		for i := range stubs {
			stubs[i].CallLine = buildContractCallLine(funcName, inputParamNames, method.ReturnTypes)
		}
		data.StubMockWithAssertions = append(data.StubMockWithAssertions, stubs...)

	}

	return data, nil
}

// generateSeedArgCombos generates a list of seed argument combinations for fuzz testing
func generateSeedArgCombos(paramTypes []string) []string {
	longStr := strings.Repeat("x", 32)
	bigInt := math.MaxInt64
	smallInt := math.MinInt64

	// predefined seed pools for supported types
	seeds := map[string][]string{
		"string": {
			`""`,                       // empty string
			`"a"`,                      // minimal non-empty
			`"abc"`,                    // short normal
			`"123"`,                    // numeric as string
			`"_"`,                      // special char
			`" abc def"`,               // contains space
			`"abc_def-123?@"`,          // mixed char types
			`"ŴÃ"`,                     // non-ASCII unicode
			fmt.Sprintf("%q", longStr), // long string (boundary for length limits)
		},
		"int": {
			`0`,                         // neutral
			`1`,                         // small positive
			`42`,                        // arbitrary positive
			`-1`,                        // small negative
			`999999`,                    // large positive
			`-999999`,                   // large negative
			fmt.Sprintf("%d", bigInt),   // large enough for int64
			fmt.Sprintf("%d", smallInt), // small enough for int64

		},
		"bool": {
			`true`,
			`false`,
		},
	}

	const maxCombos = 5
	rand.New(rand.NewSource(time.Now().UnixNano()))

	// build candidate pool for each parameter type
	candidates := [][]string{}
	for _, t := range paramTypes {
		t = strings.ToLower(t)
		if val, ok := seeds[t]; ok {
			candidates = append(candidates, val)
		} else {
			candidates = append(candidates, []string{"nil"})
		}
	}

	results := make([]string, 0, maxCombos)
	seen := make(map[string]struct{})

	// randomly pick unique combinations until maxCombos reached
	for len(results) < maxCombos {
		current := make([]string, len(candidates))
		for i, opts := range candidates {
			current[i] = opts[rand.Intn(len(opts))]
		}
		comb := strings.Join(current, ", ")
		if _, exists := seen[comb]; !exists {
			results = append(results, comb)
			seen[comb] = struct{}{}
		}
	}

	return results
}

// skipStdlibErrorPath check if a path should be skipped
func skipStdlibErrorPath(path model.SSAPath) bool {
	// Skip if the path's return value is from stdlib json (un)marshal call, which means an error is returned
	v := strings.ToLower(path.ReturnValue.Value)
	if v == "" {
		return false
	}
	return strings.Contains(v, "call marshal") || strings.Contains(v, "call unmarshal")
}

// groupDepends groups SSA conditions by key (Function + StubMethod)
func groupDepends(conds []model.SSACondition) []model.DepGroup {
	gmap := make(map[model.DepKey]*model.DepGroup)
	order := make([]model.DepKey, 0, len(conds))

	for i, c := range conds {
		if c.DependsOn == nil || c.DependsOn.StubMethod == "" {
			continue
		}
		k := model.DepKey{Function: c.DependsOn.Function, StubMethod: c.DependsOn.StubMethod}
		if k.Function == "" && k.StubMethod == "" {
			continue
		}
		if _, ok := gmap[k]; !ok {
			gmap[k] = &model.DepGroup{Key: k, FirstSeen: i}
			order = append(order, k)
		}
		g := gmap[k]
		g.Conds = append(g.Conds, c)
		if i < g.FirstSeen {
			g.FirstSeen = i
		}
	}

	out := make([]model.DepGroup, 0, len(order))
	for _, k := range order {
		out = append(out, *gmap[k])
	}
	sort.SliceStable(out, func(i, j int) bool { return out[i].FirstSeen < out[j].FirstSeen })
	return out
}

// buildStubMockWithAssertion creates a StubMockWithAssertion for a given SSAPath
func buildStubMockWithAssertion(path model.SSAPath) []model.StubMockWithAssertion {
	// skip paths that produce stdlib (un)marshal errors
	if skipStdlibErrorPath(path) {
		return nil
	}

	// Group conditions by dependency key (Function + StubMethod) to avoid duplicate mocks
	groups := groupDepends(path.Conditions)
	var setupLines []string
	var mockLines []string
	buckets := map[string][]model.DepGroup{}

	for _, group := range groups {
		buckets[group.Key.StubMethod] = append(buckets[group.Key.StubMethod], group)
	}
	// track unique lines to avoid duplicates in setup/mock
	uniq := map[string]bool{}
	push := func(s *[]string, line string) {
		if line == "" {
			return
		}
		key := line
		if !uniq[key] {
			*s = append(*s, line)
			uniq[key] = true
		}
	}
	pushSetup := func(s string) { push(&setupLines, s) }
	pushMock := func(s string) { push(&mockLines, s) }

	// for each stub method bucket, generate one mock decision from the first group
	for _, arr := range buckets {
		if len(arr) == 0 {
			continue
		}
		setup, mock := generateMockFromGroup(arr[0])
		pushSetup(setup)
		pushMock(mock)
	}

	assertion := generateAssertion(path.ReturnValue, path.Conditions)

	return []model.StubMockWithAssertion{{
		Setup:     strings.Join(setupLines, "\n"),
		StubMock:  strings.Join(mockLines, "\n		"),
		Assertion: assertion,
	}}
}

// generateMockFromGroup dispatches to the appropriate mock generator
func generateMockFromGroup(group model.DepGroup) (setup, mockLine string) {
	switch group.Key.StubMethod {
	case "GetState":
		return mockGetStateFromGroup(group)
	case "PutState":
		return mockPutStateFromGroup(group)
	default:
		// Fallback for unsupported stub methods
		return "", fmt.Sprintf("This method %s is not supported currently", group.Key.StubMethod)
	}
}

// mockPutStateFromGroup generates mock setup and return lines for PutState based on SSA path conditions.
func mockPutStateFromGroup(group model.DepGroup) (setup, mockLine string) {
	hasErr := false
	for _, cond := range group.Conds {
		s := cond.CondSSA
		if strings.Contains(s, " != nil:error") {
			hasErr = true
		} else {
			hasErr = false
		}
	}
	if hasErr {
		return "", `mockStub.PutStateReturns(fmt.Errorf("mock error"))`
	}
	return "", ""
}

// mockGetStateFromGroup generates mock setup and return lines for GetState based on SSA path conditions.
func mockGetStateFromGroup(group model.DepGroup) (setup, mockLine string) {
	hasErr := false
	exists := true

	// Analyze all conditions in the group to determine error state and asset existence
	for _, cond := range group.Conds {
		s := cond.CondSSA
		if strings.Contains(s, " != nil:error") {
			hasErr = true
		}
		if strings.Contains(s, " == nil:error") {
			hasErr = false
		}
		if strings.Contains(s, "extract t0 #0") || strings.Contains(s, "!= nil:[]byte") {
			exists = true
		}
		if strings.Contains(s, "!(extract") || strings.Contains(s, "== nil:[]byte") {
			exists = false
		}
	}

	if hasErr {
		return "", `mockStub.GetStateReturns(nil, fmt.Errorf("mock error"))`
	}
	if !hasErr && !exists {
		return "", `mockStub.GetStateReturns(nil, nil)`
	}
	if !hasErr {
		setup = `asset := &chaincode.Asset{ID: id}
		bytes, err := json.Marshal(asset)
		require.NoError(t, err)`
		return setup, `mockStub.GetStateReturns(bytes, nil)`
	}
	if exists {
		setup = `asset := &chaincode.Asset{ID: id}
		bytes, err := json.Marshal(asset)
		require.NoError(t, err)`
		return setup, `mockStub.GetStateReturns(bytes, nil)`
	}
	if !exists {
		return "", `mockStub.GetStateReturns(nil, nil)`
	}
	return "", `mockStub.GetStateReturns(nil, nil)`
}

// generateAssertion generates the appropriate require.* assertion statement based on the return value pattern and its condition dependencies.
func generateAssertion(value model.SSAReturnValue, cond []model.SSACondition) string {
	switch {
	case strings.Contains(value.Value, "Errorf"):
		errorRegex := extractErrorRegex(value.Value)
		return fmt.Sprintf(`require.Regexp(t, %q, err.Error())`, errorRegex)
	case strings.Contains(value.Value, "extract call"):
		return `require.ErrorContains(t, err, "mock error")`
	case strings.Contains(value.Value, "call method"):
		funcName := strings.Split(value.Value, "call method")[1]
		for _, c := range cond {
			if strings.TrimSpace(funcName) == c.DependsOn.Function {
				return `require.ErrorContains(t, err, "mock error")`
			}
		}
		return `require.NoError(t, err)`
	default:
		return `require.NoError(t, err)`
	}
}

// buildContractCallLine builds string for invoking a contract method
func buildContractCallLine(funcName string, inputArgs []string, returnTypes []string) string {
	callArgs := strings.Join(inputArgs, ", ")
	switch len(returnTypes) {
	case 2:
		return fmt.Sprintf("_, err = contract.%s(mockCtx, %s)", funcName, callArgs)
	case 1:
		return fmt.Sprintf("err = contract.%s(mockCtx, %s)", funcName, callArgs)
	default:
		return fmt.Sprintf("err = contract.%s(mockCtx, %s)", funcName, callArgs)
	}
}

// extractErrorRegex converts a fmt.Errorf format string into a case-insensitive regex that matches any interpolated values.
func extractErrorRegex(s string) string {
	re := regexp.MustCompile(`(?m)Errorf\("([^"]+)"`)
	matches := re.FindStringSubmatch(s)
	if len(matches) < 2 {
		return `(?i).*error.*` // fallback
	}
	raw := matches[1]
	// replace all format verbs (%s, %d, etc.) with a placeholder
	formatRe := regexp.MustCompile(`%[vdsqtxX]`)
	placeholder := "__FORMAT__"
	placeholdered := formatRe.ReplaceAllString(raw, placeholder)

	// escape regex meta characters except for placeholder
	quoted := regexp.QuoteMeta(placeholdered)
	// restore placeholder to a regex wildcard (matches any argument)
	final := strings.ReplaceAll(quoted, placeholder, ".*")
	final = regexp.MustCompile(`\\ `).ReplaceAllString(final, `\s+`) // allow flexible spacing (" " → \s+)
	// add case-insensitive matching and allow any prefix/suffix
	return fmt.Sprintf(`(?i).*%s.*`, final)
}
