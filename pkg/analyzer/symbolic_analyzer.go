package analyzer

import (
	"cctp/pkg/model"
	"fmt"
	"go/token"
	"go/types"
	"log"
	"path/filepath"
	"strings"

	"golang.org/x/tools/go/packages"
	"golang.org/x/tools/go/ssa"
	"golang.org/x/tools/go/types/typeutil"
)

// SSAContract performs SSA analysis on the contract methods.
func SSAContract(meta *model.SourceMeta, methodInfos map[string]model.MethodInfo) (map[string][]model.SSAPath, error) {
	prog, ssaPkg, pkg, err := buildSSAProgram(filepath.Dir(meta.GoFiles[0]))
	if err != nil {
		return nil, err
	}
	funcMap, err := collectContractMethods(prog, []*ssa.Package{ssaPkg}, pkg.PkgPath, methodInfos)
	if err != nil {
		return nil, err
	}
	return analyzeMethods(funcMap, methodInfos, meta.StubMethods), nil
}

// buildSSAProgram builds an SSA program from the given directory.
func buildSSAProgram(dir string) (*ssa.Program, *ssa.Package, *packages.Package, error) {
	cfg := &packages.Config{
		Mode: packages.NeedName |
			packages.NeedTypes |
			packages.NeedTypesInfo |
			packages.NeedSyntax |
			packages.NeedImports |
			packages.NeedDeps | // get dependencies
			packages.NeedFiles |
			packages.NeedCompiledGoFiles,
		Dir:  dir,
		Fset: token.NewFileSet(),
	}
	pkgs, err := packages.Load(cfg, ".")
	if err != nil {
		return nil, nil, nil, fmt.Errorf("package load failed: %w", err)
	}
	if len(pkgs) == 0 {
		return nil, nil, nil, fmt.Errorf("no package found in %s", dir)
	}
	if packages.PrintErrors(pkgs) > 0 {
		return nil, nil, nil, fmt.Errorf("package has errors")
	}

	target := pkgs[0] // restrict to single package
	prog := ssa.NewProgram(cfg.Fset, ssa.SanityCheckFunctions)

	// collect all packages and their dependencies
	var all []*packages.Package
	seen := map[*packages.Package]bool{}
	var dfs func(p *packages.Package)
	dfs = func(p *packages.Package) {
		if p == nil || seen[p] {
			return
		}
		seen[p] = true
		all = append(all, p)
		for _, imp := range p.Imports {
			dfs(imp)
		}
	}
	dfs(target)

	// use CreatePackage for all packages
	for _, p := range all {
		// for stdlib dependencies can refer to Types/TypesInfo
		prog.CreatePackage(p.Types, p.Syntax, p.TypesInfo, true)
	}

	// only build the target package
	ssaTarget := prog.Package(target.Types)
	if ssaTarget == nil {
		return nil, nil, nil, fmt.Errorf("ssa target package not found: %s", target.PkgPath)
	}
	ssaTarget.Build()

	return prog, ssaTarget, target, nil
}

// collectContractMethods collects the contract methods from the SSA program.
func collectContractMethods(
	prog *ssa.Program,
	ssaPkgs []*ssa.Package,
	targetPkgPath string,
	methodInfos map[string]model.MethodInfo,
) (map[string]*ssa.Function, error) {
	// a single receiver type
	var recvType string
	for _, mi := range methodInfos {
		if mi.Receiver != "" {
			recvType = mi.Receiver
			break
		}
	}
	if recvType == "" {
		return map[string]*ssa.Function{}, nil
	}

	// only want methods returned from AST analysis
	want := make(map[string]struct{})
	for _, mi := range methodInfos {
		if mi.Receiver == recvType {
			want[mi.Name] = struct{}{}
		}
	}

	funcMap := make(map[string]*ssa.Function)
	msCache := &typeutil.MethodSetCache{}

	for _, ssaPkg := range ssaPkgs {
		if ssaPkg.Pkg.Path() != targetPkgPath {
			continue
		}
		for _, m := range ssaPkg.Members {
			t, ok := m.(*ssa.Type)
			if !ok {
				continue
			}
			named, ok := t.Type().(*types.Named)
			if !ok || named.Obj().Name() != recvType {
				continue
			}
			// use pointer receiver type since common contract method receivers are *SmartContract
			ptr := types.NewPointer(named)
			ms := msCache.MethodSet(ptr)
			for i := 0; i < ms.Len(); i++ {
				sel := ms.At(i)
				name := sel.Obj().Name()
				if _, need := want[name]; !need {
					continue
				}
				if fn := ssaPkg.Prog.MethodValue(sel); fn != nil && len(fn.Blocks) > 0 {
					funcMap[name] = fn
				}
			}
			return funcMap, nil
		}
	}
	return funcMap, nil
}

// analyzeMethods analyzes the methods and extracts SSA paths.
func analyzeMethods(
	funcMap map[string]*ssa.Function,
	methodInfos map[string]model.MethodInfo,
	stubMethods []model.StubMethod,
) map[string][]model.SSAPath {
	results := make(map[string][]model.SSAPath)
	// Collect SSA paths for each method
	for key, mi := range methodInfos {
		fn := funcMap[mi.Name]
		if fn == nil {
			log.Printf("⚠️  Function %s not found in SSA package\n", mi.Name)
			continue
		}
		paths := extractStubPaths(fn, funcMap, stubMethods)
		if len(paths) == 0 {
			log.Printf("⚠️  No stub paths found for function %s\n", key)
			continue
		}
		for _, p := range paths {
			results[key] = append(results[key], model.SSAPath{
				Function:    p.Function,
				PathID:      p.PathID,
				Calls:       p.Calls,
				Conditions:  p.Conditions,
				ReturnValue: p.ReturnValue,
			})
		}
	}
	return results
}

// extractStubPaths walks the SSA CFG of fn and enumerates acyclic execution paths (1-visit per block).
// For each path, it records:
//   - Conditions: branch predicates taken along the path, with their SSA string and data dependency.
//   - Calls:      stub interface calls (e.g., GetState/PutState) and ordinary function calls that
//     influence conditions (e.g., json.Marshal), including nested contract-method calls.
//   - ReturnValue: coarse-grained summary of the last return value on the path.
//
// Notes:
//   - Loops are conservatively cut by limiting each basic block to at most one visit.
//   - When a branch is taken, the condition string is negated if the false edge is chosen.
//   - For nested contract-method calls, this function recurses to collect their stub calls and
//     merges them into the current path's call list (FromFunc marks the source function).
func extractStubPaths(fn *ssa.Function, funcMap map[string]*ssa.Function, stubMethods []model.StubMethod) []model.SSAPath {
	if len(fn.Blocks) == 0 {
		return nil
	}
	var results []model.SSAPath
	var pathIDCounter int

	// visit each block at most once to prevent path explosion / cycles.
	const maxVisitsPerBlock = 1

	type visitKey = *ssa.BasicBlock

	// DFS over CFG. it keeps path (= list of blocks), per-block visit counts, and accumulated conditions.
	var explore func(prev *ssa.BasicBlock, basicBlock *ssa.BasicBlock, path []*ssa.BasicBlock,
		visitCount map[visitKey]int, conds []model.SSACondition)

	explore = func(prev *ssa.BasicBlock, basicBlock *ssa.BasicBlock, path []*ssa.BasicBlock,
		visitCount map[visitKey]int, conds []model.SSACondition) {

		if basicBlock == nil {
			return
		}
		// cut loops / revisits.
		if visitCount[basicBlock] >= maxVisitsPerBlock {
			return
		}
		visitCount[basicBlock]++
		defer func() { visitCount[basicBlock]-- }()

		path = append(path, basicBlock)

		// if control transferred from a conditional block, record the taken predicate
		if prev != nil && len(prev.Instrs) > 0 {
			if lastInstr, ok := prev.Instrs[len(prev.Instrs)-1].(*ssa.If); ok {
				cond := lastInstr.Cond.String()
				// SSA convention: Succs[0] is the "true" branch, Succs[1] is the "false" branch.
				taken := (basicBlock == prev.Succs[0])
				if !taken {
					cond = negateCond(cond)
				}
				// track data dependency of the predicate
				depends := resolveDependency(lastInstr.Cond, funcMap, stubMethods)
				conds = append(conds, model.SSACondition{
					CondSSA:   cond,
					FromInstr: lastInstr.String(),
					DependsOn: depends,
				})
			}
		}

		// leaf: no successors, collect calls and returns on this path, and merge "condition dependencies" into StubCalls
		if len(basicBlock.Succs) == 0 {
			pathIDCounter++

			var calls []model.SSACall
			var retVal model.SSAReturnValue

			// scan for stub calls along the path
			for _, branch := range path {
				for _, instr := range branch.Instrs {
					switch ins := instr.(type) {
					case *ssa.Call: // if is a call
						if called := ins.Call.StaticCallee(); called != nil {
							// direct call, like s.AssetExists(...)
							if isStubCall(called.Name(), stubMethods) {
								calls = append(calls, model.SSACall{
									Method:   called.Name(),
									Args:     extractArgs(ins.Call.Args),
									FromFunc: "", // no source function
								})
							} else if callee, ok := funcMap[called.Name()]; ok {
								// contract-internal call: recurse and merge its stub calls.
								calleeName := callee.Name()
								nestedPaths := extractStubPaths(callee, funcMap, stubMethods)

								for _, nestedPath := range nestedPaths {
									for _, call := range nestedPath.Calls {
										if call.FromFunc == "" {
											call.FromFunc = calleeName // mark source
										}
										addOrMergeStub(&calls, call)
									}
								}
							}
						} else if ins.Call.Method != nil {
							// indirect call/interface method like ctx.GetStub().PutState(...)
							methodName := ins.Call.Method.Name()
							if isStubCall(methodName, stubMethods) {
								calls = append(calls, model.SSACall{
									Method:   methodName,
									Args:     extractArgs(ins.Call.Args),
									FromFunc: "",
								})
							}
						}
					case *ssa.Return: // if is a return
						for _, ret := range ins.Results {
							val := resolveValue(ret)
							retVal = model.SSAReturnValue{
								Type:  ret.Type().String(),
								Value: val,
							}
						}
					}
				}
			}
			// add dependency information to SSACondition
			for _, cond := range conds {
				if cond.DependsOn == nil {
					continue
				}
				var method, from string
				if cond.DependsOn.StubMethod != "" {
					method = cond.DependsOn.StubMethod
					from = cond.DependsOn.Function
				} else if cond.DependsOn.Function != "" {
					method = cond.DependsOn.Function
					from = ""
				} else {
					continue
				}
				addOrMergeStub(&calls, model.SSACall{
					Method:   method,
					FromFunc: from,
				})
			}

			results = append(results, model.SSAPath{
				Function:    fn.Name(),
				PathID:      pathIDCounter,
				Calls:       calls,
				Conditions:  conds,
				ReturnValue: retVal,
			})
			return
		}

		// recurse into each successor. Clone path/visit/conds to keep branch states isolated.
		for _, succ := range basicBlock.Succs {
			explore(basicBlock, succ, append([]*ssa.BasicBlock{}, path...),
				cloneVisit(visitCount),
				append([]model.SSACondition{}, conds...),
			)
		}
	}

	// start DFS from entry block.
	explore(nil, fn.Blocks[0], nil, map[visitKey]int{}, nil)
	return results
}

// addOrMergeStub merges two SSACall instances if they have the same method or from function.
func addOrMergeStub(calls *[]model.SSACall, in model.SSACall) {
	for i := range *calls {
		s := &(*calls)[i]
		if s.Method == in.Method || s.FromFunc == in.FromFunc {
			// processing Args when merging
			if len(in.Args) == 0 && len(s.Args) > 0 {
				in.Args = s.Args
			}
			return
		}
	}
	*calls = append(*calls, in)
}

// cloneVisit creates a shallow copy of the visit map.
func cloneVisit(m map[*ssa.BasicBlock]int) map[*ssa.BasicBlock]int {
	out := make(map[*ssa.BasicBlock]int, len(m))
	for k, v := range m {
		out[k] = v
	}
	return out
}

// isStubCall checks if a method is a stub call.
func isStubCall(name string, stubMethods []model.StubMethod) bool {
	for _, s := range stubMethods {
		if s.Name == name {
			return true
		}
	}
	return false
}

// resolveValue resolves the SSA value to a string representation.
func resolveValue(v ssa.Value) string {
	if v == nil {
		return "nil"
	}
	switch val := v.(type) {
	case *ssa.Call:
		if fn, ok := val.Call.Value.(*ssa.Function); ok {
			if fn.Name() == "Errorf" { // special case for Errorf
				args := []string{}
				for _, arg := range val.Call.Args {
					args = append(args, prettyPrintSSAValue(arg))
				}
				return fmt.Sprintf(`fmt.Errorf(%s)`, strings.Join(args, ", "))
			}
			return fmt.Sprintf("call %s", fn.Name())
		}
		if val.Call.StaticCallee() != nil { // static method call
			return fmt.Sprintf("call %s", val.Call.StaticCallee().Name())
		}
		if val.Call.Method != nil { // interface/struct method call
			return fmt.Sprintf("call method %s", val.Call.Method.Name())
		}
		if val.Call.Value != nil { // call a value
			return fmt.Sprintf("call value %T", val.Call.Value)
		}
		return "call <unknown>"
	case *ssa.Const: // constant literal value (e.g., string, int, bool, nil).
		if val.Value == nil {
			return "const(nil)"
		}
		return val.Value.String()
	case *ssa.Extract: // tuple element extraction
		if val.Tuple == nil {
			return "extract(nil)"
		}
		return fmt.Sprintf("extract %s #%d", resolveValue(val.Tuple), val.Index)
	default:
		return v.String() // fallback
	}
}

// prettyPrintSSAValue helps produce a cleaner representation of Errorf in SSA form.
func prettyPrintSSAValue(v ssa.Value) string {
	switch vv := v.(type) {
	case *ssa.Const:
		return vv.Value.ExactString()
	case *ssa.Parameter:
		return vv.Name()
	case *ssa.UnOp:
		return prettyPrintSSAValue(vv.X)
	default:
		return v.Name() // fallback to SSA name
	}
}

// extractArgs extracts the argument names from a slice of SSA values.
func extractArgs(args []ssa.Value) []string {
	var res []string
	for _, a := range args {
		res = append(res, a.Name())
	}
	return res
}

// negateCond negates a condition string.
func negateCond(cond string) string {
	switch {
	case strings.Contains(cond, "!="):
		return strings.Replace(cond, "!=", "==", 1)
	case strings.Contains(cond, "=="):
		return strings.Replace(cond, "==", "!=", 1)
	default:
		return "!(" + cond + ")"
	}
}

// resolveDependency resolves the data dependency of a value in the SSA graph.
func resolveDependency(val ssa.Value, funcMap map[string]*ssa.Function, stubMethods []model.StubMethod) *model.DependencyInfo {
	// 向下追踪，直到找到调用点
	switch v := val.(type) {
	case *ssa.Extract:
		// extract 多返回值，如 t2 = extract call AssetExists #0
		if call, ok := v.Tuple.(*ssa.Call); ok {
			return resolveCallDependency(call, funcMap, stubMethods, v.Name())
		}

	case *ssa.Call:
		return resolveCallDependency(v, funcMap, stubMethods, v.Name())

	case *ssa.UnOp: // Unary op (&, *, !, etc.): trace operand
		return resolveDependency(v.X, funcMap, stubMethods)

	case *ssa.BinOp:
		// Binary op (==, !=, <, etc.): try both sides
		if d := resolveDependency(v.X, funcMap, stubMethods); d != nil {
			return d
		}
		if d := resolveDependency(v.Y, funcMap, stubMethods); d != nil {
			return d
		}
	}
	return nil
}

// resolveCallDependency resolves the call dependency of a SSA call.
func resolveCallDependency(call *ssa.Call, funcMap map[string]*ssa.Function, stubMethods []model.StubMethod, valueVar string) *model.DependencyInfo {
	// Static function call: compile-time known target
	if fn := call.Call.StaticCallee(); fn != nil {
		dep := &model.DependencyInfo{
			Function: fn.Name(),
			ValueVar: valueVar,
		}
		name, ok := findFirstStubCall(fn, stubMethods, funcMap, make(map[*ssa.Function]bool))
		if ok {
			dep.StubMethod = name
		}
		return dep
	}

	// Interface method call (dynamic dispatch)
	if call.Call.Method != nil {
		return &model.DependencyInfo{
			Function:   call.Call.Method.Name(),
			StubMethod: call.Call.Method.Name(),
			ValueVar:   valueVar,
		}
	}

	// Fallback for unknown call target
	return &model.DependencyInfo{
		Function: "unknown",
		ValueVar: valueVar,
	}
}

// findFirstStubCall finds the first stub call within a function.
func findFirstStubCall(fn *ssa.Function, stubMethods []model.StubMethod, funcMap map[string]*ssa.Function, visited map[*ssa.Function]bool) (string, bool) {
	if fn == nil || len(fn.Blocks) == 0 {
		return "", false
	}

	for _, block := range fn.Blocks {
		for _, instr := range block.Instrs {
			call, ok := instr.(*ssa.Call)
			if !ok {
				continue
			}

			// Case 1: Static callee, e.g. s.AssetExists(...)
			if callee := call.Call.StaticCallee(); callee != nil {
				// If the callee itself is a stub, done.
				if isStubCall(callee.Name(), stubMethods) {
					return callee.Name(), true
				}
				// Otherwise, if it's a contract-internal function, recurse.
				if sub, ok := funcMap[callee.Name()]; ok {
					if name, ok := findFirstStubCall(sub, stubMethods, funcMap, visited); ok {
						return name, true
					}
				}
				continue
			}

			// Case 2: Interface method, e.g. ctx.GetStub().PutState(...)
			if call.Call.Method != nil {
				if isStubCall(call.Call.Method.Name(), stubMethods) {
					return call.Call.Method.Name(), true
				}
				continue
			}
		}
	}
	return "", false
}
