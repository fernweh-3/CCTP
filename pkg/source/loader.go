package source

import (
	"cctp/pkg/model"
	"errors"
	"fmt"
	"go/parser"
	"go/token"
	"go/types"
	"os"
	"path/filepath"
	"regexp"
	"strings"

	"golang.org/x/tools/go/packages"
)

// ExtractMetadata extracts metadata from the Go source file.
func ExtractMetadata(path string) (*model.SourceMeta, error) {
	absPath, err := filepath.Abs(path)
	if err != nil {
		return nil, fmt.Errorf("failed to resolve absolute path: %w", err)
	}

	if !strings.HasSuffix(absPath, ".go") {
		return nil, errors.New("source path must be a .go file")
	}
	if _, err := os.Stat(absPath); err != nil {
		return nil, fmt.Errorf("file does not exist: %w", err)
	}

	moduleName, err := getGoModuleName(absPath)
	if err != nil {
		return nil, err
	}

	packageName, err := getPackageName(absPath)
	if err != nil {
		return nil, err
	}

	stubMethods, err := analyzeStubInterface(false, absPath) // no use of vendor mode
	if err != nil {
		return nil, fmt.Errorf("failed to analyze stub interface: %w", err)
	}

	return &model.SourceMeta{
		ModuleName:  moduleName,
		PackageName: packageName,
		GoFiles:     []string{absPath}, // deal with a single chaincode file
		StubMethods: stubMethods,
	}, nil
}

// getPackageName returns the package name from the Go source file.
func getPackageName(goFilePath string) (string, error) {
	fset := token.NewFileSet()
	node, err := parser.ParseFile(fset, goFilePath, nil, parser.PackageClauseOnly)
	if err != nil {
		return "", fmt.Errorf("failed to parse package clause: %w", err)
	}
	return node.Name.Name, nil
}

// getGoModuleName returns the module name from the go.mod file.
func getGoModuleName(path string) (string, error) {
	goModPath, err := findGoMod(path)
	if err != nil {
		return "", err
	}

	content, err := os.ReadFile(goModPath)
	if err != nil {
		return "", err
	}

	lines := strings.Split(string(content), "\n")
	for _, line := range lines {
		line = strings.TrimSpace(line)
		if strings.HasPrefix(line, "module ") {
			return strings.TrimSpace(strings.TrimPrefix(line, "module ")), nil
		}
	}
	return "", errors.New("module name not found in go.mod")
}

// findGoMod finds the go.mod file for a given path by traversing up the directory tree.
func findGoMod(path string) (string, error) {
	info, err := os.Stat(path)
	if err != nil {
		return "", err
	}
	dir := path
	if !info.IsDir() {
		dir = filepath.Dir(path)
	}
	for {
		goModPath := filepath.Join(dir, "go.mod")
		if _, err := os.Stat(goModPath); err == nil {
			return goModPath, nil
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			break
		}
		dir = parent
	}
	return "", errors.New("go.mod not found")
}

// resolveShimImportPath parses the local go.mod file to determine the correct import path
// for the "shim"
func resolveShimImportPath(path string) (string, error) {
	goModPath, err := findGoMod(path)
	if err != nil {
		return "", err
	}

	data, err := os.ReadFile(goModPath)
	if err != nil {
		return "", err
	}

	re := regexp.MustCompile(`github\.com/hyperledger/fabric-chaincode-go(/v\d*)?\s+(v[\d\.]+)`)
	matches := re.FindStringSubmatch(string(data))
	if len(matches) >= 2 {
		versionSuffix := matches[1] // e.g., /v2
		if versionSuffix == "" {
			return "github.com/hyperledger/fabric-chaincode-go/shim", nil
		}
		return "github.com/hyperledger/fabric-chaincode-go" + versionSuffix + "/shim", nil
	}
	return "", fmt.Errorf("could not find fabric-chaincode-go in go.mod")
}

// analyzeStubInterface loads the ChaincodeStubInterface definition from the shim package
// and extracts all method signatures
func analyzeStubInterface(useVendor bool, path string) ([]model.StubMethod, error) {
	cfg := &packages.Config{
		Mode: packages.NeedName |
			packages.NeedFiles |
			packages.NeedCompiledGoFiles |
			packages.NeedImports |
			packages.NeedDeps |
			packages.NeedTypes |
			packages.NeedSyntax |
			packages.NeedTypesInfo,
		Env: os.Environ(),
		Dir: filepath.Dir(path),
	}

	// Use vendor mode if requested
	if useVendor {
		cfg.Env = append(cfg.Env, "GOFLAGS=-mod=vendor")
	}

	// Resolve the correct import path and load the package
	importPath, err := resolveShimImportPath(path)
	if err != nil {
		return nil, fmt.Errorf("failed to resolve shim path: %w", err)
	}
	pkgs, err := packages.Load(cfg, importPath)
	if err != nil || packages.PrintErrors(pkgs) > 0 {
		return nil, fmt.Errorf("failed to load package: %w", err)
	}

	// Locate the ChaincodeStubInterface in the loaded package
	var stubIface *types.Interface
	for _, pkg := range pkgs {
		obj := pkg.Types.Scope().Lookup("ChaincodeStubInterface")
		if obj != nil {
			iface, ok := obj.Type().Underlying().(*types.Interface)
			if ok {
				stubIface = iface
				break
			}
		}
	}
	if stubIface == nil {
		return nil, fmt.Errorf("ChaincodeStubInterface not found")
	}

	// Iterate over all methods in the interface
	var methods []model.StubMethod
	for i := 0; i < stubIface.NumMethods(); i++ {
		m := stubIface.Method(i)
		sig := m.Type().(*types.Signature)

		method := model.StubMethod{Name: m.Name()}

		// Args
		params := sig.Params()
		for i := 0; i < params.Len(); i++ {
			method.Args = append(method.Args, params.At(i).Type().String())
		}

		// Return values
		results := sig.Results()
		for i := 0; i < results.Len(); i++ {
			method.Returns = append(method.Returns, results.At(i).Type().String())
		}

		methods = append(methods, method)
	}

	return methods, nil
}
