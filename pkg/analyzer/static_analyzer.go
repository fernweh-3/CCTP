package analyzer

import (
	"cctp/pkg/model"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
)

// AnalyzeSourceFiles parses a single Go source file and return AST analysis result
func AnalyzeSourceFiles(file string) (map[string]model.MethodInfo, error) {
	var allMethods = make(map[string]model.MethodInfo)

	// Step 1: Find all struct types that embed contractapi.Contract
	contractStructs, err := FindReceiverStructs(file)
	if err != nil {
		return nil, fmt.Errorf("failed to identify contract struct: %w", err)
	}

	// Step 2: For each identified struct, extract all methods and add them to the result map
	for _, structName := range contractStructs {
		methods, err := ExtractMethods(file, structName)
		if err != nil {
			return nil, fmt.Errorf("failed to analyze struct %s in file %s: %w", structName, file, err)
		}
		for _, method := range methods {
			allMethods[method.Name] = method
		}
	}

	return allMethods, nil
}

// FindReceiverStructs parses the file and returns the names of all struct types
func FindReceiverStructs(file string) ([]string, error) {
	fset := token.NewFileSet()
	var results []string

	// Parse the file into an AST
	astFile, err := parser.ParseFile(fset, file, nil, parser.AllErrors)
	if err != nil {
		return nil, fmt.Errorf("failed to parse file %s: %w", file, err)
	}

	// Walk through all top-level declarations in the file
	for _, decl := range astFile.Decls {
		genDecl, ok := decl.(*ast.GenDecl)
		if !ok || genDecl.Tok != token.TYPE {
			continue
		}

		// For each type declaration, check if it is a struct type
		for _, spec := range genDecl.Specs {
			typeSpec, ok := spec.(*ast.TypeSpec)
			if !ok {
				continue
			}
			structType, ok := typeSpec.Type.(*ast.StructType)
			if !ok {
				continue
			}

			// Inspect struct fields to detect anonymous embedding of contractapi.Contract
			for _, field := range structType.Fields.List {
				if ident, ok := field.Type.(*ast.SelectorExpr); ok {
					pkgIdent, ok := ident.X.(*ast.Ident)
					if ok && pkgIdent.Name == "contractapi" &&
						ident.Sel.Name == "Contract" {
						results = append(results, typeSpec.Name.Name)
					}
				}
			}
		}
	}

	if len(results) == 0 {
		return nil, fmt.Errorf("no struct embedding contractapi.Contract found")
	}
	return results, nil
}

// ExtractMethods parses the file and returns all methods whose receiver type matches structName.
func ExtractMethods(filename string, structName string) ([]model.MethodInfo, error) {
	fset := token.NewFileSet()
	file, err := parser.ParseFile(fset, filename, nil, parser.AllErrors|parser.ParseComments)
	if err != nil {
		return nil, fmt.Errorf("failed to parse file: %w", err)
	}

	var methods []model.MethodInfo

	for _, decl := range file.Decls {
		var returnTypes []string
		funcDecl, ok := decl.(*ast.FuncDecl)
		if !ok || funcDecl.Recv == nil {
			continue // skip non-method functions
		}

		// Collect return types
		if funcDecl.Type.Results != nil {
			for _, result := range funcDecl.Type.Results.List {
				typeStr := exprToString(result.Type)
				returnTypes = append(returnTypes, typeStr)
			}
		}

		// Build method info
		method := model.MethodInfo{
			Name:        funcDecl.Name.Name,
			Receiver:    structName,
			ReturnTypes: returnTypes,
		}

		// Collect parameters
		if funcDecl.Type.Params != nil {
			for _, param := range funcDecl.Type.Params.List {
				paramType := exprToString(param.Type)
				for _, paramName := range param.Names {
					method.Params = append(method.Params, model.ParamInfo{
						Name: paramName.Name,
						Type: paramType,
					})
				}
			}
		}

		methods = append(methods, method)
	}

	return methods, nil
}

// exprToString converts an AST expression into its string representation.
func exprToString(expr ast.Expr) string {
	switch t := expr.(type) {
	case *ast.Ident:
		return t.Name // e.g., "string", "int"
	case *ast.SelectorExpr:
		return exprToString(t.X) + "." + t.Sel.Name // e.g., "contractapi.TransactionContextInterface"
	}
	return fmt.Sprintf("unknown(%T)", expr)

}
