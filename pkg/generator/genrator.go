package generator

import (
	"cctp/pkg/model"
	"log"
)

// GenerateTests generates fuzz tests and mock stubs based on the AST result and metadata.
func GenerateTests(outputDir string, methodInfos map[string]model.MethodInfo, paths map[string][]model.SSAPath, meta *model.SourceMeta) error {
	err := GenerateFuzzTests(outputDir, methodInfos, paths, meta)
	if err != nil {
		log.Printf("Failed to generate fuzz tests: %v", err)
		return err
	}
	err = GenerateMocks(outputDir, meta)
	if err != nil {
		log.Printf("Failed to generate mock stubs: %v", err)
		return err
	}
	return nil
}
