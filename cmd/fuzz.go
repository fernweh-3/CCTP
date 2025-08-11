package cmd

import (
	"cctp/pkg/analyzer"
	"cctp/pkg/generator"
	"cctp/pkg/source"
	"log"
	"path/filepath"

	"github.com/spf13/cobra"
)

func FuzzCmd() *cobra.Command {
	c := &cobra.Command{
		Use:   "fuzz",
		Short: "Generate fuzz tests for chaincode",
		Run: func(cmd *cobra.Command, args []string) {
			sourcePath, err := cmd.Flags().GetString("source")
			if err != nil || sourcePath == "" {
				cmd.Help()
				log.Fatal("\n[!] --source is required")
			}
			outputDir, _ := cmd.Flags().GetString("output")

			// 1. extract chaincode metadata
			meta, err := source.ExtractMetadata(sourcePath)
			if err != nil {
				log.Fatalf("Failed to extract metadata: %v", err)
			}

			// 2. AST analysis and SSA analysis
			methodInfos, paths, err := analyzer.AnalyzeContract(meta)
			if err != nil {
				log.Fatalf("Failed to analyze contract: %v", err)
			}
			if outputDir == "" {
				// use source file directory by default
				outputDir = filepath.Dir(meta.GoFiles[0])
			}

			// 3. generate Fuzz tests and mock stubs
			if err := generator.GenerateTests(outputDir, methodInfos, paths, meta); err != nil {
				log.Fatalf("Failed to generate tests: %v", err)
			}
			log.Printf("Fuzz tests generated successfully in %s", outputDir)
		}}

	c.Flags().StringP("source", "s", "", "Path to chaincode source file (.go)")
	c.Flags().StringP("output", "o", "", "Output directory for generated tests")
	_ = c.MarkFlagRequired("source")
	return c
}
