package generator

import (
	"bytes"
	"fmt"
	"os"
	"path/filepath"
	"text/template"

	"cctp/pkg/model"
)

// GenerateMocks generates mock implementations for the testing
func GenerateMocks(outputDir string, meta *model.SourceMeta) error {
	tmplPath := "pkg/generator/templates/mockstub_template.go.tmpl"

	tmplContent, err := os.ReadFile(tmplPath)
	if err != nil {
		return fmt.Errorf("read mockstub template: %w", err)
	}

	tmpl, err := template.New("mockstub").Parse(string(tmplContent))
	if err != nil {
		return fmt.Errorf("parse mockstub template: %w", err)
	}

	var buf bytes.Buffer
	if err := tmpl.Execute(&buf, meta); err != nil {
		return fmt.Errorf("execute mockstub template: %w", err)
	}

	genFile := filepath.Join(outputDir, "mocks_gen_test.go")
	if err := os.WriteFile(genFile, buf.Bytes(), 0o644); err != nil {
		return fmt.Errorf("write mocks_gen_test.go: %w", err)
	}

	return nil
}
