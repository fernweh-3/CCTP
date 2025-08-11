package analyzer

import (
	"cctp/pkg/model"
	"errors"
	"log"
)

func AnalyzeContract(meta *model.SourceMeta) (map[string]model.MethodInfo, map[string][]model.SSAPath, error) {
	// Step 1: Static analysis
	methodInfos, err := AnalyzeSourceFiles(meta.GoFiles[0])
	if err != nil {
		log.Fatalf("Static analysis failed: %v", err)
		return nil, nil, err
	}

	// Step 2: SSA analysis
	ssaPaths, err := SSAContract(meta, methodInfos)
	if err != nil {
		log.Fatalf("SSA analysis failed: %v", err)
		return nil, nil, err
	}

	if len(ssaPaths) != len(methodInfos) {
		return nil, nil, errors.New("SSA paths count does not match method infos count")
	}

	return methodInfos, ssaPaths, nil
}
