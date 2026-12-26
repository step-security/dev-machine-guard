package communitytui

import "testing"

func TestDemoResult(t *testing.T) {
	r := demoResult()
	if len(r.IDEExtensions) != r.Summary.IDEExtensionsCount || len(r.MCPConfigs) != r.Summary.MCPConfigsCount ||
		len(r.AIAgentsAndTools) != r.Summary.AIAgentsAndToolsCount || len(r.IDEInstallations) != r.Summary.IDEInstallationsCount {
		t.Fatal("demo lists do not match the demo counts")
	}
}
