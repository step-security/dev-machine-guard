package detector

import (
	"context"
	"path/filepath"
	"testing"
	"time"

	"github.com/step-security/dev-machine-guard/internal/executor"
)

type inventoryProbe struct {
	*executor.Mock
	calls []string
}

func (p *inventoryProbe) RunWithTimeout(_ context.Context, _ time.Duration, name string, args ...string) (string, string, int, error) {
	p.calls = append(p.calls, name)
	return "9.9.9", "", 0, nil
}

func TestPrivilegedInventory(t *testing.T) {
	for _, platform := range []string{"darwin", "linux"} {
		t.Run(platform, func(t *testing.T) {
			p := &inventoryProbe{Mock: executor.NewMock()}
			p.SetGOOS(platform)
			p.SetIsRoot(true)
			dir := t.TempDir()
			venv := filepath.Join(dir, "proj", ".venv")
			mustWriteMeta(t, p.Mock, filepath.Join(venv, "pyvenv.cfg"), "home = /usr\n")
			mustWriteMeta(t, p.Mock, filepath.Join(venv, "bin", "pip"), "")
			mustWriteMeta(t, p.Mock, filepath.Join(venv, "lib", "python3.12", "site-packages", "sample-1.2.dist-info", "METADATA"), "Name: sample\nVersion: 1.2\n\n")
			projects, _ := NewPythonProjectDetector(p).ListProjects(context.Background(), []string{dir}, nil)
			if len(projects) != 1 || len(projects[0].Packages) != 1 || projects[0].Packages[0].Name != "sample" || projects[0].Packages[0].Version != "1.2" {
				t.Errorf("expected project metadata, got %+v", projects)
			}
			p.SetPath("pip3", "/opt/tools/pip3")
			managers := NewPythonPMDetector(p).DetectManagers(context.Background())
			if len(managers) != 1 || managers[0].Version != "unknown" {
				t.Errorf("expected metadata-only manager discovery, got %+v", managers)
			}
			if v := runVersionCmd(context.Background(), p, "/opt/ide/bin/ide", "--version"); v != "unknown" {
				t.Errorf("IDE fallback returned %q", v)
			}
			if len(p.calls) != 0 {
				t.Errorf("unexpected elevated probes: %v", p.calls)
			}
		})
	}
}
