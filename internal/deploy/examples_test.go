package deploy

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/mijime-slops/niwari/internal/deployer"
)

func TestExampleManifestsLoad(t *testing.T) {
	dir := t.TempDir()
	for _, name := range []string{"niwari", "otari"} {
		raw, err := os.ReadFile(filepath.Join("..", "..", "deploy", "niwamon", "services", name+".toml.example"))
		if err != nil {
			t.Fatal(err)
		}
		path := filepath.Join(dir, name+".toml")
		if err := os.WriteFile(path, raw, 0o600); err != nil {
			t.Fatal(err)
		}
		m, err := deployer.LoadManifestFile(path)
		if err != nil {
			t.Fatalf("example manifest %s rejected: %v", name, err)
		}
		if len(m.Operations) != 4 {
			t.Fatalf("example manifest %s operations = %v", name, m.Operations)
		}
		if name != "niwari" {
			continue
		}
		joined := strings.Join(m.Build, " ")
		for _, want := range []string{"CGO_ENABLED=0", "-trimpath", "-o bin/", "./cmd/niwari", "./cmd/niwamon", "./cmd/niwac"} {
			if !strings.Contains(joined, want) {
				t.Errorf("niwari example build = %v, missing %q", m.Build, want)
			}
		}
	}
}
