package server

import (
	"os"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"

	"github.com/Autumn-27/artex/server/perm"
)

// docs/openapi.yaml lists exactly the routes the server registers, each with
// the permission the server checks. The generator reads the source; this test
// reads the real route table.
func TestOpenAPIMatchesRoutes(t *testing.T) {
	raw, err := os.ReadFile("../docs/openapi.yaml")
	if err != nil {
		t.Fatal(err)
	}
	var doc struct {
		Paths map[string]map[string]struct {
			Permission string `yaml:"x-permission"`
		} `yaml:"paths"`
	}
	if err := yaml.Unmarshal(raw, &doc); err != nil {
		t.Fatal(err)
	}
	documented := map[string]string{}
	for path, ops := range doc.Paths {
		for method, op := range ops {
			documented[strings.ToUpper(method)+" "+path] = op.Permission
		}
	}
	names := map[perm.Perm]string{perm.Public: "public", perm.Authenticated: "authenticated", perm.Manager: "manager"}
	for pattern, p := range (&Server{}).apiRoutes().perms {
		key := strings.ReplaceAll(pattern, "...}", "}")
		switch got, ok := documented[key]; {
		case !ok:
			t.Errorf("%s is not in docs/openapi.yaml", pattern)
		case got != names[p]:
			t.Errorf("%s: x-permission is %q, the server checks %q", pattern, got, names[p])
		}
		delete(documented, key)
	}
	for key := range documented {
		t.Errorf("docs/openapi.yaml describes %s, which the server does not register", key)
	}
}
