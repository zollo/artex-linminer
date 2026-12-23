// Command openapi-gen writes docs/openapi.yaml, the OpenAPI description of the
// ARTEX HTTP API, from the source of the server package.
//
// Every route is registered with Server.handle, and handlers read requests and
// write responses through a handful of helpers (decode, writeJSON, writeErr,
// r.URL.Query, r.PathValue, ...). The generator type-checks the package,
// follows each handler through the helpers it calls, and records the
// parameters, bodies, status codes and response shapes it finds. What it
// cannot infer is described in overrides.go.
//
// Usage, from the repository root:
//
//	go run ./cmd/openapi-gen
package main

import (
	"fmt"
	"os"
)

func main() {
	doc, err := generate(".")
	if err == nil {
		err = os.WriteFile("docs/openapi.yaml", doc, 0o644)
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "openapi-gen:", err)
		os.Exit(1)
	}
}

func generate(root string) ([]byte, error) {
	src, err := loadServer(root)
	if err != nil {
		return nil, err
	}
	routes, err := src.routes()
	if err != nil {
		return nil, err
	}
	return newDocument(src, routes).render()
}
