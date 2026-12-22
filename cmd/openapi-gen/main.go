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
//	go run ./cmd/openapi-gen          # rewrite docs/openapi.yaml
//	go run ./cmd/openapi-gen -check   # fail if docs/openapi.yaml is stale
package main

import (
	"bytes"
	"flag"
	"fmt"
	"os"
	"path/filepath"
)

func main() {
	root := flag.String("root", ".", "repository root")
	out := flag.String("o", "docs/openapi.yaml", "output file, relative to the repository root")
	check := flag.Bool("check", false, "compare the output file with the source instead of writing it")
	flag.Parse()
	if err := run(*root, *out, *check); err != nil {
		fmt.Fprintln(os.Stderr, "openapi-gen:", err)
		os.Exit(1)
	}
}

func run(root, out string, check bool) error {
	doc, err := generate(root)
	if err != nil {
		return err
	}
	path := filepath.Join(root, out)
	if !check {
		return os.WriteFile(path, doc, 0o644)
	}
	have, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	if !bytes.Equal(have, doc) {
		return fmt.Errorf("%s is stale; run: go run ./cmd/openapi-gen", out)
	}
	return nil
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
