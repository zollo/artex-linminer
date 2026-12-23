package main

import (
	"bytes"
	"go/parser"
	"os"
	"testing"
)

// docs/openapi.yaml matches the handlers. After changing an API handler, run:
//
//	go run ./cmd/openapi-gen
func TestDocumentIsCurrent(t *testing.T) {
	want, err := generate("../..")
	if err != nil {
		t.Fatal(err)
	}
	have, err := os.ReadFile("../../docs/openapi.yaml")
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(have, want) {
		t.Fatal("docs/openapi.yaml is stale; run: go run ./cmd/openapi-gen")
	}
}

// A handler the generator cannot read is an error, not an empty operation.
func TestAnalyzeRejectsWrappedHandler(t *testing.T) {
	handler, err := parser.ParseExpr("wrap(s.getAudit)")
	if err != nil {
		t.Fatal(err)
	}
	if err := (&source{}).analyze(&route{}, handler); err == nil {
		t.Fatal("analyze accepted a wrapped handler")
	}
}
