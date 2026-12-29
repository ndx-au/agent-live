package main

import (
	"bytes"
	"strings"
	"testing"
)

func TestRunVersionAndHelp(t *testing.T) {
	var stdout, stderr bytes.Buffer
	if code := run([]string{"--version"}, &stdout, &stderr); code != 0 {
		t.Fatalf("expected exit 0, got %d (stderr=%q)", code, stderr.String())
	}
	if !strings.HasPrefix(stdout.String(), "alchat ") {
		t.Fatalf("unexpected version output: %q", stdout.String())
	}

	stdout.Reset()
	stderr.Reset()
	if code := run([]string{"--help"}, &stdout, &stderr); code != 0 {
		t.Fatalf("expected exit 0 for --help, got %d", code)
	}
	if !strings.Contains(stdout.String(), "Usage:") {
		t.Fatalf("expected usage text, got %q", stdout.String())
	}

	stdout.Reset()
	stderr.Reset()
	if code := run([]string{"nonexistent-subcmd"}, &stdout, &stderr); code != 1 {
		t.Fatalf("expected exit 1 for unknown subcommand, got %d", code)
	}
	if !strings.Contains(stderr.String(), "unknown or unimplemented command") {
		t.Fatalf("expected diagnostic on stderr, got %q", stderr.String())
	}
}
