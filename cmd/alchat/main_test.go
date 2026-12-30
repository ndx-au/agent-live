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
	if code := run([]string{"version"}, &stdout, &stderr); code != 0 {
		t.Fatalf("expected exit 0 for version, got %d (stderr=%q)", code, stderr.String())
	}
	if !strings.HasPrefix(stdout.String(), "alchat ") {
		t.Fatalf("unexpected version output: %q", stdout.String())
	}

	for _, helpFlag := range []string{"--help", "-h"} {
		stdout.Reset()
		stderr.Reset()
		if code := run([]string{"version", helpFlag}, &stdout, &stderr); code != 0 {
			t.Fatalf("expected exit 0 for version %s, got %d (stderr=%q)", helpFlag, code, stderr.String())
		}
		if !strings.Contains(stdout.String(), "Usage: alchat version") {
			t.Fatalf("expected version usage on stdout for version %s, got %q", helpFlag, stdout.String())
		}
	}

	for _, badArgs := range [][]string{
		{"version", "extra"},
		{"version", "foo", "bar"},
		{"version", "--unknown-flag"},
		{"--version", "extra"},
		{"-v", "extra"},
	} {
		stdout.Reset()
		stderr.Reset()
		if code := run(badArgs, &stdout, &stderr); code != 1 {
			t.Fatalf("expected exit 1 for %v, got %d (stdout=%q stderr=%q)", badArgs, code, stdout.String(), stderr.String())
		}
		if stderr.Len() == 0 {
			t.Fatalf("expected diagnostic on stderr for %v", badArgs)
		}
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
