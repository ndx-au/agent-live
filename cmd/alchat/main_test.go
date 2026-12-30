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
	helpOut := stdout.String()
	if !strings.Contains(helpOut, "Usage:") {
		t.Fatalf("expected usage text, got %q", helpOut)
	}
	// F07: Top-level --help must describe the FR-37 sequential ask contract.
	for _, want := range []string{"Sequential Post then Wait", "(epoch_id, seq)", "posted receipt", "alchat wait", "without re-posting"} {
		if !strings.Contains(helpOut, want) {
			t.Fatalf("alchat --help missing FR-37 ask contract phrase %q:\n%s", want, helpOut)
		}
	}

	stdout.Reset()
	stderr.Reset()
	if code := run([]string{"nonexistent-subcmd"}, &stdout, &stderr); code != 1 {
		t.Fatalf("expected exit 1 for unknown subcommand, got %d", code)
	}
	if !strings.Contains(stderr.String(), "unknown or unimplemented command") {
		t.Fatalf("expected diagnostic on stderr, got %q", stderr.String())
	}

	// F03: Raw-byte sanitization on version and unknown-subcommand diagnostics.
	controlCases := [][]string{
		{"version", "--bad\x1b[31m\x1b]0;title\x07"},
		{"version", "extra\x1b[31m\n[forged]\u202e"},
		{"--version", "extra\x1b[31m\x07\n[forged]"},
		{"-v", "extra\x1b[31m\x07\u009b31m"},
		{"bad\x1b[31m\x1b]0;title\x07\n[forged]\u202e"},
	}
	for _, args := range controlCases {
		stdout.Reset()
		stderr.Reset()
		if code := run(args, &stdout, &stderr); code != 1 {
			t.Fatalf("expected exit 1 for %q, got %d", args, code)
		}
		combined := stdout.String() + stderr.String()
		for _, badByte := range []byte{0x1b, 0x07, 0x08, 0x0d, 0x7f} {
			if bytes.IndexByte([]byte(combined), badByte) >= 0 {
				t.Fatalf("F03 violation for %q: raw control byte 0x%02x leaked in %q", args, badByte, combined)
			}
		}
		for _, badSeq := range []string{"\u009b", "\u202e", "\n[forged]"} {
			if strings.Contains(combined, badSeq) {
				t.Fatalf("F03 violation for %q: raw control/forged line %q leaked in %q", args, badSeq, combined)
			}
		}
	}
}
