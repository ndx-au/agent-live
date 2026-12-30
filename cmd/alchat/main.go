package main

import (
	"fmt"
	"io"
	"os"

	"github.com/ndx-au/agent-live/internal/cli"
)

// Version is set at build time via -ldflags "-X main.Version=...".
var Version = "dev"

func main() {
	os.Exit(runWithIO(os.Args[1:], os.Stdin, os.Stdout, os.Stderr))
}

func run(args []string, stdout, stderr io.Writer) int {
	return runWithIO(args, os.Stdin, stdout, stderr)
}

func runWithIO(args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		printUsage(stdout)
		return 0
	}

	ioCfg := cli.IO{
		Stdin:  stdin,
		Stdout: stdout,
		Stderr: stderr,
	}

	switch args[0] {
	case "serve":
		return runServe(args[1:], stdout, stderr)
	case "key":
		return cli.RunKey(args[1:], ioCfg)
	case "version", "--version", "-v":
		fmt.Fprintf(stdout, "alchat %s\n", Version)
		return 0
	case "help", "--help", "-h":
		printUsage(stdout)
		return 0
	default:
		fmt.Fprintf(stderr, "alchat: unknown or unimplemented command %q (run 'alchat --help' for usage)\n", args[0])
		return 1
	}
}

func printUsage(w io.Writer) {
	fmt.Fprintln(w, "alchat - stateless inter-agent realtime chat daemon and CLI")
	fmt.Fprintln(w)
	fmt.Fprintln(w, "Usage:")
	fmt.Fprintln(w, "  alchat serve [flags]         Run the stateless AF_UNIX gRPC chat daemon")
	fmt.Fprintln(w, "  alchat key <subcmd> [flags]  Manage encrypted Ed25519 harness keypairs")
	fmt.Fprintln(w, "  alchat version               Print version information")
	fmt.Fprintln(w, "  alchat --help                Show this help message")
}
