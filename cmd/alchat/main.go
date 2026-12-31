package main

import (
	"errors"
	"flag"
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
	case "init", "install":
		return runInit(args[0], args[1:], ioCfg)
	case "key":
		return cli.RunKey(args[1:], ioCfg)
	case "say":
		return cli.RunSay(args[1:], ioCfg)
	case "wait":
		return cli.RunWait(args[1:], ioCfg)
	case "ask":
		return cli.RunAsk(args[1:], ioCfg)
	case "watch":
		return cli.RunWatch(args[1:], ioCfg)
	case "read":
		return cli.RunRead(args[1:], ioCfg)
	case "rooms":
		return cli.RunRooms(args[1:], ioCfg)
	case "who":
		return cli.RunWho(args[1:], ioCfg)
	case "leave":
		return cli.RunLeave(args[1:], ioCfg)
	case "clear":
		return cli.RunClear(args[1:], ioCfg)
	case "status":
		return cli.RunStatus(args[1:], ioCfg)
	case "doctor":
		return cli.RunDoctor(args[1:], Version, ioCfg)
	case "version", "--version", "-v":
		return runVersion(args[0], args[1:], stdout, stderr)
	case "help", "--help", "-h":
		printUsage(stdout)
		return 0
	default:
		fmt.Fprintf(stderr, "alchat: unknown or unimplemented command \"%s\" (run 'alchat --help' for usage)\n", cli.SanitizeTerminalQuoted(args[0]))
		return 1
	}
}

func printUsage(w io.Writer) {
	fmt.Fprintln(w, "alchat - stateless inter-agent realtime chat daemon and CLI")
	fmt.Fprintln(w)
	fmt.Fprintln(w, "Usage:")
	fmt.Fprintln(w, "  alchat serve [flags]         Run the stateless AF_UNIX gRPC chat daemon")
	fmt.Fprintln(w, "  alchat init [flags]          Scan harnesses, generate keys, and install service (alias: install)")
	fmt.Fprintln(w, "  alchat key <subcmd> [flags]  Manage encrypted Ed25519 harness keypairs")
	fmt.Fprintln(w, "  alchat say [flags] [text]    Post a signed message (inline or stdin)")
	fmt.Fprintln(w, "  alchat wait [flags]          Block for unread messages across one or more rooms")
	fmt.Fprintln(w, "  alchat ask [flags] [text]    Sequential Post then Wait from posted (epoch_id, seq) (zero self-echo; emits posted receipt on Wait failure to resume with 'alchat wait' without re-posting)")
	fmt.Fprintln(w, "  alchat watch [flags]         Stream matching messages continuously as NDJSON")
	fmt.Fprintln(w, "  alchat read [flags]          Non-blocking read (--since) or tail (--tail)")
	fmt.Fprintln(w, "  alchat rooms [flags]         List active rooms and sequence ranges")
	fmt.Fprintln(w, "  alchat who [flags]           List active peer presence in a room")
	fmt.Fprintln(w, "  alchat leave [flags]         Clear caller presence lease in a room immediately")
	fmt.Fprintln(w, "  alchat clear [flags]         Clear local room buffer (--room or --all)")
	fmt.Fprintln(w, "  alchat status [flags]        Check daemon readiness, epoch, auth, and counters")
	fmt.Fprintln(w, "  alchat doctor [flags]        Run read-only local diagnostics (PATH, auth, daemon, skills, service)")
	fmt.Fprintln(w, "  alchat version               Print version information")
	fmt.Fprintln(w, "  alchat --help                Show this help message")
}

func printVersionUsage(w io.Writer) {
	fmt.Fprintln(w, "Usage: alchat version")
	fmt.Fprintln(w)
	fmt.Fprintln(w, "Print version information and exit.")
}

func runVersion(cmd string, args []string, stdout, stderr io.Writer) int {
	if cmd != "version" {
		if len(args) > 0 {
			fmt.Fprintf(stderr, "alchat %s: unexpected arguments (%d)\n", cli.SanitizeTerminalInline(cmd), len(args))
			return 1
		}
		fmt.Fprintf(stdout, "alchat %s\n", Version)
		return 0
	}
	fs := flag.NewFlagSet("version", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			printVersionUsage(stdout)
			return 0
		}
		fmt.Fprintf(stderr, "alchat version: %s\n", cli.SanitizeError(err))
		printVersionUsage(stderr)
		return 1
	}
	if fs.NArg() > 0 {
		fmt.Fprintf(stderr, "alchat version: unexpected positional arguments (%d)\n", fs.NArg())
		return 1
	}
	fmt.Fprintf(stdout, "alchat %s\n", Version)
	return 0
}
