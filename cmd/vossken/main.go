// Command vossken is the Vossken command-line tool. Its server commands run and manage a
// self-hosted sync server:
//
//	vossken server start [flags]                         run the server
//	vossken server invite create [--expires 7d] [--count 1] [flags]
//	vossken server invite ls [flags]
//	vossken server invite rm <id> [flags]
//	vossken server device ls <vault-id> [flags]
//	vossken server device rm <vault-id> <device-id> [flags]
//	vossken server pin [flags]                           print the pin and the setup link
//	vossken server backup <file> [flags]                 consistent copy of the database
//	vossken server healthcheck [flags]                   GET /v1/health on this machine
//	vossken version
//
// Every server command takes the same settings as flags or VOSSKEN_* variables
// (config.Usage).
package main

import (
	"context"
	"fmt"
	"io"
	"os"
	"os/signal"
	"syscall"
)

// version is set at build time (-ldflags "-X main.version=…").
var version = "dev"

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	code := run(ctx, os.Args[1:], os.Environ(), os.Stdout, os.Stderr)
	stop()
	os.Exit(code)
}

const usage = `Usage:  vossken COMMAND

Commands:
  server    Run and manage a self-hosted sync server
  version   Show the version
  help      Show this help

Run 'vossken server help' for the server commands.
`

const serverUsage = `Usage:  vossken server COMMAND [flags]

Commands:
  start                                      Run the server
  invite create [--expires 7d] [--count 1]   Create single-use invites
  invite ls                                  List invites
  invite rm <id>                             Remove an unused invite
  device ls <vault-id>                       List a vault's devices
  device rm <vault-id> <device-id>           Sign a device out of sync
  pin                                        Show the pin and the setup link
  backup <file>                              Write a consistent copy of the database
  healthcheck                                Check the server on this machine

ls and rm also accept list and remove.
`

// run executes one command and returns the exit code. Errors go to stderr as one line;
// they never contain tokens or vault IDs (the commands don't put any into errors).
func run(ctx context.Context, args, environ []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		fmt.Fprint(stdout, usage)
		return 0
	}
	cmd, args := args[0], args[1:]
	var err error
	switch cmd {
	case "server":
		err = runServer(ctx, args, environ, stdout, stderr)
	case "version", "--version":
		_, err = fmt.Fprintf(stdout, "vossken %s (API %d)\n", version, apiVersion())
	case "help", "-h", "--help":
		fmt.Fprint(stdout, usage)
	default:
		fmt.Fprint(stderr, usage)
		err = fmt.Errorf("unknown command %q", cmd)
	}
	if err != nil {
		fmt.Fprintf(stderr, "vossken: %v\n", err)
		return 1
	}
	return 0
}

// runServer runs one `vossken server` command.
func runServer(ctx context.Context, args, environ []string, stdout, stderr io.Writer) error {
	if len(args) == 0 {
		_, err := fmt.Fprint(stdout, serverUsage)
		return err
	}
	cmd, args := args[0], args[1:]
	switch cmd {
	case "start":
		return cmdServe(ctx, args, environ, stdout, stderr, nil)
	case "invite":
		return cmdInvite(ctx, args, environ, stdout)
	case "device":
		return cmdDevices(ctx, args, environ, stdout)
	case "pin":
		return cmdPin(args, environ, stdout)
	case "backup":
		return cmdBackup(ctx, args, environ, stdout)
	case "healthcheck":
		return cmdHealthcheck(ctx, args, environ)
	case "help", "-h", "--help":
		_, err := fmt.Fprint(stdout, serverUsage+"\nSettings (flag, env, meaning):\n"+configUsage())
		return err
	}
	fmt.Fprint(stderr, serverUsage)
	return fmt.Errorf("unknown server command %q", cmd)
}
