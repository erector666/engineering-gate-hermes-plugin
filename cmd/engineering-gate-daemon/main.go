// Command engineering-gate-daemon is the Engineering Gate local service: a
// fail-closed Unix-socket daemon speaking the protocol package's wire format.
//
// The daemon provides the T5 transport and the T3 authorization boundary.
// It answers ping, denies authority minting from the socket, and accepts a
// mutation record only when a trusted in-process authority has already issued
// the matching capability token and lease nonce.
//
// Configuration precedence (highest first): command-line flag, environment
// variable, default under HERMES_HOME.
//
//	-socket PATH            unix socket path (env ENGINEERING_GATE_SOCKET)
//	-db PATH                state SQLite path (env ENGINEERING_GATE_STATE_DB)
//
// HERMES_HOME defaults to ~/.hermes when unset; the socket defaults to
// $HERMES_HOME/run/engineering-gate.sock and the database to
// $HERMES_HOME/state/engineering-gate.db.
package main

import (
	"context"
	"flag"
	"fmt"
	"os"
	"os/signal"
	"path/filepath"
	"syscall"

	"github.com/erector666/engineering-gate-hermes-plugin/daemon/authorization"
	"github.com/erector666/engineering-gate-hermes-plugin/daemon/judge"
	"github.com/erector666/engineering-gate-hermes-plugin/daemon/server"
	"github.com/erector666/engineering-gate-hermes-plugin/daemon/state"
)

func main() {
	os.Exit(run(os.Args[1:]))
}

func run(args []string) int {
	fs := flag.NewFlagSet("engineering-gate-daemon", flag.ContinueOnError)
	fs.SetOutput(os.Stderr)
	socketFlag := fs.String("socket", "", "unix socket path")
	dbFlag := fs.String("db", "", "state database path")
	if err := fs.Parse(args); err != nil {
		return 2
	}

	home := hermesHome()

	socketPath := firstNonEmpty(*socketFlag, os.Getenv("ENGINEERING_GATE_SOCKET"),
		filepath.Join(home, "run", "engineering-gate.sock"))
	dbPath := firstNonEmpty(*dbFlag, os.Getenv("ENGINEERING_GATE_STATE_DB"),
		filepath.Join(home, "state", "engineering-gate.db"))

	// The server creates the socket's parent directory, but the state store
	// fails closed if its parent directory does not exist, so create it up
	// front for a clear startup error.
	if err := os.MkdirAll(filepath.Dir(dbPath), 0o700); err != nil {
		fmt.Fprintf(os.Stderr, "engineering-gate-daemon: create state dir: %v\n", err)
		return 1
	}

	store, err := state.Open(dbPath)
	if err != nil {
		fmt.Fprintf(os.Stderr, "engineering-gate-daemon: open state store %q: %v\n", dbPath, err)
		return 1
	}
	defer store.Close()

	// The daemon owns the runner boundary. Until a trusted provider is
	// configured, review fails closed rather than minting authority.
	authz := authorization.NewV5A1(store, judge.DirectRunner{Command: os.Getenv("ENGINEERING_GATE_JUDGE")})
	srv, err := server.New(server.Config{
		SocketPath: socketPath,
		Handler:    authorization.NewV5A1Handler(authz),
	})
	if err != nil {
		fmt.Fprintf(os.Stderr, "engineering-gate-daemon: %v\n", err)
		return 1
	}

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	if err := srv.Serve(ctx); err != nil {
		fmt.Fprintf(os.Stderr, "engineering-gate-daemon: serve: %v\n", err)
		return 1
	}
	// Serve removes the socket on shutdown; ensure it is gone on any path.
	_ = srv.Close()
	return 0
}

func hermesHome() string {
	if h := os.Getenv("HERMES_HOME"); h != "" {
		return h
	}
	if h, err := os.UserHomeDir(); err == nil && h != "" {
		return filepath.Join(h, ".hermes")
	}
	return ".hermes"
}

func firstNonEmpty(vals ...string) string {
	for _, v := range vals {
		if v != "" {
			return v
		}
	}
	return ""
}
