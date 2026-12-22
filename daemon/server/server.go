// Package server provides the Engineering Gate daemon's Unix-domain-socket
// transport: a small, fail-closed listener that speaks the protocol package's
// wire format.
//
// T5 owns transport and liveness. Authorization is injected through Handler
// by the T3 daemon entrypoint; the default handler remains fail-closed for
// callers that construct a server without an authorization handler. This
// package contains no shell or generic execution logic.
//
// Framing: one request per connection. A client writes exactly one request
// envelope and half-closes its write side; the server reads to EOF (bounded by
// the 1 MiB envelope cap), dispatches to the handler, writes exactly one
// response, and closes. Read and write deadlines bound the connection so a
// hostile or stuck peer cannot pin a goroutine or file descriptor forever.
//
// Socket safety: before listening, the server removes a pre-existing path only
// after verifying it is actually a Unix socket (or absent). A regular file,
// directory, symlink, or device at the socket path is never removed; listening
// is refused. The freshly created socket is chmod'd restrictive (0600 by
// default) so only the owning user can connect.
package server

import (
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"sync"
	"syscall"
	"time"

	"github.com/erector666/engineering-gate-hermes-plugin/daemon/protocol"
)

// Handler is the single injection point for request processing. It receives a
// decoded, validated request and returns the response to send. Returning a nil
// response is treated as an internal error (fail closed).
//
// The default handler (FailClosedHandler) answers ping and denies everything
// else. The daemon entrypoint replaces it with the T3 authorization handler.
type Handler interface {
	Handle(ctx context.Context, req *protocol.Request) *protocol.Response
}

// DefaultReadTimeout and DefaultWriteTimeout bound a single request/response
// exchange. They are overridable via Config.
const (
	DefaultReadTimeout  = 30 * time.Second
	DefaultWriteTimeout = 30 * time.Second
	DefaultMaxConns     = 64
	internalErrorMsg    = "internal server error"
	staleProbeTimeout   = 200 * time.Millisecond
)

// Config carries the server's construction parameters.
type Config struct {
	// SocketPath is the filesystem path of the Unix socket to create. Required.
	SocketPath string
	// Handler processes decoded requests. If nil, FailClosedHandler is used.
	Handler Handler
	// ReadTimeout bounds reading a single request envelope. Zero disables.
	ReadTimeout time.Duration
	// WriteTimeout bounds writing a single response envelope. Zero disables.
	WriteTimeout time.Duration
	// SocketMode is the permission applied to the socket after creation.
	// Zero means 0600.
	SocketMode os.FileMode
	// MaxConns bounds concurrently handled connections. Zero means the safe
	// default; the accept loop applies backpressure before spawning goroutines.
	MaxConns int
}

// Server is a Unix-socket request server. Serve/Close are driven from one
// goroutine; concurrent dials are served by independent goroutines.
type Server struct {
	socketPath   string
	handler      Handler
	readTimeout  time.Duration
	writeTimeout time.Duration
	socketMode   os.FileMode
	maxConns     int
	connSlots    chan struct{}

	mu          sync.Mutex
	listener    net.Listener
	closed      bool
	socketOwned bool
}

// New validates cfg and returns a Server ready to Serve. It does not create
// the socket; that happens in Serve.
func New(cfg Config) (*Server, error) {
	if cfg.SocketPath == "" {
		return nil, errors.New("server: SocketPath is required")
	}
	if cfg.Handler == nil {
		cfg.Handler = FailClosedHandler{}
	}
	if cfg.ReadTimeout == 0 {
		cfg.ReadTimeout = DefaultReadTimeout
	}
	if cfg.WriteTimeout == 0 {
		cfg.WriteTimeout = DefaultWriteTimeout
	}
	if cfg.SocketMode == 0 {
		cfg.SocketMode = 0o600
	} else if cfg.SocketMode.Perm() != 0o600 {
		return nil, errors.New("server: SocketMode must be 0600")
	}
	if cfg.MaxConns <= 0 {
		cfg.MaxConns = DefaultMaxConns
	}
	return &Server{
		socketPath:   cfg.SocketPath,
		handler:      cfg.Handler,
		readTimeout:  cfg.ReadTimeout,
		writeTimeout: cfg.WriteTimeout,
		socketMode:   0o600,
		maxConns:     cfg.MaxConns,
		connSlots:    make(chan struct{}, cfg.MaxConns),
	}, nil
}

// Serve creates the socket (safely removing a stale socket, refusing any
// non-socket path) and accepts connections until ctx is cancelled or the
// listener fails. On ctx cancellation it closes the listener, removes the
// socket, and returns nil. A non-nil error indicates a startup or listener
// failure; the socket is cleaned up in either case.
func (s *Server) Serve(ctx context.Context) error {
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return errors.New("server: already closed")
	}
	if err := s.prepareSocket(); err != nil {
		s.mu.Unlock()
		return err
	}
	ln, err := net.Listen("unix", s.socketPath)
	if err != nil {
		s.mu.Unlock()
		return fmt.Errorf("server: listen on %q: %w", s.socketPath, err)
	}
	if err := os.Chmod(s.socketPath, s.socketMode); err != nil {
		_ = ln.Close()
		_ = os.Remove(s.socketPath)
		s.mu.Unlock()
		return fmt.Errorf("server: chmod socket %q: %w", s.socketPath, err)
	}
	s.listener = ln
	s.socketOwned = true
	s.mu.Unlock()

	errCh := make(chan error, 1)
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				select {
				case errCh <- err:
				default:
				}
				return
			}
			select {
			case s.connSlots <- struct{}{}:
			case <-ctx.Done():
				_ = conn.Close()
				return
			}
			go s.handleConn(conn)
		}
	}()

	select {
	case <-ctx.Done():
		_ = s.Close()
		return nil
	case err := <-errCh:
		s.mu.Lock()
		closed := s.closed
		s.mu.Unlock()
		if closed {
			return nil
		}
		_ = s.Close()
		return fmt.Errorf("server: accept failed: %w", err)
	}
}

// Close stops accepting connections and removes the socket file. It is
// idempotent and safe to call more than once.
func (s *Server) Close() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return nil
	}
	s.closed = true
	var firstErr error
	if s.listener != nil {
		if err := s.listener.Close(); err != nil {
			firstErr = err
		}
		s.listener = nil
	}
	if s.socketOwned {
		if err := os.Remove(s.socketPath); err != nil && !os.IsNotExist(err) {
			if firstErr == nil {
				firstErr = err
			}
		}
		s.socketOwned = false
	}
	return firstErr
}

// Addr returns the listener's address, or nil if the server is not listening.
func (s *Server) Addr() net.Addr {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.listener == nil {
		return nil
	}
	return s.listener.Addr()
}

// prepareSocket removes a stale socket at s.socketPath after verifying it is a
// Unix socket, refuses any non-socket occupant, and ensures the parent
// directory exists. It never removes a regular file, directory, symlink, or
// device.
func (s *Server) prepareSocket() error {
	path := s.socketPath
	if fi, err := os.Lstat(path); err == nil {
		if fi.Mode()&os.ModeSocket == 0 {
			return fmt.Errorf("server: refusing to remove non-socket path %q (mode %s)", path, fi.Mode())
		}
		probe, probeErr := net.DialTimeout("unix", path, staleProbeTimeout)
		if probeErr == nil {
			_ = probe.Close()
			return fmt.Errorf("server: refusing to replace live socket %q", path)
		}
		if !errors.Is(probeErr, syscall.ECONNREFUSED) {
			return fmt.Errorf("server: refusing ambiguous socket path %q: %w", path, probeErr)
		}
		if err := os.Remove(path); err != nil {
			return fmt.Errorf("server: remove stale socket %q: %w", path, err)
		}
	} else if !os.IsNotExist(err) {
		return fmt.Errorf("server: stat socket path %q: %w", path, err)
	}
	if dir := filepath.Dir(path); dir != "" && dir != "." {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			return fmt.Errorf("server: create socket dir %q: %w", dir, err)
		}
	}
	return nil
}

// handleConn serves a single request/response exchange on conn, then closes
// it. Any error — malformed JSON, oversized envelope, validation failure, or a
// handler error — is converted to a structured protocol error response where
// possible.
func (s *Server) handleConn(conn net.Conn) {
	defer conn.Close()
	defer func() { <-s.connSlots }()
	var req *protocol.Request
	defer func() {
		if recover() != nil && req != nil {
			if s.writeTimeout > 0 {
				_ = conn.SetWriteDeadline(time.Now().Add(s.writeTimeout))
			}
			_ = protocol.EncodeResponse(conn, protocol.ErrorResponse(req,
				protocol.NewError(protocol.ErrCodeInternal, internalErrorMsg)))
		}
	}()
	if s.readTimeout > 0 {
		_ = conn.SetReadDeadline(time.Now().Add(s.readTimeout))
	}
	var err error
	req, err = protocol.DecodeRequest(conn)
	if err != nil {
		if s.writeTimeout > 0 {
			_ = conn.SetWriteDeadline(time.Now().Add(s.writeTimeout))
		}
		_ = protocol.EncodeResponse(conn, errorResponse(err))
		return
	}
	if s.writeTimeout > 0 {
		_ = conn.SetWriteDeadline(time.Now().Add(s.writeTimeout))
	}
	resp := func() (response *protocol.Response) {
		defer func() {
			if recover() != nil {
				response = protocol.ErrorResponse(req, protocol.NewError(protocol.ErrCodeInternal, internalErrorMsg))
			}
		}()
		return s.handler.Handle(context.Background(), req)
	}()
	if resp == nil {
		resp = protocol.ErrorResponse(req, protocol.NewError(protocol.ErrCodeInternal, internalErrorMsg))
	}
	_ = protocol.EncodeResponse(conn, resp)
}

// errorResponse converts a decode/validation error into a response envelope.
// protocol.*Error values keep their machine-readable code; anything else is
// surfaced as an internal error without leaking internals.
func errorResponse(err error) *protocol.Response {
	var pe *protocol.Error
	if errors.As(err, &pe) {
		return &protocol.Response{
			Version: protocol.ProtocolVersion,
			OK:      false,
			Error:   pe,
		}
	}
	return &protocol.Response{
		Version: protocol.ProtocolVersion,
		OK:      false,
		Error:   protocol.NewError(protocol.ErrCodeInternal, internalErrorMsg),
	}
}

// healthPayload is the bounded OpPing response body. It carries only static or
// fixed-width fields — no unbounded content — so a ping can never produce an
// oversized response.
type healthPayload struct {
	Status          string `json:"status"`
	ProtocolVersion string `json:"protocol_version"`
	Mode            string `json:"mode"`
	NowMillis       int64  `json:"now_ms"`
}

// FailClosedHandler is the default handler. It answers OpPing with a bounded
// health payload and denies every other operation with
// protocol.ErrCodeUnauthorized. It performs no authorization and grants no
// mutation; the T3 daemon entrypoint replaces this handler via Config.Handler.
type FailClosedHandler struct{}

// Handle implements Handler.
func (FailClosedHandler) Handle(_ context.Context, req *protocol.Request) *protocol.Response {
	if req.Op == protocol.OpPing {
		resp, err := protocol.OKResponse(req, healthPayload{
			Status:          "ok",
			ProtocolVersion: protocol.ProtocolVersion,
			Mode:            "fail-closed",
			NowMillis:       time.Now().UnixMilli(),
		})
		if err != nil {
			return protocol.ErrorResponse(req, protocol.NewError(protocol.ErrCodeInternal, internalErrorMsg))
		}
		return resp
	}
	return protocol.ErrorResponse(req, protocol.NewErrorf(
		protocol.ErrCodeUnauthorized,
		"operation %q denied: no authorization handler installed (T5 provides transport and liveness only)",
		req.Op,
	))
}
