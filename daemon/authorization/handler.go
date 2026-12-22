package authorization

import (
	"context"
	"time"

	"github.com/erector666/engineering-gate-hermes-plugin/daemon/protocol"
)

// Handler is the untrusted socket boundary for the authorization service.
// Authority-bearing operations are deliberately not accepted here: only a
// trusted in-process caller can create Judge decisions, capabilities, or
// leases. The socket can submit a mutation record only when it presents a
// pre-issued capability token and lease nonce.
type Handler struct {
	service *Service
}

func NewHandler(service *Service) *Handler { return &Handler{service: service} }

func (h *Handler) Handle(ctx context.Context, req *protocol.Request) *protocol.Response {
	if req == nil {
		return protocol.ErrorResponse(&protocol.Request{}, protocol.NewError(protocol.ErrCodeInternal, "internal server error"))
	}
	switch req.Op {
	case protocol.OpPing:
		return h.ping(req)
	default:
		return protocol.ErrorResponse(req, protocol.NewError(protocol.ErrCodeUnauthorized, "operation denied by authorization policy"))
	}
}

type healthPayload struct {
	Status          string `json:"status"`
	ProtocolVersion string `json:"protocol_version"`
	Mode            string `json:"mode"`
	NowMillis       int64  `json:"now_ms"`
}

func (h *Handler) ping(req *protocol.Request) *protocol.Response {
	resp, err := protocol.OKResponse(req, healthPayload{
		Status: "ok", ProtocolVersion: protocol.ProtocolVersion,
		Mode: "authorization", NowMillis: time.Now().UnixMilli(),
	})
	if err != nil {
		return protocol.ErrorResponse(req, protocol.NewError(protocol.ErrCodeInternal, "internal server error"))
	}
	return resp
}


