package auth

import (
	"context"
	"log"
)

type agentIDCtxKey struct{}

// WithAgentID returns a context that carries the authenticated agent id.
// Only the agent auth middleware (and tests standing in for it) should call
// this: the value is the source of truth for who made a request.
func WithAgentID(ctx context.Context, agentID string) context.Context {
	return context.WithValue(ctx, agentIDCtxKey{}, agentID)
}

// AgentIDFromContext returns the authenticated agent id of a request, or ""
// when the request did not pass the agent auth middleware. Handlers must
// refuse a request with an empty id; they must never fall back to a value the
// caller controls (a header, a body field or the remote address).
func AgentIDFromContext(ctx context.Context) string {
	id, _ := ctx.Value(agentIDCtxKey{}).(string)
	return id
}

// BodyAgentMismatchMessage is the message handlers return when a request body
// names an agent other than the authenticated one.
const BodyAgentMismatchMessage = "agent_id in the request body does not match the authenticated agent"

// BodyAgentIDAllowed reports whether an agent_id field from a request body is
// acceptable for the authenticated agent. An absent or empty field is fine,
// and so is one that repeats the authenticated id (older clients send it).
// Any other value is an attempt to act under another agent's name: it is
// logged with both ids and the caller must refuse the request.
func BodyAgentIDAllowed(authenticated, claimed, where string) bool {
	if claimed == "" || claimed == authenticated {
		return true
	}
	log.Printf("auth: refused %s request: authenticated agent %q sent agent_id %q in the request body", where, authenticated, claimed)
	return false
}
