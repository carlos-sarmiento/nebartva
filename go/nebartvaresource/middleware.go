package nebartvaresource

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"net/http"
)

const (
	// DefaultMaxBodyBytes is the default per-route buffering limit.
	DefaultMaxBodyBytes int64 = 2 << 20
	// MaximumBodyBytes is the authority's body limit and the largest
	// accepted buffering limit; larger bodies need a precomputed digest.
	MaximumBodyBytes int64 = 16 << 20
)

// Route is what a [Resolver] selects for one request.
type Route struct {
	// Capability is the grant the route needs; nil uses the default
	// <service_id>.access capability, or authentication for discovery.
	Capability *Capability
	Policy     DecisionPolicy
	Mode       DiscoveryMode
	// RequestChannel asks for the originating request channel.
	RequestChannel bool
	// Coverage asks for the coverage detail.
	Coverage bool
	// SessionID asks for the raw session ID in the principal
	// ([WithSessionID]).
	SessionID bool
	// PrincipalOnDenial asks for the verified principal on denials too
	// ([WithPrincipalOnDenial]).
	PrincipalOnDenial bool
}

func (route Route) options(discovery DiscoveryOptions, call *RPCCall) []Option {
	options := []Option{
		WithPolicy(route.Policy),
		WithDiscoveryMode(route.Mode),
		WithDiscoveryOptions(discovery),
		withParsedCall(call),
	}
	if route.Capability != nil {
		options = append(options, WithCapability(*route.Capability))
	}
	if route.RequestChannel {
		options = append(options, WithRequestChannel())
	}
	if route.Coverage {
		options = append(options, WithCoverage())
	}
	if route.SessionID {
		options = append(options, WithSessionID())
	}
	if route.PrincipalOnDenial {
		options = append(options, WithPrincipalOnDenial())
	}
	return options
}

// Resolver selects the route for a request from its buffered body's
// JSON-RPC call (nil when the body is not one JSON-RPC 2.0 request object),
// so per-tool capabilities need no second parse. Return an [*Error] to deny
// with its status; any other error answers 500.
type Resolver func(r *http.Request, call *RPCCall) (Route, error)

// Renderer writes a denial. call is the parsed JSON-RPC call, or nil.
type Renderer func(w http.ResponseWriter, r *http.Request, call *RPCCall, err error)

// MiddlewareOptions configures [Middleware].
type MiddlewareOptions struct {
	// MaxBodyBytes is the buffering limit; 0 means 2 MiB. It must not
	// exceed 16 MiB.
	MaxBodyBytes int64
	// BodyLimit, when set, chooses the limit per request (0 means
	// MaxBodyBytes); results above 16 MiB are capped.
	BodyLimit func(r *http.Request) int64
	// Discovery extends grant-free MCP discovery.
	Discovery DiscoveryOptions
	// Resolve selects the route; nil uses the default capability.
	Resolve Resolver
	// RejectOtherCredentials refuses (401 headers_invalid) a request that
	// carries an Authorization, Cookie, or Agent-Session header alongside the
	// attestation.
	RejectOtherCredentials bool
	// Render writes denials; nil uses [WriteError]. [JSONRPCRenderer]
	// renders MCP denials as JSON-RPC errors.
	Render Renderer
	// MountPrefix is the prefix the wrapped handler is mounted under, for
	// example "/ops" when the mux serves /ops/mcp while its own routes are
	// written as /mcp. MCP-ness and discovery then classify on the stripped
	// path, as the mounted handler sees it, while the attestation still binds
	// the received target. Leave it empty behind http.StripPrefix, which
	// already hands the handler a routed path, and never take one from a
	// client header such as X-Forwarded-Prefix.
	MountPrefix string
}

type contextKey struct{}

// VerifiedFrom returns the verification [Middleware] stored in ctx.
func VerifiedFrom(ctx context.Context) (*Verified, bool) {
	verified, ok := ctx.Value(contextKey{}).(*Verified)
	return verified, ok && verified != nil
}

// ContextWithVerified stores a verification in ctx, as [Middleware] does.
func ContextWithVerified(ctx context.Context, verified *Verified) context.Context {
	return context.WithValue(ctx, contextKey{}, verified)
}

// Middleware protects a handler: it buffers the body up to the route's limit
// (413 above it, 400 when it cannot be read), resolves the route, verifies
// the request with a fresh online decision, replays the body, and exposes
// [Verified] through the request context. Every failure denies. Local policy
// still applies in the handler after an allow.
//
// It panics when MaxBodyBytes is negative or above 16 MiB.
func Middleware(authorizer *Authorizer, options MiddlewareOptions) func(http.Handler) http.Handler {
	if options.MaxBodyBytes < 0 || options.MaxBodyBytes > MaximumBodyBytes {
		panic(fmt.Sprintf("nebartvaresource: MaxBodyBytes must be between 0 and %d", MaximumBodyBytes))
	}
	if options.MaxBodyBytes == 0 {
		options.MaxBodyBytes = DefaultMaxBodyBytes
	}
	render := options.Render
	if render == nil {
		render = func(w http.ResponseWriter, _ *http.Request, _ *RPCCall, err error) { WriteError(w, err) }
	}
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			limit := options.MaxBodyBytes
			if options.BodyLimit != nil {
				if chosen := options.BodyLimit(r); chosen > 0 {
					limit = min(chosen, MaximumBodyBytes)
				}
			}
			body, tooLarge, err := readLimited(r, limit)
			if tooLarge {
				render(w, r, nil, newError(http.StatusRequestEntityTooLarge, CategoryRequestTooLarge, "request body exceeds the route limit"))
				return
			}
			if err != nil {
				render(w, r, nil, newError(http.StatusBadRequest, CategoryRequestIncomplete, "request body could not be read"))
				return
			}
			call := ParseRPCCall(body)
			replay := func() {
				r.Body = io.NopCloser(bytes.NewReader(body))
				r.ContentLength = int64(len(body))
				r.GetBody = func() (io.ReadCloser, error) { return io.NopCloser(bytes.NewReader(body)), nil }
			}
			replay()
			route := Route{}
			if options.Resolve != nil {
				route, err = options.Resolve(r, call)
				if err != nil {
					render(w, r, call, err)
					return
				}
				replay()
			}
			verifyOptions := route.options(options.Discovery, call)
			if options.RejectOtherCredentials {
				verifyOptions = append(verifyOptions, WithRejectOtherCredentials())
			}
			facts := FactsFromRequest(r, body)
			facts.MountPrefix = options.MountPrefix
			verified, err := authorizer.Verify(r.Context(), facts, verifyOptions...)
			if err != nil {
				render(w, r, call, err)
				return
			}
			next.ServeHTTP(w, r.WithContext(ContextWithVerified(r.Context(), verified)))
		})
	}
}

// NewError builds an [*Error] a [Resolver] can return to deny with status.
func NewError(status int, category string) *Error { return newError(status, category, "") }

// ErrorBody is the default denial body: {"error": category}, plus, on a 403,
// the non-secret service, type, payload, and reason an agent needs to
// request the exact grant.
func ErrorBody(err *Error) map[string]any {
	body := map[string]any{"error": err.Category}
	if err.Status == http.StatusForbidden && err.Capability != nil {
		body["service"] = err.ServiceID
		body["type"] = err.Capability.Type
		body["payload"] = marshalPayload(err.Capability.Payload)
		if err.Reason != "" {
			body["reason"] = err.Reason
		}
	}
	return body
}

// WriteError renders err as the default JSON denial. A non-[*Error] answers
// 500 internal_error without detail.
func WriteError(w http.ResponseWriter, err error) {
	resourceError, ok := AsError(err)
	if !ok || resourceError.Status == 0 {
		writeCategory(w, http.StatusInternalServerError, "internal_error")
		return
	}
	body, encodeErr := marshalJSON(ErrorBody(resourceError))
	if encodeErr != nil {
		writeCategory(w, http.StatusInternalServerError, "internal_error")
		return
	}
	writeJSON(w, resourceError.Status, body)
}

// JSONRPCErrorCode is the default JSON-RPC error code of [JSONRPCRenderer].
const JSONRPCErrorCode = -32001

// JSONRPCRendererOptions customizes [NewJSONRPCRenderer].
type JSONRPCRendererOptions struct {
	// Code is the JSON-RPC error code; 0 means [JSONRPCErrorCode].
	Code int
	// HTTPStatus replaces the denial's HTTP status (for example 200 for
	// clients that drop non-2xx bodies); 0 keeps it.
	HTTPStatus int
}

// NewJSONRPCRenderer renders a denial of a JSON-RPC call that carries an id
// (including a null id) as a JSON-RPC error: code, message (the category),
// and data (the [ErrorBody]). A notification, a body that is not one call, or
// a non-[*Error] gets [WriteError].
func NewJSONRPCRenderer(options JSONRPCRendererOptions) Renderer {
	code := options.Code
	if code == 0 {
		code = JSONRPCErrorCode
	}
	return func(w http.ResponseWriter, _ *http.Request, call *RPCCall, err error) {
		resourceError, ok := AsError(err)
		if call == nil || call.ID == nil || !ok || resourceError.Status == 0 {
			WriteError(w, err)
			return
		}
		body, encodeErr := marshalJSON(map[string]any{
			"jsonrpc": "2.0",
			"id":      call.ID,
			"error": map[string]any{
				"code":    code,
				"message": resourceError.Category,
				"data":    ErrorBody(resourceError),
			},
		})
		if encodeErr != nil {
			WriteError(w, err)
			return
		}
		status := resourceError.Status
		if options.HTTPStatus != 0 {
			status = options.HTTPStatus
		}
		writeJSON(w, status, body)
	}
}

// JSONRPCRenderer is [NewJSONRPCRenderer] with the default options.
func JSONRPCRenderer(w http.ResponseWriter, r *http.Request, call *RPCCall, err error) {
	NewJSONRPCRenderer(JSONRPCRendererOptions{})(w, r, call, err)
}
