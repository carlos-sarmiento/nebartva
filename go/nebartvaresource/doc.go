// Package nebartvaresource is the Go resource package for Nebartva: it
// authorizes each agent request online against the authority and answers the
// authority's grant callbacks.
//
// The package implements the resource package contract and passes the shared
// conformance vectors in conformance/resource. It uses only the standard
// library and never imports the authority's internal packages; the vectors keep
// its wire types aligned with the server.
//
// # Core
//
// [LoadConfig] reads the nebartva block. [NewAuthorizer] builds an
// [Authorizer] whose [Authorizer.Verify] observes the exact request
// ([RequestFacts]), classifies grant-free MCP discovery, calls
// POST /v1/request-authorize or POST /v1/request-authenticate, validates the
// answer strictly, applies the route's [DecisionPolicy], and returns the
// authority's verified [Principal]. Identity always comes from that answer;
// the package never decodes an attestation for identity.
//
// Every failure denies. Each attestation is single-use, so the authorizer
// keeps no per-request state, never caches an allow, and never retries.
//
// # net/http
//
// [Middleware] buffers the body up to a per-route limit, resolves the route's
// capability and policy from the parsed JSON-RPC call ([Resolver]), verifies
// the request, replays the body, and exposes [Verified] through the request
// context ([VerifiedFrom]). [ValidationHandler] and [RevocationHandler] serve
// the standard callbacks; [RegisterCallbacks] mounts both on a ServeMux.
//
// # Validation answers
//
// A [ValidationPolicy] returns a [ValidationResult]; the handler's answer
// builder ([BuildValidationResponse]) refuses, as a 500, any answer the
// authority would reject. [StandingAccessPolicy] and [GrantTablePolicy] cover
// the common shapes; policies that read live state are ordinary functions.
package nebartvaresource
