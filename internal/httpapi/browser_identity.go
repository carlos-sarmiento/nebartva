package httpapi

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"net/http"
	"net/netip"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/carlos-sarmiento/nebartva/internal/config"
	"github.com/carlos-sarmiento/nebartva/internal/store"
)

// The operator UI trusts the auth gateway's verified browser identity.
// Nebartva has no users of its own, so a verified human is admitted only when
// the gateway's X-Auth-Groups contains a configured allowed group. The
// retired X-Forwarded-User email header is never read.

const (
	maxGroupsHeaderBytes = 8192
	maxDisplayNameBytes  = 256
	csrfHeader           = "X-Nebartva-CSRF"
	csrfVersion          = "v1"
	csrfLifetime         = time.Hour
	csrfFutureSkew       = time.Minute
)

// operator is the verified human using the operator UI.
type operator struct {
	// Principal is the stable "human:<subject>" recorded on every action.
	Principal string
	Subject   string
	// Session is the gateway's opaque X-Auth-Session; it binds CSRF tokens.
	Session string
	// Name is the decoded X-Auth-Name, or "" when absent or unusable.
	Name string
}

// Display is the operator's name, or a short subject-derived label.
func (o operator) Display() string {
	if o.Name != "" {
		return o.Name
	}
	return store.HumanFallbackName(o.Principal)
}

type operatorKey struct{}

func operatorFrom(ctx context.Context) (operator, bool) {
	value, ok := ctx.Value(operatorKey{}).(operator)
	return value, ok && value.Principal != ""
}

// trustedPeer reports whether the actual socket peer is a configured proxy.
// RemoteAddr is never rewritten from forwarded headers in Nebartva.
func (s *Server) trustedPeer(request *http.Request) bool {
	peer, err := netip.ParseAddrPort(request.RemoteAddr)
	if err != nil {
		return false
	}
	return slices.Contains(s.proxies, peer.Addr().Unmap())
}

// singleIdentityHeader returns the header's only value, or "" when it is
// absent, repeated, empty, oversized, or not plain printable ASCII.
func singleIdentityHeader(header http.Header, name string) string {
	values := header.Values(name)
	if len(values) != 1 || !config.ValidIdentityValue(values[0]) {
		return ""
	}
	return values[0]
}

// verifiedOperator returns the human the auth gateway asserted, or ok=false
// unless every part of the trust contract holds: the exact proxy peer, no
// machine credential, one human kind, the configured issuer, and one subject
// and session. The request Host is not checked: Nebartva is reachable only
// through the reverse proxy, so the exact trusted socket peer is the trust
// boundary, and a Host comparison would only reject aliases, internal names,
// and ports. browser.host still fixes the Origin that CSRF writes require.
func (s *Server) verifiedOperator(request *http.Request) (operator, bool) {
	browser := s.config.Browser
	if browser.Host == "" || browser.Issuer == "" || !s.trustedPeer(request) {
		return operator{}, false
	}
	// The gateway's OIDC browser route forwards no machine credential, so
	// one here means the request did not come through that route.
	for _, name := range []string{"Authorization", "Agent-Session", "Nebartva-Request"} {
		if len(request.Header.Values(name)) > 0 {
			return operator{}, false
		}
	}
	if singleIdentityHeader(request.Header, "X-Auth-Kind") != "human" || singleIdentityHeader(request.Header, "X-Auth-Issuer") != browser.Issuer {
		return operator{}, false
	}
	subject := singleIdentityHeader(request.Header, "X-Auth-Subject")
	session := singleIdentityHeader(request.Header, "X-Auth-Session")
	if subject == "" || session == "" {
		return operator{}, false
	}
	return operator{Principal: store.HumanPrincipal(subject), Subject: subject, Session: session, Name: displayName(request.Header)}, true
}

// parseGroups reads the one X-Auth-Groups header: comma-separated names,
// possibly none, split without trimming. ok is false when it is missing,
// repeated, or malformed (an empty or ill-formed entry, a repeated name, or
// more than 32 names), which breaks the gateway contract.
func parseGroups(header http.Header) (groups []string, ok bool) {
	values := header.Values("X-Auth-Groups")
	if len(values) != 1 || len(values[0]) > maxGroupsHeaderBytes {
		return nil, false
	}
	if values[0] == "" {
		return []string{}, true
	}
	groups = strings.Split(values[0], ",")
	if len(groups) > config.MaxAllowedGroups {
		return nil, false
	}
	for index, group := range groups {
		if !config.ValidGroupName(group) || slices.Contains(groups[:index], group) {
			return nil, false
		}
	}
	return groups, true
}

// displayName strictly percent-decodes one UTF-8 X-Auth-Name ("+" is not a
// space). It returns "" when the header is absent, repeated, over 256 bytes,
// badly encoded, not UTF-8, or contains control or format characters.
func displayName(header http.Header) string {
	values := header.Values("X-Auth-Name")
	if len(values) != 1 || len(values[0]) > maxDisplayNameBytes || !config.ValidIdentityValue(values[0]) {
		return ""
	}
	name, err := url.PathUnescape(values[0])
	if err != nil || name == "" || !utf8.ValidString(name) || strings.TrimSpace(name) != name {
		return ""
	}
	if strings.ContainsFunc(name, func(r rune) bool { return unicode.IsControl(r) || unicode.Is(unicode.Cf, r) }) {
		return ""
	}
	return name
}

// operatorMiddleware admits only verified humans in an allowed group. A
// broken identity or groups header is 401; only a well-formed group list that
// matches no allowed group is 403. An empty allowed list admits nobody.
func (s *Server) operatorMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(response http.ResponseWriter, request *http.Request) {
		identity, ok := s.verifiedOperator(request)
		if !ok {
			writeError(response, http.StatusUnauthorized, "authentication_required")
			return
		}
		groups, ok := parseGroups(request.Header)
		if !ok {
			writeError(response, http.StatusUnauthorized, "authentication_required")
			return
		}
		if !slices.ContainsFunc(groups, func(group string) bool { return slices.Contains(s.config.Browser.AllowedGroups, group) }) {
			writeError(response, http.StatusForbidden, "group_not_allowed")
			return
		}
		ctx := context.WithValue(request.Context(), operatorKey{}, identity)
		// Audit rows key on the principal and record the name beside it.
		ctx = store.WithActorName(ctx, identity.Principal, identity.Name)
		next.ServeHTTP(response, request.WithContext(ctx))
	})
}

// csrfToken binds a write token to the browser origin, the issuer, the
// subject, and the gateway login session, so a token from another session or
// human never authorizes a write. It needs no cookie or server state.
func (s *Server) csrfToken(identity operator, issued time.Time) string {
	stamp := strconv.FormatInt(issued.Unix(), 10)
	return csrfVersion + "." + stamp + "." + base64.RawURLEncoding.EncodeToString(s.csrfMAC(identity, stamp))
}

func (s *Server) csrfMAC(identity operator, stamp string) []byte {
	mac := hmac.New(sha256.New, s.csrfKey)
	for _, field := range []string{"nebartva-operator-csrf", csrfVersion, s.config.Browser.Origin(), s.config.Browser.Issuer, identity.Subject, identity.Session, stamp} {
		var length [4]byte
		binary.BigEndian.PutUint32(length[:], uint32(len(field)))
		mac.Write(length[:])
		mac.Write([]byte(field))
	}
	return mac.Sum(nil)
}

// validCSRF requires an exact same-origin write: one Origin equal to the
// operator origin, no cross-site Fetch Metadata, and one unexpired CSRF token
// minted for this origin, issuer, subject, and login session.
func (s *Server) validCSRF(request *http.Request) bool {
	identity, ok := operatorFrom(request.Context())
	if !ok || len(s.csrfKey) == 0 {
		return false
	}
	if origins := request.Header.Values("Origin"); len(origins) != 1 || origins[0] != s.config.Browser.Origin() {
		return false
	}
	if sites := request.Header.Values("Sec-Fetch-Site"); len(sites) > 1 || (len(sites) == 1 && sites[0] != "same-origin") {
		return false
	}
	tokens := request.Header.Values(csrfHeader)
	if len(tokens) != 1 || len(tokens[0]) > 256 {
		return false
	}
	parts := strings.Split(tokens[0], ".")
	if len(parts) != 3 || parts[0] != csrfVersion {
		return false
	}
	issued, err := strconv.ParseInt(parts[1], 10, 64)
	if err != nil || strconv.FormatInt(issued, 10) != parts[1] {
		return false
	}
	now := time.Now()
	issuedAt := time.Unix(issued, 0)
	if issuedAt.After(now.Add(csrfFutureSkew)) || now.Sub(issuedAt) > csrfLifetime {
		return false
	}
	supplied, err := base64.RawURLEncoding.DecodeString(parts[2])
	if err != nil {
		return false
	}
	return hmac.Equal(supplied, s.csrfMAC(identity, parts[1]))
}
