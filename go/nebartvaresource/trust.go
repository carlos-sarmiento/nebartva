package nebartvaresource

import (
	"crypto/tls"
	"crypto/x509"
	_ "embed"
	"net/http"
)

// TrustRootsVersion is the date of the pinned Mozilla CA bundle snapshot
// (curl's cacert-<date>.pem).
const TrustRootsVersion = "2026-11-05"

//go:embed mozilla_roots.pem
var trustRootsPEM string

// TrustRootsPEM returns the pinned Mozilla CA bundle, byte for byte as
// published. The authority transport trusts these roots and nothing from the
// platform's store; ca_file adds to them.
func TrustRootsPEM() string { return trustRootsPEM }

// trustTransport clones the default transport with exactly the pinned roots
// plus the certificates in caPEM (already checked by [CheckCAPEM]).
func trustTransport(caPEM []byte) http.RoundTripper {
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM([]byte(trustRootsPEM)) {
		panic("nebartva: the embedded trust roots do not parse")
	}
	if len(caPEM) > 0 {
		pool.AppendCertsFromPEM(caPEM)
	}
	base, ok := http.DefaultTransport.(*http.Transport)
	if !ok {
		base = &http.Transport{}
	}
	transport := base.Clone()
	transport.TLSClientConfig = &tls.Config{MinVersion: tls.VersionTLS12, RootCAs: pool}
	return transport
}
