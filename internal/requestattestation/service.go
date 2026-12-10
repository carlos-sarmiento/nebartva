package requestattestation

import (
	"crypto/mldsa"
	"crypto/sha256"
	"encoding/base64"
	"regexp"
	"strings"
	"time"
)

// Service identities are first-party services that call Nebartva-protected
// services as themselves. They are not agents: they have no session, runtime,
// local signer, or approval channel. Each holds its own ML-DSA-65 key and
// signs a service attestation for every request.
const (
	ServiceAttestationVersion = "nebartva.service-identity.v1"
	ServiceAttestationType    = "nebartva-service-identity+jws"
	ServiceAlgorithm          = "ML-DSA-65"
	// ServiceIdentityPrefix is reserved: no principal issuer or registered
	// agent may use it.
	ServiceIdentityPrefix = "service."
	// ServiceRuntimeID is the runtime every service identity reports.
	ServiceRuntimeID = "service"
	// ServiceSessionPrefix forms a service identity's fixed session ID and
	// replay namespace. Signer IDs cannot contain a colon, so neither collides.
	ServiceSessionPrefix = "service:"
	// ServicePublicKeySize and ServiceSignatureSize are the ML-DSA-65 sizes.
	ServicePublicKeySize = 1952
	ServiceSignatureSize = 3309
)

var serviceNamePattern = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,63}$`)

// ValidServiceName reports whether name may follow ServiceIdentityPrefix.
func ValidServiceName(name string) bool { return serviceNamePattern.MatchString(name) }

// ServiceIdentityName returns the name of a service identity ID, and false
// for anything else.
func ServiceIdentityName(principalID string) (string, bool) {
	name, found := strings.CutPrefix(principalID, ServiceIdentityPrefix)
	return name, found && ValidServiceName(name)
}

// IsServiceIdentityID reports whether id is in the reserved service.
// namespace, whether or not it is well formed.
func IsServiceIdentityID(id string) bool { return strings.HasPrefix(id, ServiceIdentityPrefix) }

// ServiceClaims is the nebartva.service-identity.v1 payload. Member order
// is the canonical order.
type ServiceClaims struct {
	Version    string         `json:"version"`
	IdentityID string         `json:"identity_id"`
	ServiceID  string         `json:"aud"`
	Request    RequestBinding `json:"request"`
	JTI        string         `json:"jti"`
	IssuedAt   int64          `json:"iat"`
	ExpiresAt  int64          `json:"exp"`
}

func (ServiceClaims) String() string   { return "[REDACTED service attestation claims]" }
func (ServiceClaims) GoString() string { return "[REDACTED service attestation claims]" }

func ValidateServiceClaims(claims ServiceClaims) error {
	if _, ok := ServiceIdentityName(claims.IdentityID); !ok || claims.Version != ServiceAttestationVersion || !ValidID(claims.ServiceID) || len(claims.JTI) < 22 || len(claims.JTI) > 128 || claims.IssuedAt <= 0 || claims.ExpiresAt <= claims.IssuedAt || claims.ExpiresAt-claims.IssuedAt > MaximumAttestationLifetimeSeconds {
		return ErrInvalid
	}
	return ValidateBinding(claims.Request)
}

// ServiceIdentity is one registered service identity.
type ServiceIdentity struct {
	Enabled bool
	// Keys maps each key ID to its public key.
	Keys map[string]*mldsa.PublicKey
}

type ServiceIdentityRegistry interface {
	LookupServiceIdentity(principalID string) (ServiceIdentity, bool)
}

// ParseServicePublicKey decodes an unpadded base64url raw ML-DSA-65 public key.
func ParseServicePublicKey(encoded string) (*mldsa.PublicKey, error) {
	raw, err := decodePart(encoded)
	if err != nil || len(raw) != ServicePublicKeySize {
		return nil, ErrInvalid
	}
	key, err := mldsa.NewPublicKey(mldsa.MLDSA65(), raw)
	if err != nil {
		return nil, ErrInvalid
	}
	return key, nil
}

// ServiceKeyID is "sha256:" and the unpadded base64url SHA-256 of the raw
// public key.
func ServiceKeyID(key *mldsa.PublicKey) string {
	digest := sha256.Sum256(key.Bytes())
	return "sha256:" + base64.RawURLEncoding.EncodeToString(digest[:])
}

// VerifyServiceAttestation verifies a service attestation presented to
// serviceID: registered and enabled principal, enabled key matching kid,
// signature, freshness, and audience. The caller compares the binding with
// the observed request and claims the replay ID. The verified request reports
// the principal with the fixed session ID "service:<name>" and runtime
// "service", and replays under that session ID.
func VerifyServiceAttestation(token string, registry ServiceIdentityRegistry, serviceID string, now time.Time, futureSkew time.Duration) (VerifiedRequest, error) {
	if registry == nil || token == "" || len(token) > MaximumCompactBytes || strings.TrimSpace(token) != token {
		return VerifiedRequest{}, ErrInvalid
	}
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		return VerifiedRequest{}, ErrInvalid
	}
	header, err := decodeHeader(parts[0])
	if err != nil || header.Algorithm != ServiceAlgorithm || header.Type != ServiceAttestationType {
		return VerifiedRequest{}, ErrInvalid
	}
	payload, err := decodePart(parts[1])
	if err != nil {
		return VerifiedRequest{}, ErrInvalid
	}
	signature, err := decodePart(parts[2])
	if err != nil || len(signature) != ServiceSignatureSize {
		return VerifiedRequest{}, ErrInvalid
	}
	var claims ServiceClaims
	if strictCanonical(payload, &claims) != nil || ValidateServiceClaims(claims) != nil || claims.ServiceID != serviceID {
		return VerifiedRequest{}, ErrInvalid
	}
	principal, found := registry.LookupServiceIdentity(claims.IdentityID)
	key, keyFound := principal.Keys[header.KeyID]
	if !found || !principal.Enabled || !keyFound || mldsa.Verify(key, []byte(parts[0]+"."+parts[1]), signature, nil) != nil || now.IsZero() || now.Unix() < claims.IssuedAt-int64(futureSkew/time.Second) || now.Unix() >= claims.ExpiresAt {
		return VerifiedRequest{}, ErrInvalid
	}
	name, _ := ServiceIdentityName(claims.IdentityID)
	sessionID := ServiceSessionPrefix + name
	return VerifiedRequest{
		Claims:    AttestationClaims{Version: claims.Version, SignerID: sessionID, ServiceID: claims.ServiceID, Request: claims.Request, JTI: claims.JTI, IssuedAt: claims.IssuedAt, ExpiresAt: claims.ExpiresAt},
		Principal: LocalAssertionClaims{Version: claims.Version, AgentID: claims.IdentityID, SessionID: sessionID, RuntimeID: ServiceRuntimeID, IssuedAt: claims.IssuedAt, ExpiresAt: claims.ExpiresAt, Audience: claims.ServiceID},
		KeyID:     header.KeyID,
		Service:   true,
	}, nil
}
