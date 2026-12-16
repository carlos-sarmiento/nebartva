package requestattestation

import (
	"bytes"
	"crypto"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"strings"
	"time"

	"github.com/carlos-sarmiento/nebartva/internal/signingkey"
)

type protectedHeader struct {
	Algorithm string `json:"alg"`
	KeyID     string `json:"kid"`
	Type      string `json:"typ"`
}

type AgentKeyRegistry interface {
	LookupAgentKeys(agentID string) (enabled bool, keys []crypto.PublicKey, found bool)
}

// PrincipalIssuerRegistry is implemented by agent registries that also know
// principal issuers. When matched is true the issuer alone decides: its keys
// sign for the agent ID, it may assert only runtimeID, and the agent registry
// is never consulted. ok is false when the issuer is disabled or cannot sign
// for this agent ID.
type PrincipalIssuerRegistry interface {
	LookupPrincipalIssuer(agentID string) (keys []crypto.PublicKey, runtimeID string, matched, ok bool)
}

// principalKeys resolves the keys allowed to sign for agentID and, for an
// issuer principal, the only runtime it may assert. Issuer-shaped agent IDs
// that no issuer claims never fall back to the agent registry.
func principalKeys(registry AgentKeyRegistry, agentID string) ([]crypto.PublicKey, string, bool) {
	if issuers, aware := registry.(PrincipalIssuerRegistry); aware {
		if keys, runtimeID, matched, ok := issuers.LookupPrincipalIssuer(agentID); matched {
			return keys, runtimeID, ok && runtimeID != ""
		}
	}
	if !ValidID(agentID) {
		return nil, "", false
	}
	enabled, keys, found := registry.LookupAgentKeys(agentID)
	return keys, "", found && enabled
}

type SignerRegistration struct {
	AllowRelay      bool
	Enabled         bool
	Keys            map[string]crypto.PublicKey
	AllowedAgents   map[string]bool
	AllowedRuntimes map[string]bool
}

type SignerRegistry interface {
	LookupRequestSigner(signerID string) (SignerRegistration, bool)
}

// VerifiedRequest is a verified request attestation. For a relayed
// attestation, Claims, Principal and KeyID describe the nested inbound
// attestation and Relay holds the outer token, which binds the request the
// service observed and owns the replay key.
type VerifiedRequest struct {
	Claims    AttestationClaims
	Principal LocalAssertionClaims
	KeyID     string
	Relay     *VerifiedRelay
	// Service marks a service attestation: Principal is the service
	// principal and Claims.SignerID its replay namespace "service:<name>".
	Service bool
}

type VerifiedRelay struct {
	Claims RelayedAttestationClaims
	KeyID  string
}

// ReplaySignerID is the replay namespace of the token presented to the
// service: the signer ID, or the relay ID prefixed with RelayReplayPrefix.
func (v VerifiedRequest) ReplaySignerID() string {
	if v.Relay != nil {
		return RelayReplayPrefix + v.Relay.Claims.RelayID
	}
	return v.Claims.SignerID
}

// JTI is the replay ID of the token presented to the service.
func (v VerifiedRequest) JTI() string {
	if v.Relay != nil {
		return v.Relay.Claims.JTI
	}
	return v.Claims.JTI
}

// ExpiresAt is the expiry of the token presented to the service.
func (v VerifiedRequest) ExpiresAt() int64 {
	if v.Relay != nil {
		return v.Relay.Claims.ExpiresAt
	}
	return v.Claims.ExpiresAt
}

// Binding is the request binding that must equal the observed request.
func (v VerifiedRequest) Binding() RequestBinding {
	if v.Relay != nil {
		return v.Relay.Claims.Request
	}
	return v.Claims.Request
}

// KeyID is the kid of an agent, issuer, or signer public key; see
// signingkey.KeyID.
func KeyID(publicKey crypto.PublicKey) string { return signingkey.KeyID(publicKey) }

func SignLocalAssertion(privateKey crypto.Signer, claims LocalAssertionClaims) (string, error) {
	if err := ValidateLocalClaims(claims); err != nil {
		return "", err
	}
	return sign(privateKey, signingkey.SignerKeyID(privateKey), LocalAssertionType, claims)
}

func SignApprovalProof(privateKey crypto.Signer, claims ApprovalProofClaims) (string, error) {
	if err := ValidateApprovalProofClaims(claims); err != nil {
		return "", err
	}
	return sign(privateKey, signingkey.SignerKeyID(privateKey), ApprovalProofType, claims)
}

func SignAttestation(privateKey crypto.Signer, keyID string, claims AttestationClaims) (string, error) {
	if err := ValidateAttestationClaims(claims); err != nil || keyID == "" {
		return "", ErrInvalid
	}
	return sign(privateKey, keyID, AttestationType, claims)
}

func SignRelayedAttestation(privateKey crypto.Signer, claims RelayedAttestationClaims) (string, error) {
	if err := ValidateRelayedClaims(claims); err != nil {
		return "", ErrInvalid
	}
	token, err := sign(privateKey, signingkey.SignerKeyID(privateKey), RelayedType, claims)
	if err != nil || len(token) > MaximumRelayedCompactBytes {
		return "", ErrInvalid
	}
	return token, nil
}

// sign writes the JWS header alg from the key's own type.
func sign(privateKey crypto.Signer, keyID, tokenType string, claims any) (string, error) {
	algorithm := signingkey.SignerAlgorithm(privateKey)
	if algorithm == "" || keyID == "" {
		return "", ErrInvalid
	}
	header, err := json.Marshal(protectedHeader{Algorithm: algorithm, KeyID: keyID, Type: tokenType})
	if err != nil {
		return "", err
	}
	payload, err := json.Marshal(claims)
	if err != nil {
		return "", err
	}
	headerPart := base64.RawURLEncoding.EncodeToString(header)
	payloadPart := base64.RawURLEncoding.EncodeToString(payload)
	input := headerPart + "." + payloadPart
	signature, err := signingkey.Sign(privateKey, []byte(input))
	if err != nil {
		return "", ErrInvalid
	}
	return input + "." + base64.RawURLEncoding.EncodeToString(signature), nil
}

func VerifyLocalAssertion(token string, registry AgentKeyRegistry, now time.Time, futureSkew time.Duration) (LocalAssertionClaims, string, error) {
	header, payload, input, signature, err := decode(token, LocalAssertionType, MaximumCompactBytes)
	if err != nil {
		return LocalAssertionClaims{}, "", err
	}
	var claims LocalAssertionClaims
	if strictCanonical(payload, &claims) != nil || ValidateLocalClaims(claims) != nil {
		return LocalAssertionClaims{}, "", ErrInvalid
	}
	keys, runtimeID, found := principalKeys(registry, claims.AgentID)
	if !found || (runtimeID != "" && claims.RuntimeID != runtimeID) {
		return LocalAssertionClaims{}, "", ErrInvalid
	}
	verified := false
	for _, key := range keys {
		if KeyID(key) == header.KeyID && signingkey.Verify(key, header.Algorithm, input, signature) {
			verified = true
		}
	}
	if !verified || now.IsZero() || now.Unix() < claims.IssuedAt-int64(futureSkew/time.Second) || now.Unix() >= claims.ExpiresAt {
		return LocalAssertionClaims{}, "", ErrInvalid
	}
	return claims, header.KeyID, nil
}

func VerifyApprovalProof(token string, registry AgentKeyRegistry, now time.Time, futureSkew time.Duration) (ApprovalProofClaims, string, error) {
	header, payload, input, signature, err := decode(token, ApprovalProofType, MaximumCompactBytes)
	if err != nil {
		return ApprovalProofClaims{}, "", err
	}
	var claims ApprovalProofClaims
	if strictCanonical(payload, &claims) != nil || ValidateApprovalProofClaims(claims) != nil {
		return ApprovalProofClaims{}, "", ErrInvalid
	}
	keys, runtimeID, found := principalKeys(registry, claims.AgentID)
	if !found || (runtimeID != "" && claims.RuntimeID != runtimeID) {
		return ApprovalProofClaims{}, "", ErrInvalid
	}
	verified := false
	for _, key := range keys {
		if KeyID(key) == header.KeyID && signingkey.Verify(key, header.Algorithm, input, signature) {
			verified = true
		}
	}
	if !verified || now.IsZero() || now.Unix() < claims.IssuedAt-int64(futureSkew/time.Second) || now.Unix() >= claims.ExpiresAt {
		return ApprovalProofClaims{}, "", ErrInvalid
	}
	return claims, header.KeyID, nil
}

func VerifyAttestation(token string, signers SignerRegistry, agents AgentKeyRegistry, serviceID string, now time.Time, futureSkew time.Duration) (VerifiedRequest, error) {
	header, payload, input, signature, err := decode(token, AttestationType, MaximumCompactBytes)
	if err != nil {
		return VerifiedRequest{}, err
	}
	var claims AttestationClaims
	if strictCanonical(payload, &claims) != nil || ValidateAttestationClaims(claims) != nil || claims.ServiceID != serviceID {
		return VerifiedRequest{}, ErrInvalid
	}
	registration, found := signers.LookupRequestSigner(claims.SignerID)
	key, keyFound := registration.Keys[header.KeyID]
	if !found || !registration.Enabled || !keyFound || !signingkey.Verify(key, header.Algorithm, input, signature) || now.IsZero() || now.Unix() < claims.IssuedAt-int64(futureSkew/time.Second) || now.Unix() >= claims.ExpiresAt {
		return VerifiedRequest{}, ErrInvalid
	}
	principal, _, err := VerifyLocalAssertion(claims.Assertion, agents, now, futureSkew)
	if err != nil || (len(registration.AllowedAgents) != 0 && !registration.AllowedAgents[principal.AgentID]) || !registration.AllowedRuntimes[principal.RuntimeID] {
		return VerifiedRequest{}, ErrInvalid
	}
	return VerifiedRequest{Claims: claims, Principal: principal, KeyID: header.KeyID}, nil
}

// VerifyRelayedAttestation verifies a relayed attestation presented to
// serviceID. The relay must be enabled, sign with a registered key, and be
// explicitly allowed to relay; the outer token must be fresh at now. The
// inbound attestation is verified for the service matching the relay's signer ID as of the
// outer token's iat, so the relay must have minted it while the inbound
// attestation and its nested local assertion were valid. The inbound binding
// is not compared with the observed request and its jti is not claimed again; the caller must confirm
// that the relay's inbound service already consumed it.
func VerifyRelayedAttestation(token string, signers SignerRegistry, agents AgentKeyRegistry, serviceID string, now time.Time, futureSkew time.Duration) (VerifiedRequest, error) {
	header, payload, input, signature, err := decode(token, RelayedType, MaximumRelayedCompactBytes)
	if err != nil {
		return VerifiedRequest{}, err
	}
	var claims RelayedAttestationClaims
	if strictCanonical(payload, &claims) != nil || ValidateRelayedClaims(claims) != nil || claims.ServiceID != serviceID {
		return VerifiedRequest{}, ErrInvalid
	}
	registration, found := signers.LookupRequestSigner(claims.RelayID)
	key, keyFound := registration.Keys[header.KeyID]
	if !found || !registration.Enabled || !keyFound || !registration.AllowRelay || claims.RelayID == AuthorityServiceID || claims.RelayID == serviceID || !signingkey.Verify(key, header.Algorithm, input, signature) || now.IsZero() || now.Unix() < claims.IssuedAt-int64(futureSkew/time.Second) || now.Unix() >= claims.ExpiresAt {
		return VerifiedRequest{}, ErrInvalid
	}
	inbound, err := VerifyAttestation(claims.Inbound, signers, agents, claims.RelayID, time.Unix(claims.IssuedAt, 0).UTC(), futureSkew)
	if err != nil {
		return VerifiedRequest{}, ErrInvalid
	}
	inbound.Relay = &VerifiedRelay{Claims: claims, KeyID: header.KeyID}
	return inbound, nil
}

// TokenType returns the typ of a request-attestation-family compact JWS
// after strictly decoding its protected header. It does not verify anything.
func TokenType(token string) (string, error) {
	if token == "" || len(token) > MaximumRelayedCompactBytes || strings.TrimSpace(token) != token {
		return "", ErrInvalid
	}
	headerPart, _, found := strings.Cut(token, ".")
	if !found {
		return "", ErrInvalid
	}
	header, err := decodeHeader(headerPart)
	if err != nil {
		return "", err
	}
	return header.Type, nil
}

func decodeHeader(part string) (protectedHeader, error) {
	headerBytes, err := decodePart(part)
	if err != nil {
		return protectedHeader{}, err
	}
	var header protectedHeader
	if strictCanonical(headerBytes, &header) != nil || signingkey.SignatureSize(header.Algorithm) == 0 || header.KeyID == "" || len(header.KeyID) > 128 {
		return protectedHeader{}, ErrInvalid
	}
	return header, nil
}

func decode(token, expectedType string, maximum int) (protectedHeader, []byte, []byte, []byte, error) {
	if token == "" || len(token) > maximum || strings.TrimSpace(token) != token {
		return protectedHeader{}, nil, nil, nil, ErrInvalid
	}
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		return protectedHeader{}, nil, nil, nil, ErrInvalid
	}
	header, err := decodeHeader(parts[0])
	if err != nil || header.Type != expectedType {
		return protectedHeader{}, nil, nil, nil, ErrInvalid
	}
	payload, err := decodePart(parts[1])
	if err != nil {
		return protectedHeader{}, nil, nil, nil, err
	}
	signature, err := decodePart(parts[2])
	if err != nil || len(signature) != signingkey.SignatureSize(header.Algorithm) {
		return protectedHeader{}, nil, nil, nil, ErrInvalid
	}
	return header, payload, []byte(parts[0] + "." + parts[1]), signature, nil
}

func decodePart(value string) ([]byte, error) {
	if value == "" || strings.Contains(value, "=") {
		return nil, ErrInvalid
	}
	decoded, err := base64.RawURLEncoding.DecodeString(value)
	if err != nil || base64.RawURLEncoding.EncodeToString(decoded) != value {
		return nil, ErrInvalid
	}
	return decoded, nil
}

func strictCanonical(data []byte, destination any) error {
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()
	if decoder.Decode(destination) != nil {
		return ErrInvalid
	}
	var extra any
	if !errors.Is(decoder.Decode(&extra), io.EOF) {
		return ErrInvalid
	}
	canonical, err := json.Marshal(destination)
	if err != nil || !bytes.Equal(canonical, data) {
		return ErrInvalid
	}
	return nil
}
