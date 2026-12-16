package identity

import (
	"bytes"
	"crypto"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/carlos-sarmiento/nebartva/internal/principal"
	"github.com/carlos-sarmiento/nebartva/internal/signingkey"
)

// maxTokenBytes fits an ML-DSA-65 token, whose signature alone is 4412
// base64url characters.
const maxTokenBytes = 8192

var (
	ErrRequired      = errors.New("agent_token_required")
	ErrInvalid       = errors.New("agent_token_invalid")
	ErrTooOld        = errors.New("agent_token_too_old")
	ErrNotRegistered = errors.New("agent_not_registered")
	ErrDisabled      = errors.New("agent_disabled")
)

// The legacy V1 token has a fixed protected header with no kid, chosen by
// the key type: {"alg":"ML-DSA-65"} for ML-DSA-65 keys, and the deprecated
// {"alg":"EdDSA"} for Ed25519 keys, accepted only until existing runtimes
// migrate.
var fixedHeaders = map[string][]byte{
	signingkey.AlgorithmMLDSA65: []byte(`{"alg":"ML-DSA-65"}`),
	signingkey.AlgorithmEdDSA:   []byte(`{"alg":"EdDSA"}`),
}

func headerAlgorithm(header []byte) string {
	for algorithm, fixed := range fixedHeaders {
		if bytes.Equal(header, fixed) {
			return algorithm
		}
	}
	return ""
}

type Claims struct {
	AgentID   string `json:"agent_id"`
	SessionID string `json:"session_id"`
	IssuedAt  int64  `json:"iat"`
}

type Principal struct {
	AgentID            string
	SessionFingerprint string
	IssuedAt           time.Time
}

type Agent struct {
	Enabled bool
	Keys    []crypto.PublicKey
}

type Registry interface {
	LookupAgent(agentID string) (Agent, bool)
}

type Verifier struct {
	Registry       Registry
	FingerprintKey []byte
	MaxAge         time.Duration
	FutureSkew     time.Duration
	Now            func() time.Time
}

func (v *Verifier) Verify(token string) (Principal, error) {
	if token == "" {
		return Principal{}, ErrRequired
	}
	if len(token) > maxTokenBytes || strings.TrimSpace(token) != token {
		return Principal{}, ErrInvalid
	}
	for _, character := range []byte(token) {
		if character < 0x21 || character > 0x7e {
			return Principal{}, ErrInvalid
		}
	}
	segments := strings.Split(token, ".")
	if len(segments) != 3 {
		return Principal{}, ErrInvalid
	}
	header, err := decodeCanonicalSegment(segments[0])
	algorithm := headerAlgorithm(header)
	if err != nil || algorithm == "" {
		return Principal{}, ErrInvalid
	}
	payload, err := decodeCanonicalSegment(segments[1])
	if err != nil {
		return Principal{}, ErrInvalid
	}
	claims, err := decodeClaims(payload)
	if err != nil {
		return Principal{}, ErrInvalid
	}
	agent, found := v.Registry.LookupAgent(claims.AgentID)
	if !found {
		return Principal{}, ErrNotRegistered
	}
	if !agent.Enabled {
		return Principal{}, ErrDisabled
	}
	signature, err := decodeCanonicalSegment(segments[2])
	if err != nil || len(signature) != signingkey.SignatureSize(algorithm) {
		return Principal{}, ErrInvalid
	}
	signed := []byte(segments[0] + "." + segments[1])
	verified := false
	for _, key := range agent.Keys {
		verified = verified || signingkey.Verify(key, algorithm, signed, signature)
	}
	if !verified {
		return Principal{}, ErrInvalid
	}
	now := time.Now().UTC()
	if v.Now != nil {
		now = v.Now().UTC()
	}
	issuedAt := time.Unix(claims.IssuedAt, 0).UTC()
	if issuedAt.After(now.Add(v.FutureSkew)) {
		return Principal{}, ErrInvalid
	}
	if now.Sub(issuedAt) > v.MaxAge {
		return Principal{}, ErrTooOld
	}
	return Principal{
		AgentID:            claims.AgentID,
		SessionFingerprint: Fingerprint(v.FingerprintKey, claims.SessionID),
		IssuedAt:           issuedAt,
	}, nil
}

// Sign mints a legacy V1 token with the fixed header of the key's type.
func Sign(privateKey crypto.Signer, claims Claims) (string, error) {
	fixed := fixedHeaders[signingkey.SignerAlgorithm(privateKey)]
	if fixed == nil {
		return "", ErrInvalid
	}
	payload, err := json.Marshal(claims)
	if err != nil {
		return "", err
	}
	if _, err := decodeClaims(payload); err != nil {
		return "", err
	}
	headerSegment := base64.RawURLEncoding.EncodeToString(fixed)
	payloadSegment := base64.RawURLEncoding.EncodeToString(payload)
	signed := headerSegment + "." + payloadSegment
	signature, err := signingkey.Sign(privateKey, []byte(signed))
	if err != nil {
		return "", ErrInvalid
	}
	return signed + "." + base64.RawURLEncoding.EncodeToString(signature), nil
}

func Fingerprint(key []byte, sessionID string) string {
	mac := hmac.New(sha256.New, key)
	_, _ = mac.Write([]byte(sessionID))
	return base64.RawURLEncoding.EncodeToString(mac.Sum(nil))
}

func decodeCanonicalSegment(segment string) ([]byte, error) {
	if segment == "" || strings.Contains(segment, "=") {
		return nil, ErrInvalid
	}
	decoded, err := base64.RawURLEncoding.DecodeString(segment)
	if err != nil || base64.RawURLEncoding.EncodeToString(decoded) != segment {
		return nil, ErrInvalid
	}
	return decoded, nil
}

func decodeClaims(payload []byte) (Claims, error) {
	decoder := json.NewDecoder(bytes.NewReader(payload))
	decoder.DisallowUnknownFields()
	var claims Claims
	if err := decoder.Decode(&claims); err != nil {
		return Claims{}, ErrInvalid
	}
	if decoder.More() {
		return Claims{}, ErrInvalid
	}
	canonical, err := json.Marshal(claims)
	if err != nil || !bytes.Equal(canonical, payload) {
		return Claims{}, ErrInvalid
	}
	if claims.AgentID == "" || (len(claims.AgentID) > 64 && !principal.IsIssued(claims.AgentID)) || claims.SessionID == "" || len(claims.SessionID) > 512 || claims.IssuedAt <= 0 {
		return Claims{}, fmt.Errorf("%w: invalid claims", ErrInvalid)
	}
	return claims, nil
}
