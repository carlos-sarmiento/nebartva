package config

import (
	"errors"
	"time"

	"github.com/carlos-sarmiento/nebartva/internal/duration"
)

// Policy is the operator-managed part of the configuration. Startup imports
// it once from YAML; after that it lives in the database, is edited in the
// operator UI, and replaces the corresponding YAML fields at runtime. Secrets,
// listeners, the data directory, the public origin and the browser identity
// profile stay in YAML: they are trust roots or need a restart anyway.
type Policy struct {
	RequestSigners             []RequestSignerConfig   `json:"request_signers"`
	PrincipalIssuers           []PrincipalIssuerConfig `json:"principal_issuers"`
	IkatApproverUserIDs        []string                `json:"ikat_approver_user_ids"`
	AuditExcludedEventServices []string                `json:"audit_excluded_event_services"`
	RejectAgentScopeChecks     bool                    `json:"reject_agent_scope_checks"`
	Requests                   PolicyRequests          `json:"requests"`
}

// PolicyRequests carries the request limits in whole seconds and bytes.
// LifetimeSeconds 0 means pending requests never expire on their own.
// ValidationTimeoutSeconds 0 means the 30s default.
type PolicyRequests struct {
	LifetimeSeconds          int64 `json:"lifetime_seconds"`
	MaximumPurposeBytes      int   `json:"maximum_purpose_bytes"`
	MaximumPayloadBytes      int   `json:"maximum_payload_bytes"`
	MaximumPayloadDepth      int   `json:"maximum_payload_depth"`
	MaximumApprovalOptions   int   `json:"maximum_approval_options"`
	ValidationTimeoutSeconds int64 `json:"validation_timeout_seconds"`
}

// ErrIkatNotConfigured refuses Ikat approvers when no Ikat channel exists.
var ErrIkatNotConfigured = errors.New("channels.ikat is not configured, so it has no approvers")

// Policy extracts the operator-managed fields from a loaded configuration.
func (c *Config) Policy() Policy {
	p := Policy{
		RequestSigners:             []RequestSignerConfig{},
		PrincipalIssuers:           append([]PrincipalIssuerConfig{}, c.PrincipalIssuers...),
		IkatApproverUserIDs:        []string{},
		AuditExcludedEventServices: append([]string{}, c.Audit.ExcludedEventServices...),
		RejectAgentScopeChecks:     c.Authorization.RejectAgentScopeChecks,
	}
	if c.RequestAttestation != nil {
		p.RequestSigners = append(p.RequestSigners, c.RequestAttestation.Signers...)
	}
	if c.Channels.Ikat != nil {
		p.IkatApproverUserIDs = append(p.IkatApproverUserIDs, c.Channels.Ikat.ApproverUserIDs...)
	}
	lifetime, _ := c.Requests.Lifetime.WholeSeconds()
	p.Requests = PolicyRequests{
		LifetimeSeconds:        lifetime,
		MaximumPurposeBytes:    c.Requests.MaximumPurposeBytes,
		MaximumPayloadBytes:    c.Requests.MaximumPayloadBytes,
		MaximumPayloadDepth:    c.Requests.MaximumPayloadDepth,
		MaximumApprovalOptions: c.Requests.MaximumApprovalOptions,
	}
	if c.Requests.ValidationTimeout != nil {
		p.Requests.ValidationTimeoutSeconds, _ = c.Requests.ValidationTimeout.WholeSeconds()
	}
	for i := range p.RequestSigners {
		p.RequestSigners[i] = p.RequestSigners[i].clone()
	}
	for i := range p.PrincipalIssuers {
		p.PrincipalIssuers[i].PublicKeys = append([]string{}, p.PrincipalIssuers[i].PublicKeys...)
	}
	return p
}

// WithPolicy returns a copy of c with the policy fields replaced and the
// whole result validated as startup would validate it, including the
// registry references against agents and services. The receiver is not
// modified. Request signers need the request_attestation block (its replay
// key is a YAML secret), and approvers need the Ikat channel.
func (c *Config) WithPolicy(p Policy, agents []AgentConfig, services []ServiceConfig) (*Config, error) {
	next, err := c.ApplyPolicy(p)
	if err != nil {
		return nil, err
	}
	if err := next.Validate(); err != nil {
		return nil, err
	}
	if err := next.ValidateAgentReferences(agents); err != nil {
		return nil, err
	}
	if err := next.ValidateServiceReferences(services); err != nil {
		return nil, err
	}
	return next, nil
}

// ApplyPolicy returns a copy of c with the policy fields replaced, without
// validating the result. Startup uses it for the stored policy before its
// own registry checks; every operator change goes through WithPolicy.
func (c *Config) ApplyPolicy(p Policy) (*Config, error) {
	next := *c
	if c.RequestAttestation != nil {
		attestation := *c.RequestAttestation
		attestation.Signers = make([]RequestSignerConfig, 0, len(p.RequestSigners))
		for _, signer := range p.RequestSigners {
			attestation.Signers = append(attestation.Signers, signer.clone())
		}
		next.RequestAttestation = &attestation
	} else if len(p.RequestSigners) > 0 {
		return nil, errors.New("request signers need the request_attestation block, with its replay_fingerprint_key, in configuration")
	}
	next.PrincipalIssuers = make([]PrincipalIssuerConfig, 0, len(p.PrincipalIssuers))
	for _, issuer := range p.PrincipalIssuers {
		issuer.PublicKeys = append([]string{}, issuer.PublicKeys...)
		next.PrincipalIssuers = append(next.PrincipalIssuers, issuer)
	}
	if c.Channels.Ikat != nil {
		ikat := *c.Channels.Ikat
		ikat.ApproverUserIDs = append([]string{}, p.IkatApproverUserIDs...)
		next.Channels.Ikat = &ikat
	} else if len(p.IkatApproverUserIDs) > 0 {
		return nil, ErrIkatNotConfigured
	}
	next.Audit.ExcludedEventServices = append([]string{}, p.AuditExcludedEventServices...)
	next.Authorization.RejectAgentScopeChecks = p.RejectAgentScopeChecks
	if p.Requests.LifetimeSeconds < 0 || p.Requests.ValidationTimeoutSeconds < 0 {
		return nil, errors.New("request durations must not be negative")
	}
	next.Requests.Lifetime = duration.Duration(time.Duration(p.Requests.LifetimeSeconds) * time.Second)
	next.Requests.MaximumPurposeBytes = p.Requests.MaximumPurposeBytes
	next.Requests.MaximumPayloadBytes = p.Requests.MaximumPayloadBytes
	next.Requests.MaximumPayloadDepth = p.Requests.MaximumPayloadDepth
	next.Requests.MaximumApprovalOptions = p.Requests.MaximumApprovalOptions
	next.Requests.ValidationTimeout = nil
	if p.Requests.ValidationTimeoutSeconds > 0 {
		timeout := duration.Duration(time.Duration(p.Requests.ValidationTimeoutSeconds) * time.Second)
		next.Requests.ValidationTimeout = &timeout
	}
	return &next, nil
}

func (s RequestSignerConfig) clone() RequestSignerConfig {
	s.PublicKeys = append([]string{}, s.PublicKeys...)
	s.AllowedAgents = append([]string{}, s.AllowedAgents...)
	s.AllowedRuntimes = append([]string{}, s.AllowedRuntimes...)
	return s
}
