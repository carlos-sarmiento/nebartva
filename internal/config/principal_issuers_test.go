package config

import (
	"strings"
	"testing"
)

const (
	testKey      = "MDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDA"
	otherTestKey = "MTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTE"
)

func issuerTestServices() []ServiceConfig {
	service := func(id string) ServiceConfig {
		return ServiceConfig{ID: id, DisplayName: id, Enabled: true, ServiceTokens: []Secret{Secret(id + "-service-credential-at-least-32-bytes")}, CallbackOrigin: "https://" + id + ".example.test", ValidationCallbackToken: Secret(id + "-callback-credential-at-least-32-bytes")}
	}
	return []ServiceConfig{service("ilekun"), service("inventory"), service("wiki")}
}

func TestPrincipalIssuerValidation(t *testing.T) {
	valid := PrincipalIssuerConfig{ID: "ilekun", Enabled: true, PublicKeys: []string{testKey}, AgentIDPrefix: "ilekun.", RuntimeID: "ilekun"}
	accepted := Config{PrincipalIssuers: []PrincipalIssuerConfig{valid}, Agents: []AgentConfig{{ID: "agent-a", Enabled: true, PublicKeys: []string{otherTestKey}}}}
	if err := accepted.Validate(); err != nil && strings.Contains(err.Error(), "principal issuer") {
		t.Fatalf("valid issuer rejected: %v", err)
	}
	for name, test := range map[string]struct {
		mutate func(*Config)
		want   string
	}{
		"missing prefix":     {func(c *Config) { c.PrincipalIssuers[0].AgentIDPrefix = "" }, "agent_id_prefix must be"},
		"prefix without dot": {func(c *Config) { c.PrincipalIssuers[0].AgentIDPrefix = "ilekun" }, "agent_id_prefix must be"},
		"prefix two dots":    {func(c *Config) { c.PrincipalIssuers[0].AgentIDPrefix = "ile.kun." }, "agent_id_prefix must be"},
		"prefix uppercase":   {func(c *Config) { c.PrincipalIssuers[0].AgentIDPrefix = "Ilekun." }, "agent_id_prefix must be"},
		"missing runtime":    {func(c *Config) { c.PrincipalIssuers[0].RuntimeID = "" }, "requires a valid runtime_id"},
		"invalid runtime":    {func(c *Config) { c.PrincipalIssuers[0].RuntimeID = "-ilekun" }, "requires a valid runtime_id"},
		"missing keys":       {func(c *Config) { c.PrincipalIssuers[0].PublicKeys = nil }, "at least one public key"},
		"invalid key":        {func(c *Config) { c.PrincipalIssuers[0].PublicKeys = []string{"short"} }, "invalid public key (ML-DSA-65, or deprecated Ed25519)"},
		"invalid id":         {func(c *Config) { c.PrincipalIssuers[0].ID = "Ilekun" }, "unique valid id"},
		"duplicate id":       {func(c *Config) { c.PrincipalIssuers = append(c.PrincipalIssuers, valid) }, "unique valid id"},
		"duplicate prefix": {func(c *Config) {
			other := valid
			other.ID = "other"
			c.PrincipalIssuers = append(c.PrincipalIssuers, other)
		}, "overlapping agent_id_prefix"},
		"agent uses prefix": {func(c *Config) {
			c.Agents = append(c.Agents, AgentConfig{ID: "ilekun.claude", Enabled: true, PublicKeys: []string{testKey}})
		}, `agent "ilekun.claude" uses principal issuer`},
		"agent exact prefix": {func(c *Config) {
			c.Agents = append(c.Agents, AgentConfig{ID: "ilekun.", Enabled: true, PublicKeys: []string{testKey}})
		}, "uses principal issuer"},
		"unrelated agent dot": {func(c *Config) {
			c.Agents = append(c.Agents, AgentConfig{ID: "other.claude", Enabled: true, PublicKeys: []string{testKey}})
		}, `agent "other.claude" must have a unique valid id`},
	} {
		t.Run(name, func(t *testing.T) {
			cfg := Config{PrincipalIssuers: []PrincipalIssuerConfig{valid}, Agents: []AgentConfig{{ID: "agent-a", Enabled: true, PublicKeys: []string{otherTestKey}}}}
			cfg.PrincipalIssuers[0].PublicKeys = append([]string(nil), valid.PublicKeys...)
			test.mutate(&cfg)
			if err := cfg.Validate(); err == nil || !strings.Contains(err.Error(), test.want) {
				t.Fatalf("error=%v, want %q", err, test.want)
			}
		})
	}
}

func TestRelaySignerRequiresMatchingService(t *testing.T) {
	for _, id := range []string{"ilekun", "missing", "nebartva"} {
		cfg := Config{RequestAttestation: &RequestAttestationConfig{Signers: []RequestSignerConfig{{ID: id, AllowRelay: true}}}}
		err := cfg.ValidateServiceReferences(issuerTestServices())
		if (err == nil) != (id == "ilekun") {
			t.Fatalf("signer %q: %v", id, err)
		}
		cfg.RequestAttestation.Signers[0].AllowRelay = false
		if err := cfg.ValidateServiceReferences(nil); err != nil {
			t.Fatal(err)
		}
	}
}
