package config

import (
	"strings"
	"testing"
)

func TestApprovalReaderValidationIsScopedAndRoleSeparated(t *testing.T) {
	token := Secret(strings.Repeat("r", 32))
	base := func() *Config {
		return &Config{ApprovalReaders: ApprovalReaders{"wallboard": {Token: token}}, Services: []ServiceConfig{{ID: "fixture", ServiceTokens: []Secret{Secret(strings.Repeat("s", 32))}, ValidationCallbackToken: Secret(strings.Repeat("c", 32))}}}
	}
	// Other minimal fixture fields deliberately lack startup defaults. This test
	// isolates the reader policy errors without relaxing unrelated validation.
	if err := base().Validate(); err != nil && strings.Contains(err.Error(), "approval reader") {
		t.Fatal("valid reader rejected")
	}
	tests := []struct {
		name   string
		mutate func(*Config)
	}{
		{"duplicate credential", func(c *Config) { c.ApprovalReaders["other"] = ApprovalReaderConfig{Token: token} }},
		{"service credential", func(c *Config) { setReaderToken(c, c.Services[0].ServiceTokens[0]) }},
		{"callback credential", func(c *Config) { setReaderToken(c, c.Services[0].ValidationCallbackToken) }},
		{"short credential", func(c *Config) { setReaderToken(c, "short") }},
		{"missing credential", func(c *Config) { setReaderToken(c, "") }},
		{"agent JWT shape", func(c *Config) { setReaderToken(c, Secret(strings.Repeat("j", 32)+".payload.signature")) }},
		{"header injection", func(c *Config) { setReaderToken(c, Secret(token.Value()+"\r\nInjected: value")) }},
		{"space credential", func(c *Config) { setReaderToken(c, Secret(token.Value()+" space")) }},
		{"invalid identity", func(c *Config) {
			c.ApprovalReaders["invalid id"] = c.ApprovalReaders["wallboard"]
			delete(c.ApprovalReaders, "wallboard")
		}},
	}
	for _, item := range tests {
		t.Run(item.name, func(t *testing.T) {
			c := base()
			item.mutate(c)
			err := c.Validate()
			if err == nil || !strings.Contains(err.Error(), "approval reader") {
				t.Fatal("reader violation accepted")
			}
			if strings.Contains(err.Error(), token.Value()) {
				t.Fatal("reader error echoed credential")
			}
		})
	}
	absent := base()
	absent.ApprovalReaders = nil
	if err := absent.Validate(); err != nil && strings.Contains(err.Error(), "approval reader") {
		t.Fatal("absent readers break old configuration")
	}
}

func setReaderToken(c *Config, token Secret) {
	c.ApprovalReaders["wallboard"] = ApprovalReaderConfig{Token: token}
}
