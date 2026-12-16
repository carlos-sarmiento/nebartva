package config

import (
	"strings"
	"testing"
)

func TestWebhookChannelsLoadFromSample(t *testing.T) {
	cfg, err := loadSample(t, func(s string) string { return s })
	if err != nil {
		t.Fatal(err)
	}
	if len(cfg.Channels.Webhooks) != 1 {
		t.Fatalf("webhooks=%d", len(cfg.Channels.Webhooks))
	}
	webhook := cfg.Channels.Webhooks[0]
	if webhook.ID != "pager" || webhook.URL != "https://hooks.example.test/nebartva" || webhook.OperatorURL != "https://nebartva.example.test/operator" || len(webhook.SigningSecret.Value()) < MinimumWebhookSecretBytes {
		t.Fatalf("webhook=%#v", webhook)
	}
}

func TestWebhookChannelsAreOptional(t *testing.T) {
	cfg, err := loadSample(t, func(s string) string {
		start := strings.Index(s, "  webhooks:\n")
		end := strings.Index(s, "# Legacy one-time import.")
		return s[:start] + s[end:]
	})
	if err != nil || cfg.Channels.Webhooks != nil {
		t.Fatalf("webhooks=%#v err=%v", cfg.Channels.Webhooks, err)
	}
}

func TestWebhookChannelRejectsUnknownFields(t *testing.T) {
	_, err := loadSample(t, func(s string) string {
		return strings.Replace(s, "    - id: \"pager\"\n", "    - id: \"pager\"\n      headers: {}\n", 1)
	})
	if err == nil || !strings.Contains(err.Error(), "field headers not found") {
		t.Fatalf("unknown webhook field err=%v", err)
	}
}

func TestValidateWebhooks(t *testing.T) {
	secret := Secret("webhook-signing-secret-with-at-least-32-bytes")
	valid := WebhookConfig{ID: "pager", URL: "https://hooks.example.test/nebartva", SigningSecret: secret}
	for name, webhook := range map[string]WebhookConfig{
		"minimal":           valid,
		"query":             {ID: "pager", URL: "https://hooks.example.test/in?token=abc", SigningSecret: secret},
		"private address":   {ID: "pager", URL: "https://10.0.0.5:8443/hook", SigningSecret: secret},
		"single label host": {ID: "pager", URL: "https://pager/hook", SigningSecret: secret},
		"operator url":      {ID: "pager", URL: "https://hooks.example.test/", SigningSecret: secret, OperatorURL: "https://nebartva.example.test/operator"},
		"exact 32 bytes":    {ID: "a_1-b", URL: "https://hooks.example.test/", SigningSecret: Secret(strings.Repeat("s", 32))},
	} {
		if problems := validateWebhooks([]WebhookConfig{webhook}); len(problems) != 0 {
			t.Fatalf("%s rejected: %v", name, problems)
		}
	}
	for name, test := range map[string]struct {
		webhook WebhookConfig
		problem string
	}{
		"empty id":            {WebhookConfig{URL: valid.URL, SigningSecret: secret}, "channels.webhooks[0] id"},
		"uppercase id":        {WebhookConfig{ID: "Pager", URL: valid.URL, SigningSecret: secret}, "id must be"},
		"leading dash":        {WebhookConfig{ID: "-pager", URL: valid.URL, SigningSecret: secret}, "id must be"},
		"long id":             {WebhookConfig{ID: strings.Repeat("a", 65), URL: valid.URL, SigningSecret: secret}, "id must be"},
		"http":                {WebhookConfig{ID: "pager", URL: "http://hooks.example.test/", SigningSecret: secret}, "url must be an HTTPS URL"},
		"relative":            {WebhookConfig{ID: "pager", URL: "/hook", SigningSecret: secret}, "url must be an HTTPS URL"},
		"credentials":         {WebhookConfig{ID: "pager", URL: "https://user:pass@hooks.example.test/", SigningSecret: secret}, "url must be an HTTPS URL"},
		"fragment":            {WebhookConfig{ID: "pager", URL: "https://hooks.example.test/#x", SigningSecret: secret}, "url must be an HTTPS URL"},
		"empty url":           {WebhookConfig{ID: "pager", SigningSecret: secret}, "url must be an HTTPS URL"},
		"short secret":        {WebhookConfig{ID: "pager", URL: valid.URL, SigningSecret: Secret(strings.Repeat("s", 31))}, "signing_secret must be at least 32 bytes"},
		"missing secret":      {WebhookConfig{ID: "pager", URL: valid.URL}, "signing_secret must be at least 32 bytes"},
		"http operator":       {WebhookConfig{ID: "pager", URL: valid.URL, SigningSecret: secret, OperatorURL: "http://nebartva.example.test/operator"}, "operator_url must be"},
		"operator with query": {WebhookConfig{ID: "pager", URL: valid.URL, SigningSecret: secret, OperatorURL: "https://nebartva.example.test/operator?x=1"}, "operator_url must be"},
	} {
		problems := validateWebhooks([]WebhookConfig{test.webhook})
		joined := ""
		for _, problem := range problems {
			joined += problem.Error() + "\n"
		}
		if !strings.Contains(joined, test.problem) {
			t.Fatalf("%s: problems=%q want %q", name, joined, test.problem)
		}
		if test.webhook.SigningSecret != "" && strings.Contains(joined, test.webhook.SigningSecret.Value()) {
			t.Fatalf("%s: problem echoed the signing secret", name)
		}
		if strings.Contains(joined, "user:pass") {
			t.Fatalf("%s: problem echoed URL credentials", name)
		}
	}
	duplicate := validateWebhooks([]WebhookConfig{valid, valid})
	if len(duplicate) != 1 || !strings.Contains(duplicate[0].Error(), `lists id "pager" more than once`) {
		t.Fatalf("duplicate=%v", duplicate)
	}
}
