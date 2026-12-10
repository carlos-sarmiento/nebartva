package authority

import (
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"errors"
	"regexp"
	"strings"

	"github.com/carlos-sarmiento/nebartva/internal/config"
	"github.com/carlos-sarmiento/nebartva/internal/domain"
	"github.com/carlos-sarmiento/nebartva/internal/principal"
	"github.com/carlos-sarmiento/nebartva/internal/store"
)

var registrationID = regexp.MustCompile(`^[a-z0-9_-]{1,64}$`)

type RegistrationInput struct {
	ID               string `json:"id"`
	ExpectedRevision int64  `json:"expected_revision,omitempty"`
	Create           bool   `json:"create"`
	Enabled          bool   `json:"enabled"`
	DisplayName      string `json:"display_name"`
	// CallbackOrigin is the service's canonical HTTPS origin. Both callback
	// URLs are derived from it; they cannot be supplied.
	CallbackOrigin string   `json:"callback_origin"`
	PublicKeys     []string `json:"public_keys"`
	ServiceTokens  []string `json:"service_tokens"`
	CallbackToken  string   `json:"callback_token"`
	// ExposeSessionID permits include_session_id for the service. Omitted on
	// an edit keeps the stored value; omitted on a create is false.
	ExposeSessionID *bool `json:"expose_session_id,omitempty"`
	// ExposePrincipalOnDenial permits include_principal_on_denial for a relay
	// service; it is refused for any other service. Omitted on an edit keeps
	// the stored value; omitted on a create is false.
	ExposePrincipalOnDenial *bool `json:"expose_principal_on_denial,omitempty"`
	// ListAgents permits GET /v1/agents for the service. Omitted on an edit
	// keeps the stored value; omitted on a create is false.
	ListAgents *bool `json:"list_agents,omitempty"`
}

func (a *Authority) SaveRegistration(ctx context.Context, kind string, input RegistrationInput, actor string) error {
	return a.saveRegistrationAs(ctx, kind, input, "human", actor)
}
func (a *Authority) saveRegistrationAs(ctx context.Context, kind string, input RegistrationInput, actorType, actor string) error {
	return a.saveRegistrationChecked(ctx, kind, input, actorType, actor, "", nil)
}

// saveAgentAs saves an agent registration with the operator editor's
// validation, refusing a stale non-empty expectedETag.
// A save that revokes grants or denies requests settles their approval cards
// and pushes revocation notifications, like the grant management tools.
func (a *Authority) saveAgentAs(ctx context.Context, input RegistrationInput, actorType, actor, expectedETag string) (store.AgentSaveResult, error) {
	var outcome store.AgentSaveResult
	err := a.saveRegistrationChecked(ctx, "agent", input, actorType, actor, expectedETag, &outcome)
	if err != nil {
		return outcome, err
	}
	a.settleManagementDenials(ctx, outcome.Denied, actor)
	if outcome.RevokedGrants > 0 {
		a.kickRevocationNotifications(ctx)
	}
	return outcome, nil
}

func (a *Authority) saveRegistrationChecked(ctx context.Context, kind string, input RegistrationInput, actorType, actor, expectedAgentETag string, agentOutcome *store.AgentSaveResult) error {
	if !registrationID.MatchString(input.ID) {
		return errors.New("invalid_id")
	}
	if kind == "agent" {
		if _, matched, _ := a.principals.list().Match(input.ID); matched || principal.IsIssued(input.ID) {
			return errors.New("agent_id_reserved")
		}
		if len(input.PublicKeys) < 1 || len(input.PublicKeys) > 32 {
			return errors.New("public_keys_required")
		}
		for _, key := range input.PublicKeys {
			b, err := base64.RawURLEncoding.DecodeString(key)
			if err != nil || len(b) != ed25519.PublicKeySize {
				return errors.New("invalid_public_key")
			}
		}
		outcome, err := a.store.SaveAgentAs(ctx, config.AgentConfig{ID: input.ID, Enabled: input.Enabled, PublicKeys: input.PublicKeys}, input.Create, actorType, actor, expectedAgentETag, a.now())
		if agentOutcome != nil {
			*agentOutcome = outcome
		}
		return err
	}
	if input.ID == domain.AuthorityServiceID {
		return errors.New("service_id_reserved")
	}
	if len(input.DisplayName) < 1 || len(input.DisplayName) > 160 {
		return errors.New("invalid_display_name")
	}
	if !config.ValidCallbackOrigin(input.CallbackOrigin) {
		return errors.New("invalid_callback_origin")
	}
	item := config.ServiceConfig{ID: input.ID, Enabled: input.Enabled, DisplayName: input.DisplayName, CallbackOrigin: input.CallbackOrigin, ValidationCallbackToken: config.Secret(input.CallbackToken)}
	for _, token := range input.ServiceTokens {
		item.ServiceTokens = append(item.ServiceTokens, config.Secret(token))
	}
	if input.ExposeSessionID != nil {
		item.ExposeSessionID = *input.ExposeSessionID
	}
	if input.ExposePrincipalOnDenial != nil {
		item.ExposePrincipalOnDenial = *input.ExposePrincipalOnDenial
	}
	if input.ListAgents != nil {
		item.ListAgents = *input.ListAgents
	}
	if !input.Create && (len(item.ServiceTokens) == 0 || item.ValidationCallbackToken == "" || input.ExposeSessionID == nil || input.ExposePrincipalOnDenial == nil || input.ListAgents == nil) {
		existing, err := a.serviceMaterial(ctx, input.ID)
		if err != nil {
			return err
		}
		if len(item.ServiceTokens) == 0 {
			item.ServiceTokens = existing.ServiceTokens
		}
		if item.ValidationCallbackToken == "" {
			item.ValidationCallbackToken = existing.ValidationCallbackToken
		}
		if input.ExposeSessionID == nil {
			item.ExposeSessionID = existing.ExposeSessionID
		}
		if input.ExposePrincipalOnDenial == nil {
			item.ExposePrincipalOnDenial = existing.ExposePrincipalOnDenial
		}
		if input.ListAgents == nil {
			item.ListAgents = existing.ListAgents
		}
	}
	// Only a relay that also signs its own requests may see who was denied.
	if item.ExposePrincipalOnDenial && !a.IsRelay(item.ID) {
		return errors.New("principal_on_denial_requires_relay")
	}
	if len(item.ServiceTokens) < 1 || len(item.ServiceTokens) > 32 {
		return errors.New("service_tokens_required")
	}
	for _, token := range append(append([]config.Secret{}, item.ServiceTokens...), item.ValidationCallbackToken) {
		if len(token.Value()) < 32 || len(token.Value()) > 4096 || strings.ContainsAny(token.Value(), "\r\n") {
			return errors.New("invalid_credential")
		}
	}
	// Check the hydrated material too: blank edit fields preserve durable keys.
	if err := a.cfg().ValidateApprovalReaderServiceCredentials([]config.ServiceConfig{item}); err != nil {
		return errors.New("reader_credential_role_conflict")
	}
	// The store also refuses credentials held by durable readers, which
	// outlive the YAML map once imported.
	err := a.store.SaveServiceAs(ctx, item, input.Create, actorType, actor, input.ExpectedRevision, a.now())
	if errors.Is(err, store.ErrCredentialReused) {
		return errors.New("reader_credential_role_conflict")
	}
	return err
}
func (a *Authority) serviceMaterial(ctx context.Context, id string) (config.ServiceConfig, error) {
	return a.store.ServiceMaterial(ctx, id)
}
func (a *Authority) AuthorizationHistory(ctx context.Context, f store.AuthorizationFilter) (store.AuthorizationPage, error) {
	return a.store.AuthorizationHistory(ctx, f)
}
func (a *Authority) RequestHistory(ctx context.Context, f store.RequestFilter) (store.AuthorizationPage, error) {
	f.Now = a.now()
	return a.store.RequestHistory(ctx, f)
}
func (a *Authority) AgentKeys(ctx context.Context, id string) ([]string, error) {
	return a.store.AgentKeys(ctx, id)
}
