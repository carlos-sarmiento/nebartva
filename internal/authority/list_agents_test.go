package authority

import (
	"strings"
	"testing"
)

// The operator and management edits set list_agents only when it is supplied;
// omitting it on an edit keeps the stored value, and both the management read
// and the operator snapshot report it.
func TestRegistrationEditsKeepListAgentsUnlessSupplied(t *testing.T) {
	h := newIlekunHarness(t, nil)
	ctx := t.Context()
	on, off := true, false
	token := strings.Repeat("v", 32)
	permitted := func() bool {
		t.Helper()
		service, err := h.store.AuthenticateService(ctx, token)
		if err != nil {
			t.Fatal(err)
		}
		return service.ListAgents
	}
	input := RegistrationInput{ID: "new-reader", Create: true, Enabled: true, DisplayName: "New reader", CallbackOrigin: "https://new.example", ServiceTokens: []string{token}, CallbackToken: strings.Repeat("c", 32)}
	if err := h.authority.SaveRegistration(ctx, "service", input, "operator"); err != nil || permitted() {
		t.Fatalf("create default: permitted=%v err=%v", permitted(), err)
	}
	edit := RegistrationInput{ID: "new-reader", Enabled: true, DisplayName: "New reader", CallbackOrigin: "https://new.example", ListAgents: &on}
	if err := h.authority.SaveRegistration(ctx, "service", edit, "operator"); err != nil || !permitted() {
		t.Fatalf("operator enable: permitted=%v err=%v", permitted(), err)
	}
	// The permission is in the sealed material too, so an edit that omits it
	// cannot lose it.
	edit.ListAgents = nil
	edit.DisplayName = "Renamed"
	if err := h.authority.SaveRegistration(ctx, "service", edit, "operator"); err != nil || !permitted() {
		t.Fatalf("omitted flag changed it: permitted=%v err=%v", permitted(), err)
	}
	if registration, err := h.authority.ManagedService(ctx, "new-reader"); err != nil || !registration.ListAgents {
		t.Fatalf("get_service hides the permission: %#v %v", registration, err)
	}
	revision := func() int64 {
		t.Helper()
		registration, err := h.authority.ManagedService(ctx, "new-reader")
		if err != nil {
			t.Fatal(err)
		}
		return registration.Revision
	}
	name := "Managed"
	if _, err := h.authority.SaveManagedService(ctx, ManagementServiceInput{ID: "new-reader", ExpectedRevision: revision(), DisplayName: &name}, false, "manager"); err != nil || !permitted() {
		t.Fatalf("management edit without the flag: permitted=%v err=%v", permitted(), err)
	}
	if _, err := h.authority.SaveManagedService(ctx, ManagementServiceInput{ID: "new-reader", ExpectedRevision: revision(), ListAgents: &off}, false, "manager"); err != nil || permitted() {
		t.Fatalf("management disable: permitted=%v err=%v", permitted(), err)
	}
	created, err := h.authority.SaveManagedService(ctx, ManagementServiceInput{ID: "created-reader", DisplayName: &name, CallbackOrigin: func() *string { s := "https://created.example"; return &s }(), ListAgents: &on}, true, "manager")
	if err != nil {
		t.Fatal(err)
	}
	if service, err := h.store.AuthenticateService(ctx, created.ServiceToken); err != nil || !service.ListAgents {
		t.Fatalf("management create with the flag: %#v %v", service, err)
	}
	snapshot, err := h.authority.OperatorSnapshot(ctx)
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, row := range snapshot.Services {
		if row["id"] == "created-reader" {
			found = row["list_agents"] == true
		}
	}
	if !found {
		t.Fatalf("snapshot lacks the permission: %#v", snapshot.Services)
	}
}
