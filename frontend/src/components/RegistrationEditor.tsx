import { useState, useEffect, useRef, type FormEvent } from "react";
import { useQuery } from "@tanstack/react-query";
import { Banner } from "@astryxdesign/core/Banner";
import { Button } from "@astryxdesign/core/Button";
import { CheckboxInput } from "@astryxdesign/core/CheckboxInput";
import { FormLayout } from "@astryxdesign/core/FormLayout";
import {
  HStack,
  Layout,
  LayoutContent,
  LayoutFooter,
  VStack,
} from "@astryxdesign/core/Layout";
import { Text } from "@astryxdesign/core/Text";
import { TextInput } from "@astryxdesign/core/TextInput";
import { TextArea } from "@astryxdesign/core/TextArea";
import { Dialog, DialogHeader } from "@astryxdesign/core/Dialog";
import type { Service, Agent } from "../types";
import { api } from "../api";
import {
  callbackOrigin,
  revocationCallbackURL,
  validationCallbackURL,
} from "../filters";
export function RegistrationEditor({
  kind,
  item,
  close,
  save,
  busy,
}: {
  kind: "agent" | "service";
  item?: Agent | Service;
  close: () => void;
  save: (body: Record<string, unknown>) => Promise<void>;
  busy: boolean;
}) {
  const [id, setID] = useState(item?.id || "");
  const [name, setName] = useState(
    item && "display_name" in item ? item.display_name : "",
  );
  const [origin, setOrigin] = useState(
    item && "callback_origin" in item ? item.callback_origin : "",
  );
  // The derived callbacks for the origin as typed, shown read-only.
  const derivedOrigin = callbackOrigin(origin);
  const [keys, setKeys] = useState("");
  const [tokens, setTokens] = useState("");
  const [callback, setCallback] = useState("");
  const [enabled, setEnabled] = useState(item?.enabled ?? true);
  const [exposeSessionID, setExposeSessionID] = useState(
    item && "expose_session_id" in item ? item.expose_session_id : false,
  );
  const [exposePrincipalOnDenial, setExposePrincipalOnDenial] = useState(
    item && "expose_principal_on_denial" in item
      ? item.expose_principal_on_denial
      : false,
  );
  const [listAgents, setListAgents] = useState(
    item && "list_agents" in item ? item.list_agents : false,
  );
  const [error, setError] = useState("");
  const keyQuery = useQuery({
    queryKey: ["agent-keys", item?.id],
    queryFn: ({ signal }) =>
      api<{ public_keys: string[] }>(
        `agent-keys?id=${encodeURIComponent(item!.id)}`,
        { signal },
      ),
    enabled: kind === "agent" && !!item,
    staleTime: 0,
  });
  const initialized = useRef(false);
  useEffect(() => {
    if (keyQuery.data && !initialized.current) {
      setKeys(keyQuery.data.public_keys.join("\n"));
      initialized.current = true;
    }
  }, [keyQuery.data]);
  const split = (s: string) =>
    s
      .split("\n")
      .map((v) => v.trim())
      .filter(Boolean);
  async function submit(e: FormEvent) {
    e.preventDefault();
    setError("");
    if (!/^[a-z0-9_-]{1,64}$/.test(id)) {
      setError(
        "Use 1–64 lowercase letters, numbers, underscores, or hyphens for the ID.",
      );
      return;
    }
    if (
      kind === "agent" &&
      (!split(keys).length ||
        split(keys).some(
          (k) => !/^(?:[A-Za-z0-9_-]{2603}|[A-Za-z0-9_-]{43})$/.test(k),
        ))
    ) {
      setError(
        "Provide at least one ML-DSA-65 public key in unpadded base64url format (2603 characters). Deprecated Ed25519 keys (43 characters) are still accepted.",
      );
      return;
    }
    if (kind === "service") {
      if (!derivedOrigin) {
        setError(
          "Enter the service's HTTPS origin only, such as https://service.example, without a path, query, fragment, or credentials.",
        );
        return;
      }
      if (!name.trim() || (!item && (!split(tokens).length || !callback))) {
        setError(
          "Provide a display name, service token, and callback credential.",
        );
        return;
      }
      if (
        [...split(tokens), ...(callback ? [callback] : [])].some(
          (t) => t.length < 32 || t.length > 4096 || /[\r\n]/.test(t),
        )
      ) {
        setError(
          "Credentials must contain 32–4096 characters without line breaks.",
        );
        return;
      }
    }
    try {
      await save({
        id,
        create: !item,
        enabled,
        ...(kind === "agent"
          ? { public_keys: split(keys) }
          : {
              display_name: name.trim(),
              callback_origin: derivedOrigin,
              service_tokens: split(tokens),
              callback_token: callback,
              expose_session_id: exposeSessionID,
              expose_principal_on_denial: exposePrincipalOnDenial,
              list_agents: listAgents,
            }),
      });
    } catch (e) {
      setError((e as Error).message);
    }
  }
  return (
    <Dialog
      isOpen
      onOpenChange={(open) => {
        if (!open && !busy) close();
      }}
      purpose="form"
      width={640}
    >
      {/* A native form keeps Enter-to-submit. */}
      <form onSubmit={submit}>
        <Layout
          height="fill"
          header={
            <DialogHeader
              title={`${item ? "Edit" : "Add"} ${kind}`}
              onOpenChange={(open) => {
                if (!open && !busy) close();
              }}
            />
          }
          content={
            <LayoutContent>
              <VStack gap={5}>
                <FormLayout>
                  <TextInput
                    label="Registration ID"
                    value={id}
                    onChange={setID}
                    isReadOnly={!!item}
                    isRequired
                    description="Lowercase letters, numbers, underscores, and hyphens. IDs cannot be renamed."
                  />
                  {kind === "agent" ? (
                    <>
                      <TextArea
                        label="Public keys"
                        description="One ML-DSA-65 public key per line, unpadded base64url (2603 characters). Ed25519 keys are deprecated. Saving replaces the active key set."
                        value={keys}
                        onChange={setKeys}
                        isDisabled={
                          !!item && (keyQuery.isPending || keyQuery.isError)
                        }
                      />
                      {keyQuery.isError && (
                        <Banner
                          status="error"
                          title="Unable to load verification keys"
                          description="Close this form and try again."
                        />
                      )}
                    </>
                  ) : (
                    <>
                      <TextInput
                        label="Display name"
                        value={name}
                        onChange={setName}
                        isRequired
                      />
                      <TextInput
                        label="Callback origin"
                        value={origin}
                        onChange={setOrigin}
                        isRequired
                        description="The service's HTTPS origin only, such as https://service.example. Nebartva derives both callbacks from it. Registrations may share an origin."
                      />
                      <TextInput
                        label="Validation callback"
                        value={
                          derivedOrigin
                            ? validationCallbackURL(derivedOrigin)
                            : ""
                        }
                        isReadOnly
                        description="Derived. Receives a POST to validate each grant request."
                      />
                      <TextInput
                        label="Revocation callback"
                        value={
                          derivedOrigin
                            ? revocationCallbackURL(derivedOrigin)
                            : ""
                        }
                        isReadOnly
                        description="Derived. Receives a POST for every revocation of this service's grants; a service that keeps no grant state answers with any 2xx. Both callbacks use the validation callback credential."
                      />
                      <TextArea
                        label="Service tokens"
                        value={tokens}
                        onChange={setTokens}
                        description={
                          item
                            ? "Leave blank to keep existing credentials. Otherwise, one token per line replaces the active set."
                            : "One token per line; at least 32 characters each."
                        }
                      />
                      <TextInput
                        label="Validation callback credential"
                        type="password"
                        value={callback}
                        onChange={setCallback}
                        description={
                          item
                            ? "Leave blank to keep the existing credential."
                            : "At least 32 characters."
                        }
                      />
                      <CheckboxInput
                        label="Expose raw session ID"
                        value={exposeSessionID}
                        onChange={setExposeSessionID}
                        description="Lets this service ask for the raw session ID in a verified principal (include_session_id). Leave off unless the service keys its own records by session ID; other services get only the session fingerprint."
                      />
                      <CheckboxInput
                        label="Return principal on denials"
                        value={exposePrincipalOnDenial}
                        onChange={setExposePrincipalOnDenial}
                        description="Lets a relay service, such as Ilekun, learn who a denied request came from (include_principal_on_denial). Saving is refused for a service that is not a request signer with allow_relay."
                      />
                      <CheckboxInput
                        label="List registered agents"
                        value={listAgents}
                        onChange={setListAgents}
                        description="Lets this service read every registered agent ID and its enabled state through GET /v1/agents. Turn it on only for a gateway such as Ilekun that must know which agents exist; other services get no agent list."
                      />
                    </>
                  )}
                  <CheckboxInput
                    label="Enabled"
                    value={enabled}
                    onChange={setEnabled}
                  />
                </FormLayout>
                <Text type="supporting">
                  Registrations are stored in the database and persist across
                  restarts.
                </Text>
                {error && (
                  <Banner
                    status="error"
                    title="Registration not saved"
                    description={error}
                  />
                )}
              </VStack>
            </LayoutContent>
          }
          footer={
            <LayoutFooter>
              <HStack gap={2} justify="end">
                <Button label="Cancel" isDisabled={busy} onClick={close} />
                <Button
                  label="Save registration"
                  type="submit"
                  variant="primary"
                  isLoading={busy}
                  isDisabled={
                    kind === "agent" &&
                    !!item &&
                    (keyQuery.isPending || keyQuery.isError)
                  }
                />
              </HStack>
            </LayoutFooter>
          }
        />
      </form>
    </Dialog>
  );
}
