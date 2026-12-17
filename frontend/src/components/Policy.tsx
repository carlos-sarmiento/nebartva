import { useState, type FormEvent, type ReactNode } from "react";
import { useQuery } from "@tanstack/react-query";
import { Banner } from "@astryxdesign/core/Banner";
import { Button } from "@astryxdesign/core/Button";
import { CheckboxInput } from "@astryxdesign/core/CheckboxInput";
import { Dialog, DialogHeader } from "@astryxdesign/core/Dialog";
import { EmptyState } from "@astryxdesign/core/EmptyState";
import { FormLayout } from "@astryxdesign/core/FormLayout";
import {
  HStack,
  Layout,
  LayoutContent,
  LayoutFooter,
  VStack,
} from "@astryxdesign/core/Layout";
import { NumberInput } from "@astryxdesign/core/NumberInput";
import { pixel, proportional } from "@astryxdesign/core/Table";
import type { TableColumn } from "@astryxdesign/core/Table";
import { Text } from "@astryxdesign/core/Text";
import { TextArea } from "@astryxdesign/core/TextArea";
import { TextInput } from "@astryxdesign/core/TextInput";
import { api } from "../api";
import type {
  Policy,
  PolicyView,
  PrincipalIssuerPolicy,
  RequestSigner,
  Service,
} from "../types";
import { DataTable, PanelHeader, Stacked } from "./shared";
import { RowActions, Status, useDialogReturnFocus } from "./ui";

type Confirm = {
  title: string;
  text: string;
  action: () => Promise<unknown>;
  destructive?: string;
};
type Mutate = <T = unknown>(
  path: string,
  body: Record<string, unknown>,
  success: string,
) => Promise<T>;

const lines = (value: string) =>
  value
    .split("\n")
    .map((v) => v.trim())
    .filter(Boolean);
const ID = /^[a-z0-9_-]{1,64}$/;
const count = (n: number, noun: string) => `${n} ${noun}${n === 1 ? "" : "s"}`;

/**
 * Trust and limits: the operator policy that was once configuration-only.
 * Every save sends the whole policy with the revision it was read at; the
 * server validates it as startup would and applies it at once.
 */
export function PolicySettings({
  busy,
  mutate,
  confirm,
  services,
}: {
  busy: boolean;
  mutate: Mutate;
  confirm: (c: Confirm) => void;
  services: Service[];
}) {
  const query = useQuery({
    queryKey: ["policy"],
    queryFn: ({ signal }) => api<PolicyView>("policy", { signal }),
    refetchInterval: busy ? false : 15000,
    enabled: !busy,
  });
  const [signer, setSigner] = useState<{ item: RequestSigner | null } | null>(
    null,
  );
  const [issuer, setIssuer] = useState<{
    item: PrincipalIssuerPolicy | null;
  } | null>(null);
  useDialogReturnFocus(!!signer || !!issuer);
  const view = query.data;

  async function save(change: (p: Policy) => void, success: string) {
    if (!view) throw new Error("The policy has not loaded yet.");
    const next = structuredClone(view.policy);
    change(next);
    await mutate(
      "policy",
      { expected_revision: view.revision, policy: next },
      success,
    );
  }

  if (query.isError)
    return (
      <Banner
        status="error"
        title="Unable to load the policy"
        description={(query.error as Error).message}
        endContent={
          <Button
            label="Retry"
            size="sm"
            onClick={() => void query.refetch()}
          />
        }
      />
    );
  if (!view) return <Text type="supporting">Loading the policy…</Text>;
  const policy = view.policy;

  const signerColumns: TableColumn<RequestSigner>[] = [
    {
      key: "id",
      header: "Signer",
      width: proportional(1),
      renderCell: (s) => (
        <Stacked
          primary={s.id}
          secondary={s.allow_relay ? "Relay" : undefined}
        />
      ),
    },
    {
      key: "enabled",
      header: "Status",
      width: pixel(110),
      renderCell: (s) => (
        <Status
          value={s.enabled ? "enabled" : "disabled"}
          kind="registration"
        />
      ),
    },
    {
      key: "allowed",
      header: "Allowed",
      width: proportional(1),
      renderCell: (s) => (
        <Stacked
          primary={
            s.allowed_agents.length ? s.allowed_agents.join(", ") : "Any agent"
          }
          secondary={`Runtimes: ${s.allowed_runtimes.join(", ")}`}
        />
      ),
    },
    {
      key: "keys",
      header: "Keys",
      width: pixel(100),
      align: "end",
      renderCell: (s) => <Text>{s.public_keys.length}</Text>,
    },
    {
      key: "actions",
      header: "Actions",
      width: pixel(250),
      renderCell: (s) => (
        <RowActions
          record={s.id}
          busy={busy}
          actions={[
            { label: "Edit", run: () => setSigner({ item: s }) },
            {
              label: s.enabled ? "Disable" : "Enable",
              destructive: s.enabled,
              run: () =>
                confirm({
                  title: `${s.enabled ? "Disable" : "Enable"} signer ${s.id}?`,
                  text: s.enabled
                    ? "Attestations from this signer are refused while it is disabled. Requests that depend on it fail until it is enabled again."
                    : "Attestations from this signer are accepted again.",
                  destructive: s.enabled ? "Disable signer" : undefined,
                  action: () =>
                    save(
                      (p) => {
                        const target = p.request_signers.find(
                          (x) => x.id === s.id,
                        )!;
                        target.enabled = !s.enabled;
                      },
                      `Signer ${s.id} ${s.enabled ? "disabled" : "enabled"}.`,
                    ),
                }),
            },
            ...(!s.enabled
              ? [
                  {
                    label: "Remove",
                    destructive: true,
                    run: () =>
                      confirm({
                        title: `Remove signer ${s.id}?`,
                        text: "Its keys and agent and runtime rules are removed from the policy. The audit log records the change.",
                        destructive: "Remove signer",
                        action: () =>
                          save((p) => {
                            p.request_signers = p.request_signers.filter(
                              (x) => x.id !== s.id,
                            );
                          }, `Signer ${s.id} removed.`),
                      }),
                  },
                ]
              : []),
          ]}
        />
      ),
    },
  ];
  const issuerColumns: TableColumn<PrincipalIssuerPolicy>[] = [
    {
      key: "id",
      header: "Issuer",
      width: proportional(1),
      renderCell: (i) => (
        <Stacked primary={i.id} secondary={`Runtime ${i.runtime_id}`} />
      ),
    },
    {
      key: "enabled",
      header: "Status",
      width: pixel(110),
      renderCell: (i) => (
        <Status
          value={i.enabled ? "enabled" : "disabled"}
          kind="registration"
        />
      ),
    },
    {
      key: "agent_id_prefix",
      header: "Agent ID prefix",
      width: proportional(1),
      renderCell: (i) => <Text type="code">{i.agent_id_prefix}</Text>,
    },
    {
      key: "keys",
      header: "Keys",
      width: pixel(100),
      align: "end",
      renderCell: (i) => <Text>{i.public_keys.length}</Text>,
    },
    {
      key: "actions",
      header: "Actions",
      width: pixel(250),
      renderCell: (i) => (
        <RowActions
          record={i.id}
          busy={busy}
          actions={[
            { label: "Edit", run: () => setIssuer({ item: i }) },
            {
              label: i.enabled ? "Disable" : "Enable",
              destructive: i.enabled,
              run: () =>
                confirm({
                  title: `${i.enabled ? "Disable" : "Enable"} issuer ${i.id}?`,
                  text: i.enabled
                    ? `Identity proofs for every agent under ${i.agent_id_prefix} are refused while it is disabled.`
                    : `Identity proofs for agents under ${i.agent_id_prefix} are accepted again.`,
                  destructive: i.enabled ? "Disable issuer" : undefined,
                  action: () =>
                    save(
                      (p) => {
                        p.principal_issuers.find(
                          (x) => x.id === i.id,
                        )!.enabled = !i.enabled;
                      },
                      `Issuer ${i.id} ${i.enabled ? "disabled" : "enabled"}.`,
                    ),
                }),
            },
            ...(!i.enabled
              ? [
                  {
                    label: "Remove",
                    destructive: true,
                    run: () =>
                      confirm({
                        title: `Remove issuer ${i.id}?`,
                        text: `Agents under ${i.agent_id_prefix} can no longer authenticate. Their grant history stays.`,
                        destructive: "Remove issuer",
                        action: () =>
                          save((p) => {
                            p.principal_issuers = p.principal_issuers.filter(
                              (x) => x.id !== i.id,
                            );
                          }, `Issuer ${i.id} removed.`),
                      }),
                  },
                ]
              : []),
          ]}
        />
      ),
    },
  ];

  return (
    <VStack gap={10}>
      <PanelHeader
        title="Trust and limits"
        description="Request signers, principal issuers, approvers, audit exclusions and request limits. Changes are checked as startup checks configuration and apply at once. Configuration no longer changes these; secrets and listeners stay there."
      />
      <VStack gap={4}>
        <PanelHeader
          level={2}
          title="Request signers"
          count={policy.request_signers.length}
          description="Signers attest requests on behalf of agents. A relay may also forward attestations it received."
          action={
            <Button
              label="Add signer"
              isDisabled={busy || !view.request_attestation_configured}
              onClick={() => setSigner({ item: null })}
            />
          }
        />
        {!view.request_attestation_configured && (
          <Banner
            status="info"
            title="Request attestation is not configured"
            description="Signers need the request_attestation block, with its replay fingerprint key, in configuration."
          />
        )}
        {policy.request_signers.length ? (
          <DataTable<RequestSigner>
            label="Request signers"
            data={policy.request_signers}
            columns={signerColumns}
            idKey="id"
            sortValue={(s, key) =>
              key === "enabled"
                ? Number(s.enabled)
                : key === "keys"
                  ? s.public_keys.length
                  : key === "allowed"
                    ? s.allowed_agents.join(",")
                    : s.id
            }
          />
        ) : (
          <EmptyState
            title="No request signers"
            description="No signer can attest requests."
          />
        )}
      </VStack>
      <VStack gap={4}>
        <PanelHeader
          level={2}
          title="Principal issuers"
          count={policy.principal_issuers.length}
          description="An issuer signs identity proofs for every agent ID under its prefix and asserts only its runtime."
          action={
            <Button
              label="Add issuer"
              isDisabled={busy}
              onClick={() => setIssuer({ item: null })}
            />
          }
        />
        {policy.principal_issuers.length ? (
          <DataTable<PrincipalIssuerPolicy>
            label="Principal issuers"
            data={policy.principal_issuers}
            columns={issuerColumns}
            idKey="id"
            sortValue={(i, key) =>
              key === "enabled"
                ? Number(i.enabled)
                : key === "keys"
                  ? i.public_keys.length
                  : key === "agent_id_prefix"
                    ? i.agent_id_prefix
                    : i.id
            }
          />
        ) : (
          <EmptyState
            title="No principal issuers"
            description="Every agent authenticates with its own registration."
          />
        )}
      </VStack>
      <ApprovalsAndAudit
        key={`audit-${view.revision}`}
        view={view}
        services={services}
        busy={busy}
        save={save}
      />
      <RequestLimits
        key={`limits-${view.revision}`}
        view={view}
        busy={busy}
        save={save}
      />
      {signer && (
        <EntryDialog
          title={signer.item ? `Edit signer ${signer.item.id}` : "Add signer"}
          submitLabel={signer.item ? "Save signer" : "Add signer"}
          busy={busy}
          close={() => setSigner(null)}
          initial={signer.item}
          fields={(value, set) => (
            <SignerFields value={value} set={set} isNew={!signer.item} />
          )}
          empty={{
            id: "",
            enabled: true,
            allow_relay: false,
            public_keys: [],
            allowed_agents: [],
            allowed_runtimes: [],
          }}
          check={(s) =>
            !ID.test(s.id)
              ? "Use 1–64 lowercase letters, numbers, underscores, or hyphens for the ID."
              : !s.public_keys.length || !s.allowed_runtimes.length
                ? "A signer needs at least one public key and one runtime."
                : !signer.item &&
                    policy.request_signers.some((x) => x.id === s.id)
                  ? "A signer with this ID already exists."
                  : ""
          }
          save={(s) =>
            save(
              (p) => {
                const at = p.request_signers.findIndex((x) => x.id === s.id);
                if (at >= 0) p.request_signers[at] = s;
                else p.request_signers.push(s);
              },
              `Signer ${s.id} ${signer.item ? "saved" : "added"}.`,
            )
          }
        />
      )}
      {issuer && (
        <EntryDialog
          title={issuer.item ? `Edit issuer ${issuer.item.id}` : "Add issuer"}
          submitLabel={issuer.item ? "Save issuer" : "Add issuer"}
          busy={busy}
          close={() => setIssuer(null)}
          initial={issuer.item}
          fields={(value, set) => (
            <IssuerFields value={value} set={set} isNew={!issuer.item} />
          )}
          empty={{
            id: "",
            enabled: true,
            public_keys: [],
            agent_id_prefix: "",
            runtime_id: "",
          }}
          check={(i) =>
            !ID.test(i.id)
              ? "Use 1–64 lowercase letters, numbers, underscores, or hyphens for the ID."
              : !i.public_keys.length
                ? "An issuer needs at least one public key."
                : !i.agent_id_prefix.endsWith(".")
                  ? "The agent ID prefix ends with one dot, such as ilekun."
                  : !issuer.item &&
                      policy.principal_issuers.some((x) => x.id === i.id)
                    ? "An issuer with this ID already exists."
                    : ""
          }
          save={(i) =>
            save(
              (p) => {
                const at = p.principal_issuers.findIndex((x) => x.id === i.id);
                if (at >= 0) p.principal_issuers[at] = i;
                else p.principal_issuers.push(i);
              },
              `Issuer ${i.id} ${issuer.item ? "saved" : "added"}.`,
            )
          }
        />
      )}
    </VStack>
  );
}

/** A dialog that edits one signer or issuer entry. */
function EntryDialog<T extends { id: string }>({
  title,
  submitLabel,
  busy,
  close,
  initial,
  empty,
  fields,
  check,
  save,
}: {
  title: string;
  submitLabel: string;
  busy: boolean;
  close: () => void;
  initial: T | null;
  empty: T;
  fields: (value: T, set: (next: T) => void) => ReactNode;
  check: (value: T) => string;
  save: (value: T) => Promise<void>;
}) {
  const [value, setValue] = useState<T>(initial ?? empty);
  const [error, setError] = useState("");
  async function submit(e: FormEvent) {
    e.preventDefault();
    const problem = check(value);
    setError(problem);
    if (problem) return;
    try {
      await save(value);
      close();
    } catch (err) {
      setError((err as Error).message);
    }
  }
  return (
    <Dialog
      isOpen
      onOpenChange={(open) => {
        if (!open && !busy) close();
      }}
      purpose="form"
      width={600}
    >
      <form onSubmit={submit}>
        <Layout
          height="auto"
          header={
            <DialogHeader
              title={title}
              onOpenChange={(open) => {
                if (!open && !busy) close();
              }}
            />
          }
          content={
            <LayoutContent>
              <VStack gap={4}>
                <FormLayout>{fields(value, setValue)}</FormLayout>
                {error && (
                  <Banner
                    status="error"
                    title="Not saved"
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
                  label={submitLabel}
                  type="submit"
                  variant="primary"
                  isLoading={busy}
                />
              </HStack>
            </LayoutFooter>
          }
        />
      </form>
    </Dialog>
  );
}

/** A one-entry-per-line list field that keeps the text as typed. */
function LinesInput({
  label,
  description,
  value,
  onChange,
}: {
  label: string;
  description: string;
  value: string[];
  onChange: (next: string[]) => void;
}) {
  const [text, setText] = useState(value.join("\n"));
  return (
    <TextArea
      label={label}
      description={description}
      value={text}
      onChange={(next) => {
        setText(next);
        onChange(lines(next));
      }}
    />
  );
}

function SignerFields({
  value,
  set,
  isNew,
}: {
  value: RequestSigner;
  set: (next: RequestSigner) => void;
  isNew: boolean;
}) {
  return (
    <>
      <TextInput
        label="Signer ID"
        value={value.id}
        onChange={(id) => set({ ...value, id })}
        isReadOnly={!isNew}
        isRequired
        description={
          isNew
            ? "Lowercase letters, numbers, underscores, and hyphens. It must match the signer's own configuration."
            : "Signer IDs cannot be renamed."
        }
      />
      <CheckboxInput
        label="Enabled"
        value={value.enabled}
        onChange={(enabled) => set({ ...value, enabled })}
      />
      <CheckboxInput
        label="Relay"
        value={value.allow_relay}
        onChange={(allow_relay) => set({ ...value, allow_relay })}
        description="Lets this signer forward attestations it received, as Ilekun does. A relay needs a registered service with the same ID."
      />
      <LinesInput
        label="Public keys"
        description="One ML-DSA-65 key per line, unpadded base64url. Ed25519 keys are deprecated. List the old and new key together while rotating."
        value={value.public_keys}
        onChange={(public_keys) => set({ ...value, public_keys })}
      />
      <LinesInput
        label="Allowed agents"
        description="One registered agent ID per line. Leave empty to allow any agent; the runtimes below still apply."
        value={value.allowed_agents}
        onChange={(allowed_agents) => set({ ...value, allowed_agents })}
      />
      <LinesInput
        label="Allowed runtimes"
        description="One runtime ID per line, such as agent-runtime. At least one is required."
        value={value.allowed_runtimes}
        onChange={(allowed_runtimes) => set({ ...value, allowed_runtimes })}
      />
    </>
  );
}

function IssuerFields({
  value,
  set,
  isNew,
}: {
  value: PrincipalIssuerPolicy;
  set: (next: PrincipalIssuerPolicy) => void;
  isNew: boolean;
}) {
  return (
    <>
      <TextInput
        label="Issuer ID"
        value={value.id}
        onChange={(id) => set({ ...value, id })}
        isReadOnly={!isNew}
        isRequired
        description={
          isNew
            ? "Lowercase letters, numbers, underscores, and hyphens."
            : "Issuer IDs cannot be renamed."
        }
      />
      <CheckboxInput
        label="Enabled"
        value={value.enabled}
        onChange={(enabled) => set({ ...value, enabled })}
      />
      <TextInput
        label="Agent ID prefix"
        value={value.agent_id_prefix}
        onChange={(agent_id_prefix) => set({ ...value, agent_id_prefix })}
        isRequired
        description="An identifier followed by one dot, such as ilekun. It may not overlap another issuer's prefix or begin a registered agent's ID."
      />
      <TextInput
        label="Runtime ID"
        value={value.runtime_id}
        onChange={(runtime_id) => set({ ...value, runtime_id })}
        isRequired
        description="The only runtime this issuer's proofs may assert."
      />
      <LinesInput
        label="Public keys"
        description="One ML-DSA-65 key per line, unpadded base64url. Ed25519 keys are deprecated."
        value={value.public_keys}
        onChange={(public_keys) => set({ ...value, public_keys })}
      />
    </>
  );
}

function ApprovalsAndAudit({
  view,
  services,
  busy,
  save,
}: {
  view: PolicyView;
  services: Service[];
  busy: boolean;
  save: (change: (p: Policy) => void, success: string) => Promise<void>;
}) {
  const policy = view.policy;
  const [approvers, setApprovers] = useState(policy.ikat_approver_user_ids);
  const [excluded, setExcluded] = useState(
    policy.audit_excluded_event_services,
  );
  const [reject, setReject] = useState(policy.reject_agent_scope_checks);
  const [error, setError] = useState("");
  async function submit(e: FormEvent) {
    e.preventDefault();
    setError("");
    try {
      await save((p) => {
        p.ikat_approver_user_ids = approvers;
        p.audit_excluded_event_services = excluded;
        p.reject_agent_scope_checks = reject;
      }, "Approvals and audit settings saved.");
    } catch (err) {
      setError((err as Error).message);
    }
  }
  // Exclusions may name services that are not in the list yet; keep them.
  const ids = Array.from(
    new Set([...services.map((s) => s.id), ...excluded]),
  ).sort();
  return (
    <form onSubmit={submit}>
      <VStack gap={4}>
        <PanelHeader
          level={2}
          title="Approvals and audit"
          description="Who may decide requests in Ikat, whose authorization events are not recorded, and whether agent-scope checks are refused."
        />
        <FormLayout>
          {view.ikat_configured ? (
            <LinesInput
              label="Ikat approver user IDs"
              description="One Ikat user ID per line. Only these users can approve or deny from Ikat cards; at least one is required. Cards already posted keep their recipients."
              value={approvers}
              onChange={setApprovers}
            />
          ) : (
            <Text type="supporting">
              The Ikat channel is not configured, so there are no Ikat
              approvers.
            </Text>
          )}
          <VStack gap={2}>
            <Text weight="medium">Services excluded from the audit log</Text>
            <Text type="supporting">
              Authorization checks from these services are decided as usual but
              not recorded in the 90-day authorization history.
            </Text>
            {ids.map((id) => (
              <CheckboxInput
                key={id}
                label={services.find((s) => s.id === id)?.display_name || id}
                description={id}
                value={excluded.includes(id)}
                onChange={(checked) =>
                  setExcluded(
                    checked
                      ? [...excluded, id]
                      : excluded.filter((x) => x !== id),
                  )
                }
              />
            ))}
          </VStack>
          <CheckboxInput
            label="Refuse agent-scope authorization checks"
            value={reject}
            onChange={setReject}
            description="Denies every check that explicitly asks with scope agent (agent_scope_rejected). Turn this on once every service asks by session."
          />
        </FormLayout>
        {error && (
          <Banner status="error" title="Not saved" description={error} />
        )}
        <HStack justify="end">
          <Button
            label="Save approvals and audit"
            type="submit"
            variant="primary"
            isLoading={busy}
          />
        </HStack>
      </VStack>
    </form>
  );
}

function RequestLimits({
  view,
  busy,
  save,
}: {
  view: PolicyView;
  busy: boolean;
  save: (change: (p: Policy) => void, success: string) => Promise<void>;
}) {
  const [limits, setLimits] = useState(view.policy.requests);
  const [error, setError] = useState("");
  const set = (key: keyof Policy["requests"]) => (value: number) =>
    setLimits({ ...limits, [key]: value });
  async function submit(e: FormEvent) {
    e.preventDefault();
    setError("");
    try {
      await save((p) => {
        p.requests = limits;
      }, "Request limits saved.");
    } catch (err) {
      setError((err as Error).message);
    }
  }
  return (
    <form onSubmit={submit}>
      <VStack gap={4}>
        <PanelHeader
          level={2}
          title="Request limits"
          description="Bounds on grant requests and on service validation callbacks."
        />
        <FormLayout>
          <NumberInput
            label="Pending request lifetime (seconds)"
            value={limits.lifetime_seconds}
            onChange={set("lifetime_seconds")}
            min={0}
            description={`How long a request waits for a decision before it expires. 0 keeps requests open with no deadline. Now: ${
              limits.lifetime_seconds
                ? count(Math.round(limits.lifetime_seconds / 3600), "hour")
                : "no deadline"
            }.`}
          />
          <NumberInput
            label="Validation callback timeout (seconds)"
            value={limits.validation_timeout_seconds}
            onChange={set("validation_timeout_seconds")}
            min={0}
            max={45}
            description="Budget for one service validation callback, 5 to 45 seconds. 0 uses the 30 second default. A grant request fails when its callback runs out of time."
          />
          <NumberInput
            label="Maximum purpose (bytes)"
            value={limits.maximum_purpose_bytes}
            onChange={set("maximum_purpose_bytes")}
            min={1}
          />
          <NumberInput
            label="Maximum payload (bytes)"
            value={limits.maximum_payload_bytes}
            onChange={set("maximum_payload_bytes")}
            min={1}
          />
          <NumberInput
            label="Maximum payload depth"
            value={limits.maximum_payload_depth}
            onChange={set("maximum_payload_depth")}
            min={1}
          />
          <NumberInput
            label="Maximum approval options"
            value={limits.maximum_approval_options}
            onChange={set("maximum_approval_options")}
            min={1}
            description="How many alternative approval options a service may offer with one request."
          />
        </FormLayout>
        {error && (
          <Banner status="error" title="Not saved" description={error} />
        )}
        <HStack justify="end">
          <Button
            label="Save request limits"
            type="submit"
            variant="primary"
            isLoading={busy}
          />
        </HStack>
      </VStack>
    </form>
  );
}
