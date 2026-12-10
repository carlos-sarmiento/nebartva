import { StrictMode, useState, useEffect, useRef } from "react";
import { createRoot } from "react-dom/client";
import {
  QueryClient,
  QueryClientProvider,
  useQuery,
  useQueryClient,
} from "@tanstack/react-query";
import { Theme } from "@astryxdesign/core/theme";
import { useAnnounce, useMediaQuery } from "@astryxdesign/core/hooks";
import { AppShell } from "@astryxdesign/core/AppShell";
import { Banner } from "@astryxdesign/core/Banner";
import { Button } from "@astryxdesign/core/Button";
import { Card } from "@astryxdesign/core/Card";
import { Dialog, DialogHeader } from "@astryxdesign/core/Dialog";
import { Grid } from "@astryxdesign/core/Grid";
import { Heading } from "@astryxdesign/core/Heading";
import { Icon } from "@astryxdesign/core/Icon";
import {
  HStack,
  Layout,
  LayoutContent,
  LayoutFooter,
  VStack,
} from "@astryxdesign/core/Layout";
import { Spinner } from "@astryxdesign/core/Spinner";
import { StatusDot } from "@astryxdesign/core/StatusDot";
import {
  SideNav,
  SideNavItem,
  SideNavSection,
} from "@astryxdesign/core/SideNav";
import { ClickableCard } from "@astryxdesign/core/ClickableCard";
import { Collapsible } from "@astryxdesign/core/Collapsible";
import { Text } from "@astryxdesign/core/Text";
import { Timestamp } from "@astryxdesign/core/Timestamp";
import { TopNav, TopNavHeading } from "@astryxdesign/core/TopNav";
import {
  ShieldCheck,
  Inbox as InboxIcon,
  History as HistoryIcon,
  KeyRound,
  Activity,
  Server,
  Users,
  Rss,
  SlidersHorizontal,
} from "lucide-react";
import { CountPill, StatusPill, useDialogReturnFocus } from "./components/ui";
import { formatCount, identityName } from "./status";
import "@astryxdesign/core/reset.css";
import "@astryxdesign/core/astryx.css";
import { themes, defaultThemeSlug } from "./astryx-themes";
import type {
  Service,
  Agent,
  Grant,
  Request,
  ReleaseRequest,
  ServiceIdentity,
  SnapshotResponse,
} from "./types";
import { api } from "./api";
import { openTab, useRoute } from "./search/route";
import { Inbox } from "./components/Inbox";
import { Requests } from "./components/Requests";
import { Grants } from "./components/Grants";
import { History } from "./components/History";
import { Registry } from "./components/Registry";
import { RegistrationEditor } from "./components/RegistrationEditor";
import { PrincipalIssuers } from "./components/PrincipalIssuers";
import { ServiceIdentities } from "./components/ServiceIdentities";
import { ApprovalReaders } from "./components/ApprovalReaders";
import { PolicySettings } from "./components/Policy";
const tabs = [
  { id: "inbox", label: "Approval inbox", icon: InboxIcon, group: "Access" },
  {
    id: "requests",
    label: "Recent requests",
    icon: HistoryIcon,
    group: "Access",
  },
  { id: "grants", label: "Active grants", icon: KeyRound, group: "Access" },
  {
    id: "authorizations",
    label: "Recent authorizations",
    icon: Activity,
    group: "Activity",
  },
  { id: "services", label: "Services", icon: Server, group: "Administration" },
  {
    id: "identities",
    label: "Identity registry",
    icon: Users,
    group: "Administration",
  },
  {
    id: "readers",
    label: "Approval readers",
    icon: Rss,
    group: "Administration",
  },
  {
    id: "policy",
    label: "Trust and limits",
    icon: SlidersHorizontal,
    group: "Administration",
  },
];
const queryClient = new QueryClient({
  defaultOptions: {
    queries: { retry: 1, staleTime: 5000, refetchOnWindowFocus: true },
  },
});
function App() {
  const client = useQueryClient();
  const route = useRoute();
  const tab = tabs.some((t) => t.id === route.tab) ? route.tab : "inbox";
  const phone = useMediaQuery("(max-width: 639px)");
  const [mobileOpen, setMobileOpen] = useState(false);
  const [busy, setBusy] = useState(false);
  const busyRef = useRef(false);
  // Successes are only announced: a banner shifts the tables under the
  // operator's pointer, and the change itself is visible in the data.
  const announce = useAnnounce();
  const [error, setError] = useState("");
  const [now, setNow] = useState(Date.now());
  const [editor, setEditor] = useState<{
    kind: "agent" | "service";
    item?: Agent | Service;
  } | null>(null);
  const [confirm, setConfirm] = useState<{
    title: string;
    text: string;
    action: () => Promise<unknown>;
    // A destructive confirm says what it does on its button.
    destructive?: string;
  } | null>(null);
  useDialogReturnFocus(!!editor || !!confirm);
  useEffect(() => {
    const id = window.setInterval(() => setNow(Date.now()), 1000);
    return () => clearInterval(id);
  }, []);
  const snapshot = useQuery({
    queryKey: ["snapshot"],
    queryFn: ({ signal }) => api<SnapshotResponse>("snapshot", { signal }),
    refetchInterval: busy ? false : 15000,
    enabled: !busy,
  });
  const data = snapshot.data?.snapshot;
  const services = data?.services || [];
  const agents = data?.agents || [];
  const issuers = data?.principal_issuers || [];
  const issuerPrincipals = data?.issuer_principals || [];
  const serviceIdentities = data?.service_identities || [];
  // Issuer principals are not registrations, but grants and history still
  // filter by their full agent ID.
  const filterAgents = [
    ...agents,
    ...Array.from(
      new Set(
        [...(data?.active_grants || []), ...(data?.pending_requests || [])]
          .map((g) => g.agent_id)
          .filter(
            (id) =>
              (issuers.some((i) => id.startsWith(i.agent_id_prefix)) ||
                serviceIdentities.some((s) => s.id === id)) &&
              !agents.some((a) => a.id === id),
          ),
      ),
    )
      .sort()
      .map((id) => ({ id, enabled: true, active_key_count: 0 })),
  ];
  const requests = data?.pending_requests || [];
  const releases = data?.pending_releases || [];
  const grants = data?.active_grants || [];
  const waiting = requests.length + releases.length;
  const serviceIdentityGrants = grants.reduce<Record<string, number>>(
    (counts, g) => {
      if (g.owner_kind === "service")
        counts[g.agent_id] = (counts[g.agent_id] || 0) + 1;
      return counts;
    },
    {},
  );
  const serviceName = (id: string) =>
    services.find((s) => s.id === id)?.display_name || id || "Unknown service";
  async function mutate<T = unknown>(
    path: string,
    body: Record<string, unknown>,
    success: string,
  ): Promise<T> {
    if (busyRef.current) throw new Error("Another change is being saved.");
    busyRef.current = true;
    setBusy(true);
    setError("");
    try {
      await client.cancelQueries({ queryKey: ["snapshot"] });
      // Refresh the CSRF token and request nonce immediately before a mutation.
      const fresh = await api<SnapshotResponse>("snapshot");
      if (path === "decisions") {
        const request = fresh.snapshot.pending_requests?.find(
          (r) => r.id === body.request_id,
        );
        if (!request)
          throw new Error("This request has already been settled or expired.");
        body = { ...body, decision_nonce: request.decision_nonce };
      }
      if (path === "release-decisions") {
        const request = fresh.snapshot.pending_releases?.find(
          (r) => r.id === body.request_id,
        );
        if (!request)
          throw new Error("This release request has already been settled.");
        body = { ...body, decision_nonce: request.decision_nonce };
      }
      const result = await api<T>(path, {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          "X-Nebartva-CSRF": fresh.csrf,
        },
        body: JSON.stringify(body),
      });
      announce(success);
      await client.invalidateQueries();
      return result;
    } catch (e) {
      setError((e as Error).message);
      throw e;
    } finally {
      busyRef.current = false;
      setBusy(false);
    }
  }
  function revoke(g: Grant) {
    setConfirm({
      title: "Revoke this grant?",
      text: `${identityName(g.agent_id)} will lose this grant for ${serviceName(g.service_id)}. The next authorization check will reflect the revocation.`,
      destructive: "Revoke grant",
      action: () =>
        mutate(
          "revocations",
          { grant_id: g.id, reason: "operator_revocation" },
          "Grant revoked.",
        ),
    });
  }
  function decide(r: Request, index: number, approve: boolean) {
    const perform = () =>
      mutate(
        "decisions",
        { request_id: r.id, option_index: index, approve },
        approve ? "Request approved. Grant created." : "Request denied.",
      );
    if (approve && r.options[index].standing)
      setConfirm({
        title: "Approve standing access?",
        text: `${identityName(r.agent_id)} will have this capability for ${serviceName(r.service_id)} until you revoke it.`,
        action: perform,
      });
    else void perform().catch(() => {});
  }
  function approveStanding(r: Request) {
    setConfirm({
      title: "Approve standing access?",
      text: `${identityName(r.agent_id)} will have this capability for ${serviceName(r.service_id)} until you revoke it. This standing duration was selected in the Nebartva operator UI.`,
      action: () =>
        mutate(
          "decisions",
          {
            request_id: r.id,
            option_index: 0,
            approve: true,
            standing_override: true,
          },
          "Request approved as standing access. Grant created.",
        ),
    });
  }
  function decideRelease(r: ReleaseRequest, approve: boolean) {
    const perform = () =>
      mutate(
        "release-decisions",
        { request_id: r.id, approve },
        approve ? "Grant released." : "Grant kept active.",
      );
    if (approve)
      setConfirm({
        title: "Release this grant?",
        destructive: "Release grant",
        text: `${identityName(r.agent_id)} will lose this grant for ${serviceName(r.service_id)}.`,
        action: perform,
      });
    else void perform().catch(() => {});
  }
  function deleteAgent(item: Agent) {
    setConfirm({
      title: `Delete ${identityName(item.id)}?`,
      text: "This permanently removes the agent, its verification keys, and its request and grant history. Authorization checks it already made stay in the 90-day log. This cannot be undone.",
      destructive: "Delete agent",
      action: () =>
        mutate(
          "agent-delete",
          { agent_id: item.id },
          `Agent ${identityName(item.id)} deleted.`,
        ),
    });
  }
  function deleteService(item: Service) {
    setConfirm({
      title: `Delete ${item.display_name}?`,
      text: "This permanently removes the service, its credentials, and its settled request and grant history. Audit and authorization logs remain. Active grants and pending requests must be resolved first. This cannot be undone.",
      destructive: "Delete service",
      action: () =>
        mutate(
          "service-delete",
          { service_id: item.id, expected_revision: item.revision },
          `Service ${item.display_name} deleted.`,
        ),
    });
  }
  function toggleServiceIdentity(item: ServiceIdentity) {
    setConfirm({
      title: `${item.enabled ? "Disable" : "Enable"} ${identityName(item.id)}?`,
      text: item.enabled
        ? "Its signed requests are refused while it is disabled, and enrolling again does not re-enable it."
        : "Its signed requests will be accepted again.",
      action: () =>
        mutate(
          "service-identity-state",
          { id: item.id, expected_etag: item.etag, enabled: !item.enabled },
          `Service identity ${item.enabled ? "disabled" : "enabled"}.`,
        ),
    });
  }
  function deleteServiceIdentity(item: ServiceIdentity) {
    setConfirm({
      title: `Delete ${identityName(item.id)}?`,
      text: "This removes the identity and its signing keys. Its settled requests and grants stay in history. The service can enroll again afterwards, starting with no grants. This cannot be undone.",
      destructive: "Delete service identity",
      action: () =>
        mutate(
          "service-identity-delete",
          { id: item.id, expected_etag: item.etag },
          `Service identity ${identityName(item.id)} deleted.`,
        ),
    });
  }
  function toggle(kind: "agent" | "service", item: Agent | Service) {
    setConfirm({
      title: `${item.enabled ? "Disable" : "Enable"} ${kind === "service" ? serviceName(item.id) : identityName(item.id)}?`,
      text: item.enabled
        ? "New authorization checks for this registration will be denied while it is disabled."
        : "This registration will be available for authorization checks again.",
      action: () =>
        mutate(
          `${kind}-state`,
          { [`${kind}_id`]: item.id, enabled: !item.enabled },
          `${kind === "agent" ? "Agent" : "Service"} ${item.enabled ? "disabled" : "enabled"}.`,
        ),
    });
  }
  const unhealthy = services.filter(
    (s) => s.callback_last_checked_at && !s.callback_healthy,
  ).length;
  const abandoned = services.reduce((n, s) => n + s.revocation_abandoned, 0);
  const backlog = services.reduce((n, s) => n + s.revocation_backlog, 0);
  const healthProblems = unhealthy + abandoned;
  const oldest = requests.length
    ? Math.min(...requests.map((r) => Date.parse(r.created_at)))
    : null;
  const metrics = [
    {
      label: "Awaiting approval",
      value: waiting,
      sub: waiting ? "Requests and early releases" : "Queue clear",
      href: "#inbox",
      tone: waiting ? "warning" : "success",
    },
    {
      label: "Active grants",
      value: grants.filter((g) => g.standing || Date.parse(g.expires_at!) > now)
        .length,
      sub: `${formatCount(grants.filter((g) => g.standing).length)} standing grants`,
      href: "#grants",
      tone: "info",
    },
    {
      label: "Enabled services",
      value: `${formatCount(services.filter((s) => s.enabled).length)} / ${formatCount(services.length)}`,
      sub: `${formatCount(unhealthy)} unhealthy callbacks`,
      href: "#services?kind=enabled",
      tone: unhealthy ? "danger" : "success",
    },
    {
      label: "Registered identities",
      value: agents.length,
      sub: `${formatCount(issuerPrincipals.length)} issuer identities`,
      href: "#identities",
      tone: "neutral",
    },
  ];
  const summary = (
    <Grid columns={{ minWidth: 180, max: 4 }} gap={4}>
      {metrics.map((m) => (
        <ClickableCard
          key={m.label}
          variant={
            m.tone === "warning"
              ? "attentionWarning"
              : m.tone === "danger"
                ? "attentionDanger"
                : "default"
          }
          label={`View ${m.label.toLowerCase()}`}
          href={m.href}
        >
          <VStack gap={2}>
            <Text type="supporting">{m.label}</Text>
            <Text type="display-3" weight="bold" hasTabularNumbers>
              {data
                ? typeof m.value === "number"
                  ? formatCount(m.value)
                  : m.value
                : "—"}
            </Text>
            <Text type="supporting">{m.sub}</Text>
          </VStack>
        </ClickableCard>
      ))}
    </Grid>
  );
  const connection = snapshot.isError
    ? "Connection unavailable"
    : snapshot.data
      ? "Connected"
      : "Connecting…";
  return (
    <AppShell
      height="auto"
      variant="surface"
      mobileNav={{ isOpen: mobileOpen, onOpenChange: setMobileOpen }}
      sideNav={
        <SideNav aria-label="Operator navigation">
          {["Access", "Activity", "Administration"].map((group) => (
            <SideNavSection key={group} title={group}>
              {tabs
                .filter((t) => t.group === group)
                .map((t) => (
                  <SideNavItem
                    key={t.id}
                    label={t.label}
                    icon={t.icon}
                    href={`#${t.id}`}
                    isSelected={t.id === tab}
                    onClick={(e) => {
                      e.preventDefault();
                      openTab(t.id);
                      setMobileOpen(false);
                    }}
                    endContent={
                      t.id === "inbox" && waiting ? (
                        <CountPill
                          count={waiting}
                          noun="waiting requests"
                          tone="warning"
                        />
                      ) : t.id === "services" && healthProblems ? (
                        <CountPill
                          count={healthProblems}
                          noun="health problems"
                          tone="danger"
                        />
                      ) : undefined
                    }
                  />
                ))}
            </SideNavSection>
          ))}
        </SideNav>
      }
      topNav={
        <TopNav
          label="Nebartva"
          heading={
            <TopNavHeading
              heading="Nebartva"
              subheading="Operator console"
              headingHref="#inbox"
              logo={<Icon icon={ShieldCheck} color="accent" />}
            />
          }
          endContent={
            <HStack gap={2} align="center">
              <StatusDot
                variant={
                  snapshot.isError
                    ? "error"
                    : snapshot.data
                      ? "success"
                      : "neutral"
                }
                label={connection}
              />
              <Text type="supporting">{connection}</Text>
              {snapshot.data?.operator?.name && (
                <Text type="supporting" maxLines={1}>
                  · {snapshot.data.operator.name}
                </Text>
              )}
            </HStack>
          }
        />
      }
    >
      <Layout
        height="auto"
        contentWidth={1640}
        content={
          <LayoutContent padding={6} isScrollable={false}>
            <VStack gap={6}>
              {tab === "inbox" && (
                <VStack gap={6}>
                  <HStack gap={4} justify="between" align="end" wrap="wrap">
                    <VStack gap={2}>
                      <Heading level={1}>Access management</Heading>
                      <Text type="supporting">
                        Review requests, manage access, and follow authorization
                        activity.
                      </Text>
                    </VStack>
                    <HStack gap={3} align="center">
                      {snapshot.data && (
                        <Text type="supporting">
                          Updated{" "}
                          <Timestamp
                            value={new Date(
                              snapshot.dataUpdatedAt,
                            ).toISOString()}
                            format="relative"
                            type="inherit"
                            isLive
                          />
                        </Text>
                      )}
                      <Button
                        label="Refresh"
                        isLoading={snapshot.isFetching}
                        isDisabled={busy}
                        onClick={() => {
                          void client.invalidateQueries();
                        }}
                      />
                    </HStack>
                  </HStack>
                  {data && (
                    <Card
                      variant={
                        healthProblems
                          ? "attentionDanger"
                          : waiting
                            ? "attentionWarning"
                            : "attentionSuccess"
                      }
                      role="status"
                    >
                      <HStack gap={4} wrap="wrap" align="center">
                        <VStack gap={2}>
                          <StatusPill
                            label={
                              healthProblems
                                ? "Service attention needed"
                                : waiting
                                  ? "Waiting for your decision"
                                  : "All clear"
                            }
                            tone={
                              healthProblems
                                ? "danger"
                                : waiting
                                  ? "warning"
                                  : "success"
                            }
                            icon={
                              healthProblems
                                ? "error"
                                : waiting
                                  ? "clock"
                                  : "success"
                            }
                          />
                          <Heading level={2}>
                            {healthProblems
                              ? `${formatCount(unhealthy)} unhealthy callbacks · ${formatCount(abandoned)} abandoned revocations`
                              : waiting
                                ? `${formatCount(waiting)} requests need a human decision`
                                : "No approvals waiting · services healthy"}
                          </Heading>
                          <Text type="supporting">
                            {formatCount(backlog)} revocation notifications
                            pending
                            {oldest && (
                              <>
                                {" "}
                                · Oldest approval request{" "}
                                <Timestamp
                                  value={new Date(oldest).toISOString()}
                                  format="relative_short"
                                  type="inherit"
                                  isLive
                                />
                              </>
                            )}
                          </Text>
                        </VStack>
                        {(healthProblems > 0 || waiting > 0) && (
                          <Button
                            label={
                              healthProblems
                                ? "Review service health"
                                : "Review approvals"
                            }
                            variant="primary"
                            href={healthProblems ? "#services" : "#inbox"}
                          />
                        )}
                      </HStack>
                    </Card>
                  )}
                  {phone ? (
                    <Collapsible
                      defaultIsOpen={false}
                      trigger="Workspace summary"
                    >
                      {summary}
                    </Collapsible>
                  ) : (
                    summary
                  )}
                </VStack>
              )}
              {(error || snapshot.isError) && (
                <Banner
                  status="error"
                  title={error || snapshot.error?.message || "Request failed"}
                  description={
                    snapshot.data
                      ? "Displayed data may be out of date."
                      : undefined
                  }
                  endContent={
                    <Button
                      label="Retry"
                      size="sm"
                      onClick={() => {
                        setError("");
                        void client.invalidateQueries();
                      }}
                    />
                  }
                />
              )}
              <VStack>
                <VStack
                  paddingBlock={4}
                  as="section"
                  aria-label={tabs.find((t) => t.id === tab)?.label}
                >
                  {!data ? (
                    snapshot.isError ? (
                      <Text type="supporting">
                        Operator data is unavailable.
                      </Text>
                    ) : (
                      <Spinner label="Loading your workspace…" />
                    )
                  ) : tab === "inbox" ? (
                    <Inbox
                      requests={requests}
                      releases={releases}
                      serviceName={serviceName}
                      now={now}
                      busy={busy}
                      decide={decide}
                      approveStanding={approveStanding}
                      decideRelease={decideRelease}
                    />
                  ) : tab === "requests" ? (
                    <Requests
                      active
                      services={services}
                      agents={filterAgents}
                    />
                  ) : tab === "grants" ? (
                    <Grants
                      grants={grants}
                      services={services}
                      agents={filterAgents}
                      now={now}
                      busy={busy}
                      revoke={revoke}
                    />
                  ) : tab === "authorizations" ? (
                    <History active services={services} agents={filterAgents} />
                  ) : tab === "services" ? (
                    <Registry
                      kind="service"
                      items={services}
                      busy={busy}
                      edit={(item) => setEditor({ kind: "service", item })}
                      toggle={(item) => toggle("service", item)}
                      remove={(item) => deleteService(item as Service)}
                    />
                  ) : tab === "policy" ? (
                    <PolicySettings
                      busy={busy}
                      mutate={mutate}
                      confirm={setConfirm}
                      services={services}
                    />
                  ) : tab === "readers" ? (
                    <ApprovalReaders
                      busy={busy}
                      mutate={mutate}
                      confirm={setConfirm}
                    />
                  ) : (
                    <VStack gap={10}>
                      <Registry
                        kind="agent"
                        items={agents}
                        busy={busy}
                        edit={(item) => setEditor({ kind: "agent", item })}
                        toggle={(item) => toggle("agent", item)}
                        remove={(item) => deleteAgent(item as Agent)}
                      />
                      <PrincipalIssuers
                        items={issuers}
                        principals={issuerPrincipals}
                        busy={busy}
                        toggle={(p) =>
                          toggle("agent", {
                            id: p.id,
                            enabled: p.enabled,
                            active_key_count: 0,
                          })
                        }
                      />
                      <ServiceIdentities
                        items={serviceIdentities}
                        grantCounts={serviceIdentityGrants}
                        busy={busy}
                        toggle={toggleServiceIdentity}
                        remove={deleteServiceIdentity}
                      />
                    </VStack>
                  )}
                </VStack>
              </VStack>
            </VStack>
          </LayoutContent>
        }
      />
      {editor && (
        <RegistrationEditor
          kind={editor.kind}
          item={editor.item}
          busy={busy}
          close={() => setEditor(null)}
          save={async (body) => {
            await mutate(
              `registrations/${editor.kind}`,
              body,
              "Registration saved.",
            );
            setEditor(null);
          }}
        />
      )}
      <Dialog
        isOpen={!!confirm}
        onOpenChange={(open) => {
          if (!open && !busy) setConfirm(null);
        }}
        purpose="form"
        width={480}
      >
        <Layout
          height="auto"
          header={<DialogHeader title={confirm?.title || "Confirm change"} />}
          content={
            <LayoutContent>
              <VStack gap={4}>
                <Text as="p">{confirm?.text}</Text>
                {error && (
                  <Banner
                    status="error"
                    title="Change not saved"
                    description={error}
                  />
                )}
              </VStack>
            </LayoutContent>
          }
          footer={
            <LayoutFooter>
              <HStack gap={2} justify="end">
                <Button
                  label="Cancel"
                  isDisabled={busy}
                  onClick={() => setConfirm(null)}
                />
                <Button
                  label={confirm?.destructive || "Confirm"}
                  variant={confirm?.destructive ? "danger" : "primary"}
                  isLoading={busy}
                  onClick={() => {
                    void confirm
                      ?.action()
                      .then(() => setConfirm(null))
                      .catch(() => {});
                  }}
                />
              </HStack>
            </LayoutFooter>
          }
        />
      </Dialog>
    </AppShell>
  );
}
createRoot(document.getElementById("root")!).render(
  <StrictMode>
    <QueryClientProvider client={queryClient}>
      <Theme theme={themes[defaultThemeSlug]} mode="light">
        <App />
      </Theme>
    </QueryClientProvider>
  </StrictMode>,
);
