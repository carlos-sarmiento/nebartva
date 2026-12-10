import { useMemo } from "react";

import { Button } from "@astryxdesign/core/Button";
import { VStack } from "@astryxdesign/core/Layout";
import type { PowerSearchConfig } from "@astryxdesign/core/PowerSearch";
import { pixel, proportional } from "@astryxdesign/core/Table";
import type { TableColumn } from "@astryxdesign/core/Table";
import { Text } from "@astryxdesign/core/Text";
import { Bot, Server } from "lucide-react";
import { Status, StatusPill, Identity, RowActions } from "./ui";
import { identityName, formatCount } from "../status";
import type { Service, Agent } from "../types";
import { filterRegistry } from "../filters";
import { field, items, setOps, textField } from "../search/operators";
import { useUrlFilters } from "../search/route";
import {
  DataTable,
  MatchScope,
  NoRows,
  PanelHeader,
  SearchBar,
  Stacked,
} from "./shared";

// Kind conditions on the registration: "Service: is disabled".
const serviceSearch: PowerSearchConfig = {
  name: "ServiceSearch",
  contentSearchFieldKey: "q",
  fields: [
    textField("Name, ID, or callback origin"),
    field(
      "kind",
      "service",
      "Service",
      Server,
      setOps(
        items(["enabled", "disabled", "healthy", "unhealthy", "unchecked"]),
      ),
      { description: "Its state and callback health" },
    ),
  ],
};
const agentSearch: PowerSearchConfig = {
  name: "AgentSearch",
  contentSearchFieldKey: "q",
  fields: [
    textField("Agent ID"),
    field(
      "kind",
      "agent",
      "Agent",
      Bot,
      setOps(items(["enabled", "disabled"])),
    ),
  ],
};

export function Registry({
  kind,
  items: all,
  busy,
  edit,
  toggle,
  remove,
}: {
  kind: "agent" | "service";
  items: (Agent | Service)[];
  busy: boolean;
  edit: (item?: Agent | Service) => void;
  toggle: (item: Agent | Service) => void;
  remove?: (item: Agent | Service) => void;
}) {
  const config = kind === "agent" ? agentSearch : serviceSearch;
  const { filters, setFilters, rejected } = useUrlFilters(config);
  const filtered = useMemo(() => filterRegistry(all, filters), [all, filters]);
  const noun = kind === "agent" ? "agents" : "services";
  const status: TableColumn<Agent | Service> = {
    key: "enabled",
    header: "Status",
    width: pixel(110),
    // Enabled is the normal state; only a disabled registration is badged.
    renderCell: (i) => (
      <Status value={i.enabled ? "enabled" : "disabled"} kind="registration" />
    ),
  };
  const actions: TableColumn<Agent | Service> = {
    key: "actions",
    header: "Actions",
    width: pixel(250),
    renderCell: (i) => (
      <RowActions
        record={"display_name" in i ? i.display_name : identityName(i.id)}
        busy={busy}
        actions={[
          { label: "Edit", run: () => edit(i) },
          {
            label: i.enabled ? "Disable" : "Enable",
            run: () => toggle(i),
            destructive: i.enabled,
          },
          ...(remove && !i.enabled
            ? [
                {
                  label: "Delete",
                  run: () => remove(i),
                  destructive: true,
                },
              ]
            : []),
        ]}
      />
    ),
  };
  const columns: TableColumn<Agent | Service>[] =
    kind === "agent"
      ? [
          {
            key: "id",
            header: "Agent",
            width: proportional(2),
            renderCell: (i) => <Identity id={i.id} />,
          },
          status,
          {
            key: "keys",
            header: "Verification keys",
            width: pixel(160),
            align: "end",
            renderCell: (i) =>
              "active_key_count" in i ? (
                <Text>{formatCount(i.active_key_count)} active</Text>
              ) : null,
          },
          actions,
        ]
      : [
          {
            key: "id",
            header: "Service",
            width: proportional(1),
            renderCell: (i) => (
              <Stacked
                primary={"display_name" in i ? i.display_name : i.id}
                secondary={"callback_origin" in i ? i.callback_origin : i.id}
              />
            ),
          },
          status,
          {
            key: "callback",
            header: "Callback",
            width: proportional(1.5),
            renderCell: (i) =>
              "callback_origin" in i ? <CallbackHealth service={i} /> : null,
          },
          {
            key: "revocation",
            header: "Revocation push",
            width: proportional(1),
            renderCell: (i) =>
              "callback_origin" in i ? <RevocationPush service={i} /> : null,
          },
          {
            key: "tokens",
            header: "Service tokens",
            width: pixel(150),
            align: "end",
            renderCell: (i) =>
              "active_token_count" in i ? (
                <Text>{formatCount(i.active_token_count)} active</Text>
              ) : null,
          },
          actions,
        ];
  return (
    <MatchScope filters={filters}>
      <VStack gap={4}>
        <PanelHeader
          title={kind === "agent" ? "Registered Agents" : "Services"}
          description={
            kind === "agent"
              ? "Manage agent registrations and their verification keys."
              : "Manage service registrations and inspect callback health."
          }
          count={filtered.length}
          action={
            <Button
              label={kind === "agent" ? "Add agent" : "Add service"}
              variant="primary"
              isDisabled={busy}
              onClick={() => edit()}
            />
          }
        />
        <SearchBar
          config={config}
          filters={filters}
          onChange={setFilters}
          label={`Search and filter ${noun}`}
          placeholder={
            kind === "agent"
              ? "Search agents, or filter by state"
              : "Search services, or filter by state and callback health"
          }
          resultCount={`${filtered.length} ${filtered.length === 1 ? noun.slice(0, -1) : noun}`}
          rejected={rejected}
        />
        {!filtered.length ? (
          <NoRows
            filters={all.length ? filters : []}
            onChange={setFilters}
            emptyTitle={`No ${noun} registered`}
            emptyDescription={`Add ${kind === "agent" ? "an agent" : "a service"} to get started.`}
            noun={noun}
          />
        ) : (
          <DataTable
            label={noun}
            sortValue={(row, key) =>
              key === "id"
                ? "display_name" in row
                  ? row.display_name
                  : identityName(row.id)
                : key === "enabled"
                  ? Number(row.enabled)
                  : key === "keys"
                    ? "active_key_count" in row
                      ? row.active_key_count
                      : 0
                    : key === "tokens"
                      ? "active_token_count" in row
                        ? row.active_token_count
                        : 0
                      : key === "callback"
                        ? "callback_healthy" in row
                          ? !row.callback_last_checked_at
                            ? "Not checked"
                            : row.callback_healthy
                              ? "Healthy"
                              : "Unhealthy"
                          : ""
                        : key === "revocation"
                          ? "revocation_backlog" in row
                            ? row.revocation_abandoned + row.revocation_backlog
                            : 0
                          : ""
            }
            data={filtered}
            columns={columns}
            idKey="id"
            hasHover
            textOverflow="truncate"
          />
        )}
      </VStack>
    </MatchScope>
  );
}

// Callback health with error details when available.
function CallbackHealth({ service: s }: { service: Service }) {
  return (
    <VStack gap={0.5} align="start">
      <Status
        kind="registration"
        value={
          !s.callback_last_checked_at
            ? "unchecked"
            : s.callback_healthy
              ? "healthy"
              : "unhealthy"
        }
      />
      {s.callback_error && (
        <Text type="supporting" maxLines={1}>
          {s.callback_error}
        </Text>
      )}
    </VStack>
  );
}

// Every service is pushed revocations at its derived callback; show any
// backlog, otherwise the callback itself.
function RevocationPush({ service: s }: { service: Service }) {
  return (
    <VStack gap={0.5} align="start">
      {s.revocation_abandoned > 0 ? (
        <StatusPill
          label={`${formatCount(s.revocation_abandoned)} abandoned`}
          tone="danger"
          icon="error"
        />
      ) : (
        <Text type="supporting" maxLines={1}>
          {s.revocation_backlog > 0
            ? `${s.revocation_backlog} pending`
            : s.revocation_url}
        </Text>
      )}
    </VStack>
  );
}
