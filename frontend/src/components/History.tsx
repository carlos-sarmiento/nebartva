import { useMemo, useState } from "react";

import { Banner } from "@astryxdesign/core/Banner";
import { Button } from "@astryxdesign/core/Button";
import { VStack } from "@astryxdesign/core/Layout";
import type { PowerSearchConfig } from "@astryxdesign/core/PowerSearch";
import { Spinner } from "@astryxdesign/core/Spinner";
import { pixel, proportional } from "@astryxdesign/core/Table";
import type { TableColumn } from "@astryxdesign/core/Table";
import { Text } from "@astryxdesign/core/Text";
import { Bot, CircleDot, Scan, Server } from "lucide-react";
import type { Service, Agent, Authorization } from "../types";
import {
  field,
  items,
  referenceOps,
  setOps,
  textField,
  timeOps,
} from "../search/operators";
import { useUrlFilters } from "../search/route";
import { timeCodec } from "../search/time";
import {
  DataTable,
  MatchScope,
  Match,
  When,
  NoRows,
  PanelHeader,
  SearchBar,
  Stacked,
  useHistoryPage,
} from "./shared";

import { Identity, Status, TechnicalDetails } from "./ui";
import { humanize, identityName } from "../status";
import type { Sort } from "./shared";

const codec = { explicit: ["created"], custom: { created: timeCodec } };

export function historySubjects(
  agents: readonly Agent[],
  services: readonly Service[],
) {
  return [
    field(
      "set",
      "agent",
      "Agent",
      Bot,
      referenceOps(
        agents.map((a) => ({ id: a.id, label: identityName(a.id) })),
      ),
    ),
    field(
      "set",
      "service",
      "Service",
      Server,
      referenceOps(services.map((s) => ({ id: s.id, label: s.display_name }))),
    ),
  ];
}

export function referenceCodec(
  agents: readonly Agent[],
  services: readonly Service[],
) {
  const valid = (id: string) =>
    id.length > 0 && id.length <= 128 && !id.includes(",");
  return {
    agent: (id: string) =>
      valid(id)
        ? { id, label: identityName(agents.find((a) => a.id === id)?.id ?? id) }
        : undefined,
    service: (id: string) =>
      valid(id)
        ? {
            id,
            label:
              services.find((s) => s.id === id)?.display_name || humanize(id),
          }
        : undefined,
  };
}

function authorizationSearch(
  agents: readonly Agent[],
  services: readonly Service[],
): PowerSearchConfig {
  return {
    name: "AuthorizationSearch",
    contentSearchFieldKey: "q",
    fields: [
      textField("Reason, grant ID, correlation ID or agent"),
      ...historySubjects(agents, services),
      field(
        "set",
        "decision",
        "Decision",
        CircleDot,
        setOps(items(["allow", "deny"])),
      ),
      field("set", "scope", "Scope", Scan, setOps(items(["agent", "session"]))),
      field("time", "created", "Checked", "calendar", timeOps(), {
        description: "When the authorization check ran",
      }),
    ],
  };
}

export function History({
  active,
  services,
  agents,
}: {
  active: boolean;
  services: Service[];
  agents: Agent[];
}) {
  const subjectKey = [
    ...agents.map((a) => a.id),
    "",
    ...services.map((s) => `${s.id}\t${s.display_name}`),
  ].join("\n");
  // Keyed on content: the snapshot refetch hands over new arrays each time.
  const config = useMemo(
    () => authorizationSearch(agents, services),
    [subjectKey],
  );
  const { filters, setFilters, rejected } = useUrlFilters(
    config,
    useMemo(
      () => ({ ...codec, entity: referenceCodec(agents, services) }),
      [subjectKey],
    ),
  );
  const [sort, setSort] = useState<Sort>({
    key: "created_at",
    direction: "descending",
  });
  const { query, invalid, pagination } = useHistoryPage<Authorization>(
    "authorizations",
    filters,
    active,
    sort,
  );
  const serviceName = (id: string) =>
    services.find((s) => s.id === id)?.display_name || id || "Unknown service";
  const rows = query.data?.items ?? [];
  const columns: TableColumn<Authorization>[] = [
    {
      key: "created_at",
      header: "Checked",
      width: pixel(130),
      renderCell: (e) => <When value={e.created_at} />,
    },
    {
      key: "agent_id",
      header: "Agent",
      width: pixel(110),
      renderCell: (e) => <Identity id={e.agent_id} />,
    },
    {
      key: "service_id",
      header: "Service",
      width: pixel(180),
      renderCell: (e) => (
        <Stacked primary={serviceName(e.service_id)} secondary={e.service_id} />
      ),
    },
    {
      key: "scope",
      header: "Scope",
      width: pixel(110),
      renderCell: (e) => <Text>{e.scope ? humanize(e.scope) : "—"}</Text>,
    },
    {
      key: "decision",
      header: "Decision",
      width: pixel(110),
      renderCell: (e) => <Status value={e.decision} kind="authorization" />,
    },
    {
      key: "reason",
      header: "Reason / reference",
      width: proportional(1, { minWidth: 200 }),
      renderCell: (e) => (
        <VStack gap={2}>
          <Text>
            <Match text={humanize(e.reason || "Grant matched")} />
          </Text>
          <TechnicalDetails
            values={{
              "Grant ID": e.grant_id,
              "Correlation ID": e.correlation_id,
            }}
          />
        </VStack>
      ),
    },
  ];
  return (
    <MatchScope filters={filters}>
      <VStack gap={4}>
        <PanelHeader
          title="Recent authorizations"
          description="Search the full retained history. Filters and sorting apply before pagination."
        />
        <SearchBar
          config={config}
          filters={filters}
          onChange={setFilters}
          label="Search and filter authorization history"
          placeholder="Search reasons and references, or filter by agent, service, decision or time"
          resultCount={
            query.isFetching
              ? "Searching…"
              : `${rows.length} decision${rows.length === 1 ? "" : "s"} on this page`
          }
          rejected={rejected}
        />
        {invalid ? (
          <Banner
            status="error"
            title="The time filters leave no window"
            description="An after time must come before the before time."
          />
        ) : query.isError ? (
          <Banner
            status="error"
            title="History is unavailable"
            description={query.error.message}
            endContent={
              <Button label="Retry" onClick={() => void query.refetch()} />
            }
          />
        ) : !query.data ? (
          <Spinner label="Loading authorization history…" />
        ) : !rows.length ? (
          <NoRows
            filters={filters}
            onChange={setFilters}
            emptyTitle="No authorization checks yet"
            emptyDescription="Every check a service makes is recorded here for 90 days."
            noun="authorizations"
          />
        ) : (
          <DataTable
            label="authorization history"
            sort={sort}
            onSort={setSort}
            data={rows}
            columns={columns}
            idKey="id"
            hasHover
            textOverflow="truncate"
          />
        )}
        {pagination}
      </VStack>
    </MatchScope>
  );
}
