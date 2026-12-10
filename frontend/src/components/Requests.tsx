import { useMemo, useState } from "react";

import { Banner } from "@astryxdesign/core/Banner";
import { Button } from "@astryxdesign/core/Button";
import { VStack } from "@astryxdesign/core/Layout";
import type { PowerSearchConfig } from "@astryxdesign/core/PowerSearch";
import { Spinner } from "@astryxdesign/core/Spinner";
import { pixel, proportional } from "@astryxdesign/core/Table";
import type { TableColumn } from "@astryxdesign/core/Table";
import { Text } from "@astryxdesign/core/Text";
import { CircleDot, Inbox } from "lucide-react";
import type { Service, Agent, RequestRecord } from "../types";
import { optionLabel } from "../filters";
import { field, setOps, textField, timeOps } from "../search/operators";
import { useUrlFilters } from "../search/route";
import { timeCodec } from "../search/time";
import { historySubjects, referenceCodec } from "./History";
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

import { Identity, Status } from "./ui";
import { humanize } from "../status";
import type { Sort } from "./shared";

const codec = { explicit: ["created"], custom: { created: timeCodec } };
// Outcome words for each stored status; the value is the API's. Rows word
// an approval by kind: a grant request is granted, a release released.
const outcomes = [
  { value: "approved", label: "approved" },
  { value: "denied", label: "denied" },
  { value: "pending", label: "pending" },
  { value: "expired", label: "expired" },
  { value: "cancelled", label: "cancelled" },
];

function requestSearch(
  agents: readonly Agent[],
  services: readonly Service[],
): PowerSearchConfig {
  return {
    name: "RequestSearch",
    contentSearchFieldKey: "q",
    fields: [
      textField("Purpose, capability, its title or summary, or the request ID"),
      ...historySubjects(agents, services),
      field(
        "kind",
        "kind",
        "Request",
        Inbox,
        setOps([
          { value: "access", label: "access" },
          { value: "release", label: "release" },
        ]),
        { description: "Access to a capability, or releasing a grant early" },
      ),
      field("set", "status", "Outcome", CircleDot, setOps(outcomes)),
      field("time", "created", "Requested", "calendar", timeOps()),
    ],
  };
}

export function Requests({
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
  const config = useMemo(() => requestSearch(agents, services), [subjectKey]);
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
  const { query, invalid, pagination } = useHistoryPage<RequestRecord>(
    "requests",
    filters,
    active,
    sort,
  );
  const serviceName = (id: string) =>
    services.find((s) => s.id === id)?.display_name || id || "Unknown service";
  const rows = query.data?.items ?? [];
  const columns: TableColumn<RequestRecord>[] = [
    {
      key: "created_at",
      header: "Requested",
      width: pixel(115),
      renderCell: (r) => <When value={r.created_at} />,
    },
    {
      key: "agent_id",
      header: "Agent",
      width: proportional(1, { minWidth: 80 }),
      renderCell: (r) => (
        <VStack gap={1}>
          <Identity id={r.agent_id} />
          {r.origin === "service" && <Text type="supporting">Via service</Text>}
        </VStack>
      ),
    },
    {
      key: "service_id",
      header: "Service",
      width: proportional(1, { minWidth: 80 }),
      renderCell: (r) => (
        <Stacked primary={serviceName(r.service_id)} secondary={r.service_id} />
      ),
    },
    {
      key: "capability",
      header: "Capability",
      width: proportional(1.5, { minWidth: 100 }),
      renderCell: (r) => (
        <Stacked
          primary={r.display?.title || r.canonical_type}
          secondary={r.canonical_type}
        />
      ),
    },
    {
      key: "requested_option",
      header: "Asked for",
      width: pixel(140),
      renderCell: (r) =>
        r.kind === "release" ? (
          <Text>Release grant</Text>
        ) : (
          <Text>{r.requested_option && optionLabel(r.requested_option)}</Text>
        ),
    },
    {
      key: "purpose",
      header: "Purpose",
      width: proportional(1.5, { minWidth: 100 }),
      renderCell: (r) =>
        r.kind === "release" ? (
          <Text type="supporting" maxLines={1}>
            Give the grant back before it ends
          </Text>
        ) : (
          <Text wordBreak="break-word">
            <Match text={r.purpose || "—"} />
          </Text>
        ),
    },
    {
      key: "status",
      header: "Outcome",
      width: pixel(120),
      renderCell: (r) => <Outcome request={r} />,
    },
    {
      key: "decided_at",
      header: "Decided",
      width: pixel(115),
      renderCell: (r) =>
        r.decided_at ? (
          <VStack gap={0.5}>
            <When value={r.decided_at} />
            <Text type="supporting" maxLines={1}>
              {r.decided_by ? (
                <Identity id={r.decided_by} name={r.decided_by_name} />
              ) : (
                "—"
              )}
            </Text>
          </VStack>
        ) : (
          <Text type="supporting">
            {r.status === "pending" ? "Awaiting decision" : "—"}
          </Text>
        ),
    },
  ];
  return (
    <MatchScope filters={filters}>
      <VStack gap={4}>
        <PanelHeader
          title="Recent requests"
          description="Everything agents and services have asked for, including early grant releases, and what happened to each request. Sort any column to explore the full history."
        />
        <SearchBar
          config={config}
          filters={filters}
          onChange={setFilters}
          label="Search and filter request history"
          placeholder="Search purposes and capabilities, or filter by agent, service, outcome or time"
          resultCount={
            query.isFetching
              ? "Searching…"
              : `${rows.length} request${rows.length === 1 ? "" : "s"} on this page`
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
            title="Request history is unavailable"
            description={query.error.message}
            endContent={
              <Button label="Retry" onClick={() => void query.refetch()} />
            }
          />
        ) : !query.data ? (
          <Spinner label="Loading request history…" />
        ) : !rows.length ? (
          <NoRows
            filters={filters}
            onChange={setFilters}
            emptyTitle="No requests yet"
            emptyDescription="Grant requests from agents and services appear here as they arrive."
            noun="requests"
          />
        ) : (
          <DataTable
            label="request history"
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

function Outcome({ request: r }: { request: RequestRecord }) {
  const note =
    r.kind === "release"
      ? r.status === "cancelled"
        ? "The grant ended first"
        : ""
      : [
          r.selected_option &&
          r.requested_option &&
          optionLabel(r.selected_option) !== optionLabel(r.requested_option)
            ? `As ${optionLabel(r.selected_option)}`
            : "",
          r.grant_state && r.grant_state !== "active"
            ? `Grant ${humanize(r.grant_state).toLowerCase()}`
            : "",
        ]
          .filter(Boolean)
          .join(" · ");
  return (
    <VStack gap={1}>
      <Status value={r.status} kind={r.kind} />
      {note && <Text type="supporting">{note}</Text>}
    </VStack>
  );
}
