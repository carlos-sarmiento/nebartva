import { useMemo, useState } from "react";

import { Collapsible } from "@astryxdesign/core/Collapsible";
import { VStack } from "@astryxdesign/core/Layout";
import { Pagination } from "@astryxdesign/core/Pagination";
import type { PowerSearchConfig } from "@astryxdesign/core/PowerSearch";
import { pixel, proportional } from "@astryxdesign/core/Table";
import type { TableColumn } from "@astryxdesign/core/Table";
import { Text } from "@astryxdesign/core/Text";
import { Bot, Hourglass, KeyRound, Scan, Server, Timer } from "lucide-react";
import type { Grant, Service, Agent } from "../types";
import {
  duration,
  durationBuckets,
  filterGrants,
  idleSince,
  sortGrants,
} from "../filters";
import type { GrantSortKey, SortDirection } from "../filters";
import {
  field,
  items,
  referenceOps,
  setOps,
  textField,
  timeOps,
} from "../search/operators";
import { useUrlFilters } from "../search/route";
import { dateWords, timeCodec } from "../search/time";
import {
  DataTable,
  Match,
  MatchScope,
  NoRows,
  PanelHeader,
  SearchBar,
  Stacked,
  When,
} from "./shared";

import { Identity, Status, RowActions } from "./ui";
import { identityName, humanize } from "../status";

import { referenceCodec } from "./History";
const PAGE = 25;
const codec = { explicit: ["lastused"], custom: { lastused: timeCodec } };

function grantSearch(
  agents: readonly Agent[],
  services: readonly Service[],
): PowerSearchConfig {
  return {
    name: "GrantSearch",
    contentSearchFieldKey: "q",
    fields: [
      textField("Capability, its title or summary, or the grant ID"),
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
        referenceOps(
          services.map((s) => ({ id: s.id, label: s.display_name })),
        ),
      ),
      field("set", "scope", "Scope", Scan, setOps(items(["agent", "session"]))),
      field(
        "set",
        "approved",
        "Approved duration",
        Hourglass,
        setOps(durationBuckets),
        { description: "How long the grant was approved for" },
      ),
      field(
        "set",
        "remaining",
        "Time remaining",
        Timer,
        setOps(durationBuckets),
      ),
      field("time", "lastused", "Last used", "clock", timeOps(), {
        description: "When it was last used, or approved if never used",
      }),
      field("kind", "grant", "Grant", KeyRound, setOps(items(["overridden"])), {
        description: "Created by an operator standing override",
      }),
    ],
  };
}

export function Grants({
  grants,
  services,
  agents,
  now,
  busy,
  revoke,
}: {
  grants: Grant[];
  services: Service[];
  agents: Agent[];
  now: number;
  busy: boolean;
  revoke: (g: Grant) => void;
}) {
  const agentKey = agents.map((a) => a.id).join("\n");
  const serviceKey = services
    .map((s) => `${s.id}\t${s.display_name}`)
    .join("\n");
  // Keyed on content: the snapshot refetch hands over new arrays each time.
  const config = useMemo(
    () => grantSearch(agents, services),
    [agentKey, serviceKey],
  );
  const { filters, setFilters, rejected } = useUrlFilters(
    config,
    useMemo(
      () => ({ ...codec, entity: referenceCodec(agents, services) }),
      [agentKey, serviceKey],
    ),
  );
  const [page, setPage] = useState(1);
  const [sort, setSort] = useState<{
    key: GrantSortKey;
    direction: SortDirection;
  }>({ key: "remaining", direction: "ascending" });
  const serviceName = (id: string) =>
    services.find((s) => s.id === id)?.display_name || id;
  const filtered = sortGrants(
    filterGrants(grants, filters, now),
    sort.key,
    sort.direction,
    serviceName,
  );
  const current = Math.min(
    page,
    Math.max(1, Math.ceil(filtered.length / PAGE)),
  );

  const columns: TableColumn<Grant>[] = [
    {
      key: "agent",
      header: "Agent",
      width: pixel(110),
      sortable: true,
      renderCell: (g) => <Identity id={g.agent_id} />,
    },
    {
      key: "service",
      header: "Service",
      width: pixel(160),
      sortable: true,
      renderCell: (g) => (
        <Stacked primary={serviceName(g.service_id)} secondary={g.service_id} />
      ),
    },
    {
      key: "capability",
      header: "Capability",
      width: proportional(1, { minWidth: 140 }),
      sortable: true,
      renderCell: (g) => {
        const title = g.display?.title || g.canonical_type;
        return g.display?.summary ? (
          <Collapsible
            defaultIsOpen={false}
            trigger={
              <Text weight="medium" wordBreak="break-word">
                <Match text={title} />
              </Text>
            }
          >
            <Text type="supporting" wordBreak="break-word">
              <Match text={g.display.summary} />
            </Text>
          </Collapsible>
        ) : (
          <Stacked primary={title} />
        );
      },
    },
    {
      key: "scope",
      header: "Scope",
      sortable: true,
      width: pixel(130),
      renderCell: (g) =>
        g.overridden ? (
          <VStack gap={0.5} align="start">
            <Text>{humanize(g.scope)}</Text>
            <Status value="overridden" kind="grant" />
          </VStack>
        ) : (
          <Text>{humanize(g.scope)}</Text>
        ),
    },
    {
      key: "approved",
      header: "Approved for",
      width: pixel(130),
      sortable: true,
      renderCell: (g) =>
        g.standing ? (
          <Status value="standing" kind="grant" />
        ) : (
          <Text>
            {duration(
              (Date.parse(g.expires_at!) - Date.parse(g.starts_at)) / 1000,
            )}
          </Text>
        ),
    },
    {
      key: "remaining",
      header: "Time remaining",
      width: pixel(160),
      sortable: true,
      renderCell: (g) =>
        g.standing ? (
          <Text>Until revoked</Text>
        ) : (
          <When
            value={g.expires_at!}
            tone={
              Date.parse(g.expires_at!) - now < 600_000
                ? "danger"
                : Date.parse(g.expires_at!) - now < 3600_000
                  ? "warning"
                  : "neutral"
            }
          />
        ),
    },
    {
      key: "lastused",
      header: "Last used",
      width: pixel(160),
      sortable: true,
      renderCell: (g) =>
        g.last_used_at ? (
          <When value={g.last_used_at} />
        ) : (
          <Stacked
            primary="No recorded use"
            secondary={`Approved ${dateWords(Date.parse(idleSince(g)))}`}
          />
        ),
    },
    {
      key: "actions",
      header: "Actions",
      width: pixel(110),
      renderCell: (g) => (
        <RowActions
          record={`${g.display?.title || humanize(g.canonical_type)} for ${identityName(g.agent_id)}`}
          busy={busy}
          actions={[
            { label: "Revoke", destructive: true, run: () => revoke(g) },
          ]}
        />
      ),
    },
  ];
  return (
    <MatchScope filters={filters}>
      <VStack gap={4}>
        <PanelHeader
          title="Active grants"
          description="See who has access, which service it covers, when it was last used, and when that access ends."
        />
        <SearchBar
          config={config}
          filters={filters}
          onChange={(next) => {
            setFilters(next);
            setPage(1);
          }}
          label="Search and filter active grants"
          placeholder="Search capabilities, or filter by agent, service, duration or last use"
          resultCount={`${filtered.length} grant${filtered.length === 1 ? "" : "s"}`}
          rejected={rejected}
        />
        {!filtered.length ? (
          <NoRows
            filters={grants.length ? filters : []}
            onChange={setFilters}
            emptyTitle="No active grants"
            emptyDescription="Approved requests appear here."
            noun="grants"
          />
        ) : (
          <>
            <DataTable
              label="active grants"
              sort={sort}
              onSort={(next) => {
                setSort({
                  key: next.key as GrantSortKey,
                  direction: next.direction,
                });
                setPage(1);
              }}
              data={filtered.slice((current - 1) * PAGE, current * PAGE)}
              columns={columns}
              idKey="id"
              hasHover
              textOverflow="truncate"
            />
            {filtered.length > PAGE && (
              <Pagination
                page={current}
                onChange={setPage}
                totalItems={filtered.length}
                pageSize={PAGE}
                label="Active grant pages"
              />
            )}
          </>
        )}
      </VStack>
    </MatchScope>
  );
}
