import { useMemo, useState } from "react";

import { CodeBlock } from "@astryxdesign/core/CodeBlock";
import { EmptyState } from "@astryxdesign/core/EmptyState";
import { VStack } from "@astryxdesign/core/Layout";
import { Section } from "@astryxdesign/core/Section";
import {
  pixel,
  proportional,
  useTableRowExpansion,
} from "@astryxdesign/core/Table";
import type { TableColumn } from "@astryxdesign/core/Table";
import { Text } from "@astryxdesign/core/Text";
import type { Request, ReleaseRequest } from "../types";
import { optionLabel, sortInbox } from "../filters";
import type { InboxRow, InboxSortKey, SortDirection } from "../filters";
import { DataTable, PanelHeader, Stacked, When } from "./shared";

import {
  Facts,
  Identity,
  Status,
  StatusPill,
  TechnicalDetails,
  RowActions,
} from "./ui";
import { humanize, identityName } from "../status";

export function Inbox({
  requests,
  releases,
  serviceName,
  now,
  busy,
  decide,
  approveStanding,
  decideRelease,
}: {
  requests: Request[];
  releases: ReleaseRequest[];
  serviceName: (id: string) => string;
  now: number;
  busy: boolean;
  decide: (r: Request, index: number, approve: boolean) => void;
  approveStanding: (r: Request) => void;
  decideRelease: (r: ReleaseRequest, approve: boolean) => void;
}) {
  const [sort, setSort] = useState<{
    key: InboxSortKey;
    direction: SortDirection;
  }>({ key: "requested", direction: "ascending" });
  const [expanded, setExpanded] = useState<Set<string>>(new Set());
  const rows = useMemo(
    () =>
      sortInbox(
        [
          ...requests.map((item): InboxRow => ({
            id: `access:${item.id}`,
            kind: "access",
            item,
          })),
          ...releases.map((item): InboxRow => ({
            id: `release:${item.id}`,
            kind: "release",
            item,
          })),
        ],
        sort.key,
        sort.direction,
        serviceName,
      ),
    [requests, releases, sort, serviceName],
  );

  const expansion = useTableRowExpansion<InboxRow>({
    expandedKeys: expanded,
    onToggle: (key) =>
      setExpanded((previous) => {
        const next = new Set(previous);
        if (!next.delete(key)) next.add(key);
        return next;
      }),
    getRowKey: (row) => row.id,
    renderExpanded: (row) => <Details row={row} />,
  });
  const columns: TableColumn<InboxRow>[] = [
    {
      key: "requested",
      header: "Requested",
      width: pixel(90),
      sortable: true,
      renderCell: (row) => <When value={row.item.created_at} aging />,
    },
    {
      key: "agent",
      header: "Agent",
      width: pixel(110),
      sortable: true,
      renderCell: (row) => <Identity id={row.item.agent_id} />,
    },
    {
      key: "service",
      header: "Service",
      width: pixel(120),
      sortable: true,
      renderCell: (row) => (
        <Stacked
          primary={serviceName(row.item.service_id)}
          secondary={row.item.service_id}
        />
      ),
    },
    {
      key: "capability",
      header: "Capability",
      width: proportional(1, { minWidth: 135 }),
      sortable: true,
      renderCell: (row) => (
        <Stacked
          primary={row.item.display?.title || row.item.canonical_type}
          secondary={row.item.canonical_type}
        />
      ),
    },
    {
      key: "kind",
      header: "Asks for",
      width: pixel(130),
      sortable: true,
      renderCell: (row) =>
        row.kind === "access" ? (
          <Stacked
            primary={optionLabel(row.item.options[0])}
            secondary={
              row.item.options.length > 1
                ? `+${row.item.options.length - 1} more option${row.item.options.length > 2 ? "s" : ""}`
                : undefined
            }
          />
        ) : (
          <VStack gap={0.5} align="start">
            <StatusPill label="Release" tone="warning" icon="info" />
            <Text type="supporting">Requested by {row.item.requested_by}</Text>
          </VStack>
        ),
    },
    {
      key: "purpose",
      header: "Purpose",
      sortable: true,
      width: proportional(1.5, { minWidth: 135 }),
      renderCell: (row) =>
        row.kind === "access" ? (
          <Text maxLines={4} wordBreak="break-word">
            {row.item.purpose || "No purpose supplied."}
          </Text>
        ) : (
          <Text type="supporting" maxLines={1}>
            Revokes the grant if approved
          </Text>
        ),
    },
    {
      key: "expires",
      header: "Expires",
      width: pixel(90),
      sortable: true,
      renderCell: (row) => {
        if (row.kind === "release") return <Text type="supporting">—</Text>;
        const expires = row.item.expires_at;
        if (!expires) return <Text>No expiration</Text>;
        if (Date.parse(expires) <= now) return <Status value="expired" />;
        return <When value={expires} />;
      },
    },
    {
      key: "decisionActions",
      header: "Decision",
      width: pixel(210),
      renderCell: (row) =>
        row.kind === "access" ? (
          <AccessActions
            request={row.item}
            disabled={
              busy ||
              (!!row.item.expires_at && Date.parse(row.item.expires_at) <= now)
            }
            decide={decide}
            approveStanding={approveStanding}
          />
        ) : (
          <RowActions
            record={`${humanize(row.item.canonical_type)} for ${identityName(row.item.agent_id)}`}
            busy={busy}
            actions={[
              {
                label: "Release",
                destructive: true,
                run: () => decideRelease(row.item, true),
              },
              {
                label: "Keep grant",
                run: () => decideRelease(row.item, false),
              },
            ]}
          />
        ),
    },
  ];
  return (
    <VStack gap={4}>
      <PanelHeader
        level={2}
        title="Approval inbox"
        description="Requests that need a human decision. Review the service and capability before approving."
        count={rows.length}
      />
      {!rows.length ? (
        <EmptyState
          title="You’re all caught up"
          description="New approval requests appear here automatically."
        />
      ) : (
        <DataTable
          label="approval inbox"
          sort={sort}
          onSort={(next) =>
            setSort({
              key: next.key as InboxSortKey,
              direction: next.direction,
            })
          }
          mobileDetails={(row) => <Details row={row} />}
          data={rows}
          columns={columns}
          idKey="id"
          plugins={{ expansion }}
          hasHover
          textOverflow="truncate"
        />
      )}
    </VStack>
  );
}

function AccessActions({
  request: r,
  disabled,
  decide,
  approveStanding,
}: {
  request: Request;
  disabled: boolean;
  decide: (r: Request, index: number, approve: boolean) => void;
  approveStanding: (r: Request) => void;
}) {
  const actions = r.options.map((o, i) => ({
    label: i === 0 ? "Approve" : `Approve · ${optionLabel(o)}`,
    positive: true,
    run: () => decide(r, i, true),
  }));
  if (!r.options.some((o) => o.standing && o.scope === "agent"))
    actions.push({
      label: "Approve · Standing · agent",
      positive: true,
      run: () => approveStanding(r),
    });
  return (
    <RowActions
      record={`${r.display?.title || humanize(r.canonical_type)} for ${identityName(r.agent_id)}`}
      busy={disabled}
      actions={[
        ...actions,
        { label: "Deny", destructive: true, run: () => decide(r, 0, false) },
      ]}
    />
  );
}

function Details({ row }: { row: InboxRow }) {
  const r = row.item;
  return (
    <VStack gap={4} paddingBlock={2}>
      {r.display?.summary && <Text>{r.display.summary}</Text>}
      <Section variant="muted" padding={3}>
        <VStack gap={1}>
          <Text type="supporting">
            {row.kind === "access"
              ? row.item.owner_kind === "service"
                ? "Service-provided purpose · untrusted text"
                : "Agent-provided purpose · untrusted text"
              : `Release requested by ${row.item.requested_by}`}
          </Text>
          <Text>
            {row.kind === "access"
              ? row.item.purpose || "No purpose supplied."
              : "Approving revokes this grant. Keeping it leaves the grant active."}
          </Text>
        </VStack>
      </Section>
      {row.kind === "access" &&
        row.item.additional_data !== undefined &&
        row.item.additional_data !== null && (
          <VStack gap={1}>
            <Text type="supporting">
              Service-provided additional data · not part of the grant
            </Text>
            <CodeBlock
              code={JSON.stringify(row.item.additional_data, null, 2)}
              language="json"
              hasLanguageLabel={false}
              width="100%"
              maxHeight={240}
              isWrapped
            />
          </VStack>
        )}
      <Facts
        values={
          row.kind === "access"
            ? {
                "Approval options": row.item.options
                  .map((o) => optionLabel(o) + (o.label ? ` (${o.label})` : ""))
                  .join(", "),
                Notification: humanize(row.item.notification_state),
              }
            : { "Requested by": humanize(row.item.requested_by) }
        }
      />
      <TechnicalDetails
        values={{
          "Request ID": r.id,
          ...(row.kind === "release" ? { "Grant ID": row.item.grant_id } : {}),
        }}
      />
    </VStack>
  );
}
