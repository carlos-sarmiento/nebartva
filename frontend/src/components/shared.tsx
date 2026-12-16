import { createContext, useContext, useMemo, useState } from "react";
import type { ReactNode } from "react";
import { keepPreviousData, useQuery } from "@tanstack/react-query";
import { Pagination } from "@astryxdesign/core/Pagination";
import { api } from "../api";
import { emptyWindow, historyParams } from "../filters";
import { Button } from "@astryxdesign/core/Button";
import { EmptyState } from "@astryxdesign/core/EmptyState";
import { Heading } from "@astryxdesign/core/Heading";
import { HStack, VStack } from "@astryxdesign/core/Layout";
import { Text } from "@astryxdesign/core/Text";
import { Timestamp } from "@astryxdesign/core/Timestamp";
import { PowerSearch } from "@astryxdesign/core/PowerSearch";
import type {
  PowerSearchConfig,
  PowerSearchFilter,
} from "@astryxdesign/core/PowerSearch";
import {
  Table,
  useTableColumnResize,
  useTableSortable,
} from "@astryxdesign/core/Table";
import type {
  TableSortState,
  TableProps,
  TableColumn,
} from "@astryxdesign/core/Table";
import { List, ListItem } from "@astryxdesign/core/List";
import { Selector } from "@astryxdesign/core/Selector";
import { Collapsible } from "@astryxdesign/core/Collapsible";
import { useMediaQuery } from "@astryxdesign/core/hooks";
import { CountPill } from "./ui";
import { ageTone, type Tone } from "../status";
import type { SortDirection } from "../filters";
import {
  loadColumnWidths,
  saveColumnWidths,
  type ColumnWidths,
} from "../columnWidths";

/** A tab panel's title row: heading, count, description and one action. */
export function PanelHeader({
  title,
  description,
  count,
  action,
  level = 1,
}: {
  title: string;
  description: string;
  count?: number;
  action?: ReactNode;
  level?: 1 | 2;
}) {
  return (
    <HStack gap={4} justify="between" align="center" wrap="wrap">
      <VStack gap={1}>
        <HStack gap={2} align="center">
          <Heading level={level}>{title}</Heading>
          {count !== undefined && (
            <CountPill count={count} noun={title.toLowerCase()} />
          )}
        </HStack>
        <Text type="supporting">{description}</Text>
      </VStack>
      {action}
    </HStack>
  );
}

/** A table cell's value with a supporting line beneath it, one line each. */
export function Stacked({
  primary,
  secondary,
}: {
  primary: ReactNode;
  secondary?: ReactNode;
}) {
  return (
    <VStack gap={0.5}>
      <Text weight="medium" wordBreak="break-word">
        {typeof primary === "string" ? <Match text={primary} /> : primary}
      </Text>
      {secondary !== undefined && secondary !== null && secondary !== "" && (
        <Text type="supporting" wordBreak="break-word">
          {typeof secondary === "string" ? (
            <Match text={secondary} />
          ) : (
            secondary
          )}
        </Text>
      )}
    </VStack>
  );
}

/** The filter bar every filterable tab uses. */
export function SearchBar({
  config,
  filters,
  onChange,
  label,
  placeholder,
  resultCount,
  rejected,
}: {
  config: PowerSearchConfig;
  filters: readonly PowerSearchFilter[];
  onChange: (filters: readonly PowerSearchFilter[]) => void;
  label: string;
  placeholder: string;
  resultCount: string;
  rejected: string[];
}) {
  const phone = useMediaQuery("(max-width: 639px)");
  return (
    <VStack gap={2}>
      <PowerSearch
        config={config}
        filters={filters}
        onChange={(next) => onChange(next)}
        label={label}
        placeholder={placeholder}
        startIcon="search"
        resultCount={phone ? undefined : resultCount}
        status={
          rejected.length
            ? {
                type: "warning",
                message: `Ignored from the address: ${rejected.join(", ")}`,
              }
            : undefined
        }
        statusVariant="detached"
      />
      {phone && (
        <Text type="supporting" role="status" hasTabularNumbers>
          {resultCount}
        </Text>
      )}
    </VStack>
  );
}

/** No rows: an empty scope says how rows arrive; a no-match offers to widen. */
export function NoRows({
  filters,
  onChange,
  emptyTitle,
  emptyDescription,
  noun,
}: {
  filters: readonly PowerSearchFilter[];
  onChange: (filters: readonly PowerSearchFilter[]) => void;
  emptyTitle: string;
  emptyDescription: string;
  noun: string;
}) {
  if (!filters.length)
    return <EmptyState title={emptyTitle} description={emptyDescription} />;
  return (
    <EmptyState
      title={`No ${noun} match these filters`}
      description={
        filters.length === 1
          ? "Remove the filter to see everything."
          : "Remove the last filter, or clear them all."
      }
      actions={
        <HStack gap={2}>
          {filters.length > 1 && (
            <Button
              label="Remove the last filter"
              onClick={() => onChange(filters.slice(0, -1))}
            />
          )}
          <Button label="Clear all filters" onClick={() => onChange([])} />
        </HStack>
      }
    />
  );
}

/** Table sort state for one column key at a time. */
export function sortState<K extends string>(
  key: K,
  direction: SortDirection,
): TableSortState<K> {
  return [{ sortKey: key, direction }];
}

/** Compact relative time, exact timestamp on hover, aging for waiting work. */
export function When({
  value,
  aging = false,
  tone,
}: {
  value: string;
  aging?: boolean;
  tone?: Tone;
}) {
  const resolved =
    tone ??
    (aging ? ageTone((Date.now() - Date.parse(value)) / 1000) : "neutral");
  return (
    <Timestamp
      value={value}
      format="relative_short"
      type="body"
      color={
        resolved === "danger"
          ? "danger"
          : resolved === "warning"
            ? "warning"
            : "primary"
      }
      isLive
    />
  );
}

const MatchContext = createContext<readonly string[]>([]);
export function MatchScope({
  filters,
  children,
}: {
  filters: readonly PowerSearchFilter[];
  children: ReactNode;
}) {
  const terms = filters
    .filter((f) => f.field === "q" && f.value.type === "string")
    .map((f) => (f.value as { value: string }).value);
  return (
    <MatchContext.Provider value={terms}>{children}</MatchContext.Provider>
  );
}
export function Match({ text }: { text: string }) {
  const terms = useContext(MatchContext).filter(Boolean);
  if (!terms.length) return <>{text}</>;
  const escaped = terms.map((t) => t.replace(/[.*+?^${}()|[\]\\]/g, "\\$&"));
  const regex = new RegExp(`(${escaped.join("|")})`, "ig");
  return (
    <>
      {text.split(regex).map((part, i) =>
        terms.some((t) => t.toLowerCase() === part.toLowerCase()) ? (
          <Text key={i} type="match">
            {part}
          </Text>
        ) : (
          part
        ),
      )}
    </>
  );
}

export type Sort = { key: string; direction: SortDirection };
/** Snapshot tables sort their entire collection; history supplies server sort state. */
export function DataTable<T extends Record<string, unknown>>({
  label,
  mobileDetails,
  sortValue,
  sort: controlledSort,
  onSort,
  initialSort,
  ...props
}: TableProps<T> & {
  label: string;
  sortValue?: (row: T, key: string) => string | number;
  mobileDetails?: (row: T) => ReactNode;
  sort?: Sort;
  onSort?: (sort: Sort) => void;
  initialSort?: Sort;
}) {
  const phone = useMediaQuery("(max-width: 639px)");
  const [localSort, setLocalSort] = useState<Sort>(
    initialSort ?? {
      key: props.columns?.[0]?.key ?? "id",
      direction: "ascending",
    },
  );
  const sort = controlledSort ?? localSort;
  const setSort = onSort ?? setLocalSort;
  const columns = (props.columns ?? []).map((c) => ({
    ...c,
    sortable: c.key !== "actions" && c.key !== "decisionActions",
  }));
  // Dragged column widths are kept per table, keyed by its label.
  const columnKeys = columns.map((c) => c.key);
  const fill = columns.reduce<TableColumn<T> | undefined>(
    (best, c) =>
      c.width?.type === "proportional" &&
      (!best || c.width.value > (best.width?.value ?? 0))
        ? c
        : best,
    undefined,
  )?.key;
  const [columnWidths, setColumnWidths] = useState<ColumnWidths>(() =>
    loadColumnWidths(label, columnKeys),
  );
  const resize = useTableColumnResize<T>({
    // The plugin reads only each column's key, width and resizability.
    columns: columns.map(({ key, width, resizable }) => ({
      key,
      width,
      resizable,
    })),
    // Without this, a fixed-width column could never be dragged narrower
    // than its default width.
    minWidth: 60,
    columnWidths,
    onColumnResizeEnd: (updates) =>
      setColumnWidths((previous) => {
        const next = { ...previous, ...updates };
        // The widest flexible column keeps no stored width so it takes up
        // the slack and every other column stays exactly as dragged.
        if (fill) delete next[fill];
        saveColumnWidths(label, next);
        return next;
      }),
  });
  // Astryx always sizes the last column to the space the others leave, so a
  // handle on its outer edge would move nothing. Show no handle there.
  const lastKey = columns.at(-1)?.key;
  const resizeHeaders: typeof resize = {
    ...resize,
    transformHeaderCell: (cellProps, column, ...rest) =>
      column.key === lastKey
        ? cellProps
        : (resize.transformHeaderCell?.(cellProps, column, ...rest) ??
          cellProps),
  };
  const resetWidths = () => {
    saveColumnWidths(label, {});
    setColumnWidths({});
  };
  const plugin = useTableSortable<T, string>({
    sort: sortState(sort.key, sort.direction),
    allowUnsortedState: false,
    onSortChange: (next) => {
      if (next[0])
        setSort({ key: next[0].sortKey, direction: next[0].direction });
    },
  });
  const rows = onSort
    ? (props.data ?? [])
    : [...(props.data ?? [])].sort((a, b) => {
        const value = (row: T) =>
          sortValue ? sortValue(row, sort.key) : (row[sort.key] ?? "");
        const x = value(a),
          y = value(b);
        const n =
          typeof x === "number" && typeof y === "number"
            ? x - y
            : String(x).localeCompare(String(y), undefined, {
                numeric: true,
                sensitivity: "base",
              });
        return (
          (sort.direction === "ascending" ? n : -n) ||
          String(a.id).localeCompare(String(b.id))
        );
      });
  const sortControl = (
    <HStack gap={2} wrap="wrap" align="center">
      <Selector
        label={`Sort ${label}`}
        isLabelHidden
        value={sort.key}
        options={columns
          .filter((c) => c.sortable)
          .map((c) => ({
            value: c.key,
            label: typeof c.header === "string" ? c.header : c.key,
          }))}
        onChange={(key) => setSort({ ...sort, key })}
      />
      <Button
        label={`Sort ${sort.direction === "ascending" ? "descending" : "ascending"}`}
        onClick={() =>
          setSort({
            ...sort,
            direction:
              sort.direction === "ascending" ? "descending" : "ascending",
          })
        }
      />
    </HStack>
  );
  if (!phone)
    return (
      <VStack gap={2}>
        <Table
          {...props}
          data={rows}
          columns={columns.map((c) => ({
            ...c,
            header:
              typeof c.header === "string" ? c.header.toUpperCase() : c.header,
          }))}
          textOverflow="wrap"
          plugins={{ ...props.plugins, sort: plugin, resize: resizeHeaders }}
          aria-label={label}
        />
        {Object.keys(columnWidths).length > 0 && (
          <HStack justify="end">
            <Button
              label="Reset column widths"
              size="sm"
              onClick={resetWidths}
            />
          </HStack>
        )}
      </VStack>
    );
  const render = (c: TableColumn<T>, r: T) =>
    c.renderCell ? (
      c.renderCell(r)
    ) : (
      <Text wordBreak="break-word">{String(r[c.key] ?? "—")}</Text>
    );
  const title =
    columns.find(
      (c) => c.key === "capability" || c.key === "agent_id" || c.key === "id",
    ) ?? columns[0];
  return (
    <VStack gap={3}>
      {sortControl}
      <List hasDividers aria-label={label}>
        {rows.map((row) => (
          <ListItem
            key={String(row.id)}
            label={title ? render(title, row) : null}
            description={
              <VStack gap={3}>
                {columns
                  .filter((c) => c !== title)
                  .map((c) => (
                    <VStack key={c.key} gap={1}>
                      <Text type="supporting">{c.header}</Text>
                      {render(c, row)}
                    </VStack>
                  ))}
                {mobileDetails && (
                  <Collapsible defaultIsOpen={false} trigger="Request details">
                    {mobileDetails(row)}
                  </Collapsible>
                )}
              </VStack>
            }
          />
        ))}
      </List>
    </VStack>
  );
}

/**
 * One cursor page of an operator history endpoint for a set of filters.
 * Relative times resolve when the filters change, so the 15-second refresh
 * of the first page keeps the same window. A filter change starts over at
 * the first page.
 */
export function useHistoryPage<T>(
  path: string,
  filters: readonly PowerSearchFilter[],
  active: boolean,
  sort: Sort = { key: "created_at", direction: "descending" },
) {
  const params = useMemo(() => historyParams(filters, Date.now()), [filters]);
  params.set("sort", sort.key);
  params.set("direction", sort.direction === "ascending" ? "asc" : "desc");
  const key = params.toString();
  const [paging, setPaging] = useState({ key, cursors: [""], page: 0 });
  const current = paging.key === key ? paging : { key, cursors: [""], page: 0 };
  const invalid = emptyWindow(params);
  const request = new URLSearchParams(params);
  request.set("limit", "50");
  if (current.cursors[current.page])
    request.set("cursor", current.cursors[current.page]);
  const query = useQuery({
    queryKey: [path, request.toString()],
    queryFn: ({ signal }) =>
      api<{ items: T[]; next_cursor?: string }>(`${path}?${request}`, {
        signal,
      }),
    enabled: active && !invalid,
    refetchInterval: active && current.page === 0 ? 15000 : false,
    placeholderData: keepPreviousData,
  });
  const pagination =
    query.data && (current.page > 0 || query.data.next_cursor) ? (
      <Pagination
        page={current.page + 1}
        hasMore={!!query.data.next_cursor}
        variant="none"
        isDisabled={query.isFetching}
        label={`${path} pages`}
        onChange={(page) => {
          const next = page - 1;
          if (next > current.page && query.data?.next_cursor)
            setPaging({
              key,
              cursors: [
                ...current.cursors.slice(0, current.page + 1),
                query.data.next_cursor,
              ],
              page: next,
            });
          else if (next < current.page) setPaging({ ...current, page: next });
        }}
      />
    ) : null;
  return { query, invalid, page: current.page, pagination };
}
