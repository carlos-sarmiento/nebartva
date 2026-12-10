import { EmptyState } from "@astryxdesign/core/EmptyState";
import { VStack } from "@astryxdesign/core/Layout";
import { pixel, proportional } from "@astryxdesign/core/Table";
import type { TableColumn } from "@astryxdesign/core/Table";
import { Text } from "@astryxdesign/core/Text";
import type { ServiceIdentity } from "../types";
import { DataTable, PanelHeader, Stacked } from "./shared";
import { Status, RowActions } from "./ui";
import { identityName, formatCount } from "../status";

// First-party services that sign their own requests. Services enroll their
// keys themselves, so there is no editor here: an operator only enables,
// disables, and deletes.
export function ServiceIdentities({
  items,
  grantCounts,
  busy,
  toggle,
  remove,
}: {
  items: ServiceIdentity[];
  grantCounts: Record<string, number>;
  busy: boolean;
  toggle: (item: ServiceIdentity) => void;
  remove: (item: ServiceIdentity) => void;
}) {
  const columns: TableColumn<ServiceIdentity>[] = [
    {
      key: "id",
      header: "Service identity",
      width: proportional(2),
      renderCell: (i) => (
        <Stacked
          primary={identityName(i.id)}
          secondary={`${i.id} · ${i.enrolled_by === "self" ? "Self-enrolled" : "Added by an operator"}`}
        />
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
      key: "active_key_count",
      header: "Signing keys",
      width: pixel(130),
      align: "end",
      renderCell: (i) => <Text>{formatCount(i.active_key_count)}</Text>,
    },
    {
      key: "grants",
      header: "Standing grants",
      width: pixel(150),
      align: "end",
      renderCell: (i) => <Text>{formatCount(grantCounts[i.id] || 0)}</Text>,
    },
    {
      key: "actions",
      header: "Actions",
      width: pixel(120),
      renderCell: (i) => (
        <RowActions
          record={identityName(i.id)}
          busy={busy}
          actions={[
            {
              label: i.enabled ? "Disable" : "Enable",
              destructive: i.enabled,
              run: () => toggle(i),
            },
            ...(!i.enabled && !grantCounts[i.id]
              ? [{ label: "Delete", destructive: true, run: () => remove(i) }]
              : []),
          ]}
        />
      ),
    },
  ];
  return (
    <VStack gap={4} as="section" aria-label="Service identities">
      <PanelHeader
        level={2}
        title="Service identities"
        description="First-party services that sign their own requests and hold standing grants only. Each service enrolls its own keys; disabling one refuses its requests at once, and it stays disabled until enabled here."
        count={items.length}
      />
      {!items.length ? (
        <EmptyState
          title="No service identities"
          description="A service appears here once it enrolls through PUT /v1/service-identity."
        />
      ) : (
        <DataTable
          label="service identities"
          data={items}
          columns={columns}
          idKey="id"
          textOverflow="truncate"
        />
      )}
    </VStack>
  );
}
