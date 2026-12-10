import { EmptyState } from "@astryxdesign/core/EmptyState";
import { VStack } from "@astryxdesign/core/Layout";
import { pixel, proportional } from "@astryxdesign/core/Table";
import type { TableColumn } from "@astryxdesign/core/Table";
import { Text } from "@astryxdesign/core/Text";
import type { IssuerPrincipal, PrincipalIssuer } from "../types";
import { DataTable, PanelHeader, Stacked } from "./shared";

import { Status, Identity, RowActions } from "./ui";
import { identityName, formatCount } from "../status";
const status = (enabled: boolean) => (
  <Status value={enabled ? "enabled" : "disabled"} kind="registration" />
);

export function PrincipalIssuers({
  items,
  principals,
  busy,
  toggle,
}: {
  items: PrincipalIssuer[];
  principals: IssuerPrincipal[];
  busy: boolean;
  toggle: (principal: IssuerPrincipal) => void;
}) {
  const issuerColumns: TableColumn<PrincipalIssuer>[] = [
    {
      key: "id",
      header: "Issuer or relay",
      width: proportional(1),
      renderCell: (i) => (
        <Stacked primary={i.id} secondary={`Runtime ${i.runtime_id}`} />
      ),
    },
    {
      key: "enabled",
      header: "Status",
      width: pixel(110),
      renderCell: (i) => status(i.enabled),
    },
    {
      key: "agent_id_prefix",
      header: "Agent ID prefix",
      width: proportional(1),
      renderCell: (i) => <Text type="code">{i.agent_id_prefix}</Text>,
    },
    {
      key: "active_key_count",
      header: "Verification keys",
      width: pixel(160),
      align: "end",
      renderCell: (i) => <Text>{formatCount(i.active_key_count)} active</Text>,
    },
  ];
  const principalColumns: TableColumn<IssuerPrincipal>[] = [
    {
      key: "id",
      header: "Token identity",
      width: proportional(2),
      renderCell: (p) => <Identity id={p.id} />,
    },
    {
      key: "issuer_id",
      header: "Issuer or relay",
      width: proportional(1),
      renderCell: (p) => <Text>{p.issuer_id}</Text>,
    },
    {
      key: "enabled",
      header: "Status",
      width: pixel(110),
      renderCell: (p) => status(p.enabled),
    },
    {
      key: "actions",
      header: "Actions",
      width: pixel(120),
      renderCell: (p) => (
        <RowActions
          record={identityName(p.id)}
          busy={busy}
          actions={[
            {
              label: p.enabled ? "Disable" : "Enable",
              destructive: p.enabled,
              run: () => toggle(p),
            },
          ]}
        />
      ),
    },
  ];
  return (
    <VStack gap={4} as="section" aria-label="Issuers and Relays">
      <PanelHeader
        level={2}
        title="Issuers and Relays"
        description="Trusted systems that sign identity proofs for agent IDs under their prefix. Add, edit, or disable them under Trust and limits."
        count={items.length}
      />
      {!items.length ? (
        <EmptyState
          title="No issuers or relays"
          description="Add issuers and relays in the Nebartva configuration file."
        />
      ) : (
        <DataTable
          label="issuers and relays"
          data={items}
          columns={issuerColumns}
          idKey="id"
        />
      )}
      {principals.length > 0 && (
        <>
          <PanelHeader
            level={2}
            title="Token Identities"
            description="Identities from trusted issuers and relays that have requested access or been disabled. Disabling an identity blocks every signed proof for it."
            count={principals.length}
          />
          <DataTable
            label="token identities"
            data={principals}
            columns={principalColumns}
            idKey="id"
            textOverflow="truncate"
          />
        </>
      )}
    </VStack>
  );
}
