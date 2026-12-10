import { useState, type FormEvent } from "react";
import { useQuery } from "@tanstack/react-query";
import { Banner } from "@astryxdesign/core/Banner";
import { Button } from "@astryxdesign/core/Button";
import { CodeBlock } from "@astryxdesign/core/CodeBlock";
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
import { pixel, proportional } from "@astryxdesign/core/Table";
import type { TableColumn } from "@astryxdesign/core/Table";
import { Text } from "@astryxdesign/core/Text";
import { TextInput } from "@astryxdesign/core/TextInput";
import { api } from "../api";
import type { ApprovalReader, IssuedReaderCredential } from "../types";
import { DataTable, PanelHeader, Stacked, When } from "./shared";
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

const readerRefusals: Record<string, string> = {
  approval_reader_exists: "A reader with this ID already exists.",
  invalid_reader_id:
    "Use 1–64 lowercase letters, numbers, underscores, or hyphens for the ID.",
  invalid_reader_description:
    "Keep the description to one line of at most 200 characters.",
};
const MAX_DESCRIPTION = 200;

/**
 * Approval feed readers: dashboards that read the pending
 * approval metadata feed with their own bearer credential. Nebartva generates
 * each credential, keeps only its hash, and shows it exactly once.
 */
export function ApprovalReaders({
  busy,
  mutate,
  confirm,
}: {
  busy: boolean;
  mutate: Mutate;
  confirm: (c: Confirm) => void;
}) {
  const readers = useQuery({
    queryKey: ["approval-readers"],
    queryFn: ({ signal }) =>
      api<{ readers: ApprovalReader[] }>("approval-readers", { signal }),
    refetchInterval: busy ? false : 15000,
    enabled: !busy,
  });
  // The reader form adds a reader (null item) or edits one's description.
  const [form, setForm] = useState<{ item: ApprovalReader | null } | null>(
    null,
  );
  const [issued, setIssued] = useState<
    (IssuedReaderCredential & { rotated: boolean }) | null
  >(null);
  useDialogReturnFocus(!!form || !!issued);
  const items = readers.data?.readers ?? [];

  function rotate(r: ApprovalReader) {
    confirm({
      title: `Rotate the credential for ${r.id}?`,
      text: "Nebartva generates a new credential and the current one stops working immediately. The reader shows the feed as unavailable until you install the new credential in its configuration.",
      destructive: "Rotate credential",
      action: async () => {
        const result = await mutate<IssuedReaderCredential>(
          "approval-readers/rotate",
          { reader_id: r.id },
          `Credential for ${r.id} rotated.`,
        );
        setIssued({ ...result, rotated: true });
      },
    });
  }
  function toggle(r: ApprovalReader) {
    confirm({
      title: `${r.enabled ? "Disable" : "Enable"} ${r.id}?`,
      text: r.enabled
        ? "The reader's feed requests are refused while it is disabled. Its credential is kept, so enabling it again restores access."
        : "The reader's current credential works again.",
      destructive: r.enabled ? "Disable reader" : undefined,
      action: () =>
        mutate(
          "approval-readers/state",
          { reader_id: r.id, enabled: !r.enabled },
          `Reader ${r.id} ${r.enabled ? "disabled" : "enabled"}.`,
        ),
    });
  }
  function remove(r: ApprovalReader) {
    confirm({
      title: `Delete ${r.id}?`,
      text: "This permanently removes the reader and its credential. The audit log keeps its history. Recreating the reader issues a new credential.",
      destructive: "Delete reader",
      action: () =>
        mutate(
          "approval-readers/delete",
          { reader_id: r.id },
          `Reader ${r.id} deleted.`,
        ),
    });
  }

  const columns: TableColumn<ApprovalReader>[] = [
    {
      key: "id",
      header: "Reader",
      width: proportional(1),
      renderCell: (r) => <Stacked primary={r.id} secondary={r.description} />,
    },
    {
      key: "enabled",
      header: "Status",
      width: pixel(110),
      renderCell: (r) => (
        <Status
          value={r.enabled ? "enabled" : "disabled"}
          kind="registration"
        />
      ),
    },
    {
      key: "last_read_at",
      header: "Last read",
      width: pixel(150),
      renderCell: (r) =>
        r.last_read_at ? (
          <When value={r.last_read_at} />
        ) : (
          <Text type="supporting">Not since restart</Text>
        ),
    },
    {
      key: "token_rotated_at",
      header: "Credential issued",
      width: pixel(150),
      renderCell: (r) => <When value={r.token_rotated_at} />,
    },
    {
      key: "actions",
      header: "Actions",
      width: pixel(300),
      renderCell: (r) => (
        <RowActions
          record={r.id}
          busy={busy}
          actions={[
            { label: "Edit", run: () => setForm({ item: r }) },
            { label: "Rotate credential", run: () => rotate(r) },
            {
              label: r.enabled ? "Disable" : "Enable",
              run: () => toggle(r),
              destructive: r.enabled,
            },
            ...(!r.enabled
              ? [{ label: "Delete", run: () => remove(r), destructive: true }]
              : []),
          ]}
        />
      ),
    },
  ];

  return (
    <VStack gap={5}>
      <PanelHeader
        title="Approval readers"
        description="Dashboards that read pending approval metadata with their own credential. Readers see titles, purposes, agents and services of pending requests, and cannot approve, deny, or manage grants."
        count={items.length}
        action={
          <Button
            label="Add reader"
            variant="primary"
            isDisabled={busy}
            onClick={() => setForm({ item: null })}
          />
        }
      />
      {readers.isError ? (
        <Banner
          status="error"
          title="Unable to load approval readers"
          description={(readers.error as Error).message}
          endContent={
            <Button
              label="Retry"
              size="sm"
              onClick={() => void readers.refetch()}
            />
          }
        />
      ) : readers.isPending ? (
        <Text type="supporting">Loading approval readers…</Text>
      ) : items.length === 0 ? (
        <EmptyState
          title="No approval readers"
          description="Add a reader to give a dashboard read access to the pending approvals feed."
        />
      ) : (
        <DataTable<ApprovalReader>
          label="Approval readers"
          data={items}
          columns={columns}
          idKey="id"
          hasHover
          sortValue={(r, key) =>
            key === "enabled"
              ? Number(r.enabled)
              : key === "id"
                ? r.id
                : String(r[key as keyof ApprovalReader] ?? "")
          }
          mobileDetails={(r) => (
            <Text type="supporting">
              {r.last_read_at
                ? `Last read ${new Date(r.last_read_at).toLocaleString()}`
                : "Not read since restart"}
            </Text>
          )}
        />
      )}
      {form && (
        <ReaderForm
          item={form.item}
          busy={busy}
          close={() => setForm(null)}
          save={async (id, description) => {
            if (form.item) {
              await mutate(
                "approval-readers/describe",
                { reader_id: id, description },
                `Reader ${id} updated.`,
              );
              setForm(null);
              return;
            }
            const result = await mutate<IssuedReaderCredential>(
              "approval-readers/create",
              { reader_id: id, description },
              `Reader ${id} created.`,
            );
            setForm(null);
            setIssued({ ...result, rotated: false });
          }}
        />
      )}
      {issued && (
        <IssuedCredential issued={issued} close={() => setIssued(null)} />
      )}
    </VStack>
  );
}

function ReaderForm({
  item,
  busy,
  close,
  save,
}: {
  item: ApprovalReader | null;
  busy: boolean;
  close: () => void;
  save: (id: string, description: string) => Promise<void>;
}) {
  const [id, setID] = useState(item?.id ?? "");
  const [description, setDescription] = useState(item?.description ?? "");
  const [error, setError] = useState("");
  const verb = item ? "saved" : "added";
  async function submit(e: FormEvent) {
    e.preventDefault();
    setError("");
    if (!item && !/^[a-z0-9_-]{1,64}$/.test(id)) {
      setError(readerRefusals.invalid_reader_id);
      return;
    }
    if (description.trim().length > MAX_DESCRIPTION) {
      setError(readerRefusals.invalid_reader_description);
      return;
    }
    try {
      await save(id, description.trim());
    } catch (err) {
      const message = (err as Error).message;
      const code = Object.keys(readerRefusals).find((c) =>
        message.includes(c.replaceAll("_", " ")),
      );
      setError(code ? readerRefusals[code] : message);
    }
  }
  return (
    <Dialog
      isOpen
      onOpenChange={(open) => {
        if (!open && !busy) close();
      }}
      purpose="form"
      width={520}
    >
      <form onSubmit={submit}>
        <Layout
          height="auto"
          header={
            <DialogHeader
              title={item ? `Edit ${item.id}` : "Add approval reader"}
              onOpenChange={(open) => {
                if (!open && !busy) close();
              }}
            />
          }
          content={
            <LayoutContent>
              <VStack gap={4}>
                <FormLayout>
                  <TextInput
                    label="Reader ID"
                    value={id}
                    onChange={setID}
                    isReadOnly={!!item}
                    isRequired
                    description={
                      item
                        ? "Reader IDs cannot be renamed."
                        : "Lowercase letters, numbers, underscores, and hyphens. The feed reports it as scope.reader_id, so the reader must be configured with the same ID."
                    }
                  />
                  <TextInput
                    label="Description"
                    value={description}
                    onChange={setDescription}
                    description="Optional. Where this reader runs or what it is for, such as Status dashboard in the office. One line, at most 200 characters. It changes no access."
                  />
                </FormLayout>
                {!item && (
                  <Text type="supporting">
                    Nebartva generates the credential and shows it once after
                    you add the reader.
                  </Text>
                )}
                {error && (
                  <Banner
                    status="error"
                    title={`Reader not ${verb}`}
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
                  label={item ? "Save reader" : "Add reader"}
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

function IssuedCredential({
  issued,
  close,
}: {
  issued: IssuedReaderCredential & { rotated: boolean };
  close: () => void;
}) {
  return (
    <Dialog
      isOpen
      onOpenChange={(open) => {
        if (!open) close();
      }}
      purpose="form"
      width={640}
    >
      <Layout
        height="auto"
        header={
          <DialogHeader
            title={`Credential for ${issued.reader_id}`}
            onOpenChange={(open) => {
              if (!open) close();
            }}
          />
        }
        content={
          <LayoutContent>
            <VStack gap={4}>
              <Banner
                status="warning"
                title="Copy this credential now"
                description="Nebartva keeps only a hash of it. Once you close this dialog it cannot be shown again; rotate the credential if it is lost."
              />
              <CodeBlock
                code={issued.token}
                language="plaintext"
                width="100%"
                isWrapped
              />
              <Text as="p">
                {issued.rotated
                  ? "The previous credential no longer works. "
                  : ""}
                Install it as the reader's bearer credential, with reader ID{" "}
                <Text type="code">{issued.reader_id}</Text>, then restart the
                reader if it loads its configuration only at startup.
              </Text>
            </VStack>
          </LayoutContent>
        }
        footer={
          <LayoutFooter>
            <HStack gap={2} justify="end">
              <Button
                label="I saved the credential"
                variant="primary"
                onClick={close}
              />
            </HStack>
          </LayoutFooter>
        }
      />
    </Dialog>
  );
}
