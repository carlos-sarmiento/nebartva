import { useEffect, useRef, type CSSProperties, type ReactNode } from "react";
import { Badge } from "@astryxdesign/core/Badge";
import { Button } from "@astryxdesign/core/Button";
import { Collapsible } from "@astryxdesign/core/Collapsible";
import { DropdownMenu } from "@astryxdesign/core/DropdownMenu";
import { Icon } from "@astryxdesign/core/Icon";
import { HStack, VStack } from "@astryxdesign/core/Layout";
import {
  MetadataList,
  MetadataListItem,
} from "@astryxdesign/core/MetadataList";
import { Text } from "@astryxdesign/core/Text";
import { useAnnounce, useMediaQuery } from "@astryxdesign/core/hooks";
import {
  statusSpec,
  identityName,
  type Tone,
  formatCount,
  type StatusSpec,
} from "../status";

export function Status({
  value,
  kind = "access",
}: {
  value: string;
  kind?: Parameters<typeof statusSpec>[1];
}) {
  return <StatusPill {...statusSpec(value, kind)} />;
}
export function StatusPill({ label, tone, icon }: StatusSpec) {
  return (
    <Badge
      variant="solid"
      label={label}
      icon={<Icon icon={icon} size="xsm" />}
      style={
        { "--app-badge-color": `var(--app-tone-${tone})` } as CSSProperties
      }
    />
  );
}
export function CountPill({
  count,
  noun,
  tone = "neutral",
}: {
  count: number;
  noun: string;
  tone?: Tone;
}) {
  return (
    <Badge
      variant="solid"
      label={formatCount(count)}
      aria-label={`${formatCount(count)} ${noun}`}
      style={
        { "--app-badge-color": `var(--app-tone-${tone})` } as CSSProperties
      }
    />
  );
}
export function Facts({ values }: { values: Record<string, ReactNode> }) {
  return (
    <MetadataList>
      {Object.entries(values).map(([label, value]) => (
        <MetadataListItem key={label} label={label}>
          <Text type="fact" wordBreak="break-word" hasTabularNumbers>
            {value ?? "—"}
          </Text>
        </MetadataListItem>
      ))}
    </MetadataList>
  );
}
export function TechnicalDetails({
  values,
}: {
  values: Record<string, string | undefined>;
}) {
  const announce = useAnnounce();
  return (
    <Collapsible defaultIsOpen={false} trigger="Technical details">
      <VStack gap={3}>
        {Object.entries(values)
          .filter(([, v]) => v)
          .map(([label, value]) => (
            <VStack key={label} gap={1}>
              <Text type="supporting">{label}</Text>
              <HStack gap={2} wrap="wrap" align="center">
                <Text type="code" wordBreak="break-all">
                  {value}
                </Text>
                <Button
                  label={`Copy ${label.toLowerCase()}`}
                  size="sm"
                  onClick={() => {
                    void navigator.clipboard
                      .writeText(value!)
                      .then(() => announce(`${label} copied.`))
                      .catch(() =>
                        announce(
                          `Could not copy ${label.toLowerCase()}. Select the value to copy it.`,
                        ),
                      );
                  }}
                />
              </HStack>
            </VStack>
          ))}
      </VStack>
    </Collapsible>
  );
}
export function Identity({
  id,
  name: displayName,
}: {
  id: string;
  name?: string;
}) {
  // A gateway display name is untrusted text; React escapes it.
  const name = displayName || identityName(id);
  return (
    <VStack gap={1}>
      <Text weight="medium" wordBreak="break-word">
        {name}
      </Text>
      {(id.includes(":") ||
        /[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}/i.test(
          id,
        )) && <TechnicalDetails values={{ "Identity ID": id }} />}
    </VStack>
  );
}
export type RowAction = {
  label: string;
  run: () => void;
  destructive?: boolean;
  positive?: boolean;
  disabled?: boolean;
};
export function RowActions({
  record,
  actions,
  busy = false,
}: {
  record: string;
  actions: RowAction[];
  busy?: boolean;
}) {
  const phone = useMediaQuery("(max-width: 639px)");
  if (phone)
    return (
      <DropdownMenu
        button={{
          label: `Actions for ${record}`,
          icon: <Icon icon="moreHorizontal" />,
          size: "sm",
          children: "Actions",
          isDisabled: busy,
        }}
        hasChevron={false}
        items={actions.map((a) => ({
          label: a.label,
          onClick: a.run,
          isDisabled: busy || a.disabled,
          variant: a.destructive ? "destructive" : "default",
        }))}
      />
    );
  const alternate = actions.filter((a) => a.label.startsWith("Approve ·"));
  return (
    <HStack gap={1} wrap="wrap">
      {actions
        .filter((a) => !alternate.includes(a))
        .map((a) => (
          <Button
            key={a.label}
            label={`${a.label} ${record}`}
            size="sm"
            variant={
              a.destructive
                ? "destructive"
                : a.positive
                  ? "success"
                  : "secondary"
            }
            isDisabled={busy || a.disabled}
            onClick={a.run}
          >
            {a.label}
          </Button>
        ))}
      {alternate.length > 0 && (
        <DropdownMenu
          button={{
            label: `Other approval options for ${record}`,
            children: "Other",
            size: "sm",
            isDisabled: busy,
          }}
          items={alternate.map((a) => ({
            label: a.label,
            onClick: a.run,
            isDisabled: busy || a.disabled,
          }))}
        />
      )}
    </HStack>
  );
}
/** Capture before opening: native dialogs can otherwise capture their own autofocus. */
export function useDialogReturnFocus(open: boolean) {
  const trigger = useRef<HTMLElement | null>(null);
  const wasOpen = useRef(false);
  useEffect(() => {
    const capture = (event: MouseEvent) => {
      if (open || !(event.target instanceof Element)) return;
      const menu = event.target.closest('[role="menu"]');
      const control = menu?.getAttribute("aria-labelledby");
      const element = control
        ? document.getElementById(control)
        : event.target.closest('button, a, [role="button"]');
      if (element instanceof HTMLElement) trigger.current = element;
    };
    document.addEventListener("click", capture, true);
    return () => document.removeEventListener("click", capture, true);
  }, [open]);
  useEffect(() => {
    if (!open && wasOpen.current) {
      const element = trigger.current;
      requestAnimationFrame(() => {
        if (element?.isConnected) element.focus({ preventScroll: true });
      });
    }
    wasOpen.current = open;
  }, [open]);
  return () => {
    if (!trigger.current || !trigger.current.isConnected)
      trigger.current =
        document.activeElement instanceof HTMLElement
          ? document.activeElement
          : null;
  };
}
