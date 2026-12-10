import { useState } from "react";
import { Button } from "@astryxdesign/core/Button";
import { HStack, VStack } from "@astryxdesign/core/Layout";
import { TextInput } from "@astryxdesign/core/TextInput";
import { dateWords, longWords, now, parseTime, whenWords } from "./time";

const SUGGESTED = ["1h", "24h", "2d", "7d", "30d"];

/**
 * The value editor PowerSearch shows for a time: a text field that parses
 * as you type and says what it read, plus the usual spans as one-click
 * suggestions. A TextInput, not a Typeahead: the editor applies on Enter
 * only when the value field leaves Enter alone.
 */
export function TimeEditor({
  value,
  onChange,
  isDisabled,
}: {
  value: string | null;
  onChange: (v: string | null) => void;
  placeholder: string;
  isDisabled?: boolean;
}) {
  const [text, setText] = useState(() => value ?? "");
  const parsed = parseTime(text);
  const set = (t: string) => {
    setText(t);
    const p = parseTime(t);
    if (p) onChange(p.canon);
  };
  return (
    <VStack gap={2}>
      <TextInput
        label="Time"
        isLabelHidden
        isDisabled={isDisabled}
        value={text}
        onChange={set}
        hasAutoFocus
        placeholder="23d, 7h, 9m or 2026-10-28"
        // While the text doesn't parse, keep Enter from applying a stale value.
        onKeyDown={(e) => {
          if (e.key === "Enter" && !parsed) e.preventDefault();
        }}
        status={
          text.trim() && !parsed
            ? {
                type: "error",
                message:
                  "Type a number with m, h, d or w (7d), or a date (2026-10-28).",
              }
            : parsed
              ? {
                  type: "success",
                  message:
                    parsed.kind === "rel"
                      ? `${longWords(parsed)}: ${whenWords(now() - parsed.ms)}`
                      : `${dateWords(parsed.ms)}, start of the day`,
                }
              : undefined
        }
      />
      <HStack gap={1} wrap="wrap">
        {SUGGESTED.map((s) => (
          <Button
            key={s}
            size="sm"
            variant={parsed?.canon === s ? "primary" : "secondary"}
            label={`${s} ago`}
            onClick={() => set(s)}
            isDisabled={isDisabled}
          />
        ))}
      </HStack>
    </VStack>
  );
}
