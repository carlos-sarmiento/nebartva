import { ResourceError } from "./errors.ts";

const DURATION = /^(0|[1-9][0-9]*)(ms|s|m|h|d)$/;
const UNIT_MS: Record<string, number> = { ms: 1, s: 1_000, m: 60_000, h: 3_600_000, d: 86_400_000 };

/**
 * Parse a duration string such as `5s` into milliseconds: one
 * non-negative integer without a leading zero and one unit (`ms`, `s`, `m`,
 * `h`, `d`; `d` is 24 hours). Bare numbers, fractions, compound values,
 * whitespace, and uppercase units throw `duration_invalid`.
 */
export function parseDuration(value: unknown): number {
  const match = typeof value === "string" ? DURATION.exec(value) : null;
  if (!match) {
    throw new ResourceError(
      "duration_invalid",
      "a duration is one non-negative integer and one unit (ms, s, m, h, d), for example 5s",
    );
  }
  const milliseconds = Number(match[1]) * UNIT_MS[match[2]!]!;
  if (!Number.isSafeInteger(milliseconds)) throw new ResourceError("duration_invalid", "duration out of range");
  return milliseconds;
}
