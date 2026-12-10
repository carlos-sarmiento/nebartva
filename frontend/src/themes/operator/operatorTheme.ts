/**
 * Nebartva operator theme: neutral light surfaces and saturated semantic accents.
 * Regenerate with npm run astryx -- theme build src/themes/operator/operatorTheme.ts.
 */
import { defineTheme } from "@astryxdesign/core/theme";
import { neutralTheme } from "@astryxdesign/theme-neutral/built";

type Pair = [string, string];
const pair = (v: readonly [string, string]): Pair => [v[0], v[1]];

// Self-hosted body font? Name it here AND load it with @font-face in
// <slug>.fonts.css; `astryx doctor` fails a theme that names a font it never
// loads. The emoji families need local() @font-face rules (see gotchas).
const fallbacks =
  '-apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, Helvetica, Arial, sans-serif, "Apple Color Emoji", "Segoe UI Emoji", "Noto Color Emoji"';

// Neutral, layered surfaces. Dark: sidebar < page < cards and header bands.
const surface = {
  page: ["#FFFFFF", "#18181B"],
  subtle: ["#FAFAFA", "#1D1D20"],
  band: ["#F4F4F5", "#232326"],
  sidebar: ["#FAFAFA", "#0F0F11"],
  card: ["#FFFFFF", "#232326"],
  border: ["#E4E4E7", "#2E2E33"],
  borderStrong: ["#D4D4D8", "#3F3F46"],
} as const;

// Brand accent: indigo, deliberately NOT the "info" blue, so the accent never
// reads as a status.
const accent = ["#4338CA", "#A5B4FC"] as const;
const accentHover = ["#3730A3", "#C7D2FE"] as const;

// Semantic tones. Light values are >= 4.5:1 on white, and white text on them
// is >= 4.8:1 (solid pills). Dark values are >= 5.6:1 on #232326, and #18181B
// text on them is >= 6.4:1; white text on them fails (1.7:1 on #4ADE80), so
// solid pills take --app-on-solid, which flips to near-black in dark mode.
const tone = {
  warning: ["#B45309", "#FBBF24"], // needs action soon: pending, partial, retry
  info: ["#2563EB", "#60A5FA"], // accepted / queued / scheduled
  running: ["#0E7490", "#22D3EE"], // in progress
  success: ["#15803D", "#4ADE80"],
  danger: ["#DC2626", "#F87171"], // failed, needs a human
  uncertain: ["#7C3AED", "#A78BFA"], // outcome unknown, needs judgment
  neutral: ["#52525B", "#A1A1AA"], // cancelled, off, archived
} as const;

export const operatorTheme = defineTheme({
  name: "operator",
  extends: neutralTheme,
  typography: {
    body: { family: "Figtree", fallbacks },
    heading: { family: "Figtree", fallbacks },
  },
  tokens: {
    // Surfaces.
    "--color-background-body": pair(surface.page),
    "--color-background-surface": pair(surface.page),
    "--color-background-muted": pair(surface.band),
    "--color-background-card": pair(surface.card),
    "--color-background-popover": ["#FFFFFF", "#232326"],
    "--color-border": pair(surface.border),
    "--color-border-emphasized": pair(surface.borderStrong),
    "--color-overlay-hover": ["#18181B0A", "#FFFFFF0D"],
    // Text.
    "--color-text-primary": ["#18181B", "#F4F4F5"],
    "--color-text-secondary": ["#52525B", "#A1A1AA"],
    "--color-icon-primary": ["#18181B", "#F4F4F5"],
    "--color-icon-secondary": ["#52525B", "#A1A1AA"],
    // Accent.
    "--color-accent": pair(accent),
    "--color-text-accent": pair(accent),
    "--color-icon-accent": pair(accent),
    "--color-on-accent": ["#FFFFFF", "#1E1B4B"],
    // Selected Item / ListItem / table-selection fill: neutral, never tinted
    // (core's default is translucent blue).
    "--color-accent-muted": ["#F4F4F5", "#2A2A2E"],
    "--focus-outline-color": pair(accent),
    // Astryx semantic roles, aligned with the tone palette.
    "--color-success": pair(tone.success),
    "--color-on-success": ["#FFFFFF", "#052E16"],
    "--color-text-success": pair(tone.success),
    "--color-error": pair(tone.danger),
    "--color-on-error": ["#FFFFFF", "#450A0A"],
    "--color-text-error": pair(tone.danger),
    "--color-warning": pair(tone.warning),
    "--color-on-warning": ["#FFFFFF", "#451A03"],
    "--color-text-warning": pair(tone.warning),
    "--color-info": pair(tone.info),
    "--color-on-info": ["#FFFFFF", "#172554"],
    "--color-text-info": pair(tone.info),
    // Type scale: page title 28/34 700, title 20/28 700, section 16/24 600,
    // body 14/20, meta 13/18, code 13.
    "--text-heading-1-size": "1.75rem",
    "--text-heading-1-weight": "var(--font-weight-bold)",
    "--text-heading-1-leading": "1.2143",
    "--text-heading-2-size": "1.25rem",
    "--text-heading-2-weight": "var(--font-weight-bold)",
    "--text-heading-2-leading": "1.4",
    "--text-heading-3-size": "1rem",
    "--text-heading-3-weight": "var(--font-weight-semibold)",
    "--text-heading-3-leading": "1.5",
    "--text-body-size": "0.875rem",
    "--text-body-leading": "1.4286",
    "--text-supporting-size": "0.8125rem",
    "--text-supporting-leading": "1.3846",
    "--text-code-size": "0.8125rem",
  },
  // App roles that screens read as var(--app-*). Any custom-property name works.
  localTokens: {
    "--app-accent": pair(accent),
    "--app-accent-hover": pair(accentHover),
    "--app-tone-warning": pair(tone.warning),
    "--app-tone-info": pair(tone.info),
    "--app-tone-running": pair(tone.running),
    "--app-tone-success": pair(tone.success),
    "--app-tone-danger": pair(tone.danger),
    "--app-tone-uncertain": pair(tone.uncertain),
    "--app-tone-neutral": pair(tone.neutral),
    "--app-surface-subtle": pair(surface.subtle),
    "--app-surface-band": pair(surface.band),
    "--app-surface-sidebar": pair(surface.sidebar),
    "--app-surface-card": pair(surface.card),
    "--app-border": pair(surface.border),
    "--app-border-strong": pair(surface.borderStrong),
    // Text and icons on a solid tone fill: white in light, near-black in dark.
    "--app-on-solid": ["#FFFFFF", "#18181B"],
    // Labels in label/value lists (13px regular in this color; values are
    // 14px weight 500 in the primary text color).
    "--app-text-meta": pair(tone.neutral),
  },
  components: {
    card: {
      "variant:attentionDanger": {
        backgroundColor: "var(--color-background-card)",
        borderInlineStart: "4px solid var(--app-tone-danger)",
      },
      "variant:attentionWarning": {
        backgroundColor: "var(--color-background-card)",
        borderInlineStart: "4px solid var(--app-tone-warning)",
      },
      "variant:attentionSuccess": {
        backgroundColor: "var(--color-background-card)",
        borderInlineStart: "4px solid var(--app-tone-success)",
      },
    },
    // Buttons: secondary is white with a border (a gray fill reads as
    // disabled); destructive is red text + red border on white (neutral's
    // default is a pale pink fill); custom "danger" is the solid red used only
    // on the final confirm button.
    button: {
      "variant:success": {
        backgroundColor: "var(--app-tone-success)",
        color: "var(--app-on-solid)",
      },
      "variant:secondary": {
        backgroundColor: "var(--color-background-card)",
        color: "var(--color-text-primary)",
        border: "1px solid var(--app-border-strong)",
      },
      "variant:destructive": {
        backgroundColor: "var(--color-background-card)",
        color: "var(--app-tone-danger)",
        border: "1px solid var(--app-tone-danger)",
      },
      "variant:danger": {
        backgroundColor: "var(--app-tone-danger)",
        color: "var(--app-on-solid)",
      },
    },
    // Badges. "solid" is the default for status pills and counts: a
    // saturated tone fill with --app-on-solid text and icon (>= 4.5:1 in both
    // modes). "outline" (tone text + 1px tone border on the card surface) is
    // the secondary variant, for identity chips and secondary labels. Both
    // read --app-badge-color per instance; the transparent border keeps both
    // variants the same size.
    badge: {
      base: {
        fontVariantNumeric: "tabular-nums",
        alignSelf: "flex-start",
        width: "fit-content",
        maxWidth: "100%",
      },
      "variant:solid": {
        backgroundColor: "var(--app-badge-color, var(--app-tone-neutral))",
        color: "var(--app-on-solid)",
        border: "1px solid transparent",
        fontWeight: "var(--font-weight-semibold)",
        fontVariantNumeric: "tabular-nums",
        minWidth: "1.25rem",
      },
      "variant:outline": {
        backgroundColor: "var(--color-background-card)",
        color: "var(--app-badge-color, var(--app-tone-neutral))",
        border:
          "1px solid var(--app-badge-border, var(--app-badge-color, var(--app-tone-neutral)))",
        fontWeight: "var(--font-weight-semibold)",
        fontVariantNumeric: "tabular-nums",
      },
    },
    heading: {
      "level:1": { letterSpacing: "-0.02em" },
      "level:2": { letterSpacing: "-0.01em" },
    },
    // Shell: neutral active surface, accent text and semibold; no inset stripe.
    "side-nav": { base: { backgroundColor: "var(--app-surface-sidebar)" } },
    "side-nav-item": {
      selected: {
        backgroundColor: "var(--app-surface-band)",
        color: "var(--color-text-accent)",
        fontWeight: "var(--font-weight-semibold)",
        ":hover": { backgroundColor: "var(--app-surface-band)" },
      },
    },
    // Tables: never bleed into the container (see gotchas), own border and
    // radius, neutral header band with 12px caps labels, tabular digits.
    "table-scroll-wrapper": {
      base: {
        margin: "0",
        width: "100%",
        border: "1px solid var(--color-border)",
        borderRadius: "var(--radius-container)",
        backgroundColor: "var(--color-background-card)",
      },
    },
    "table-header-cell": {
      base: {
        maxWidth: "none",
        backgroundColor: "var(--app-surface-band)",
        color: "var(--color-text-secondary)",
        fontSize: "0.75rem",
        lineHeight: "1rem",
        fontWeight: "var(--font-weight-semibold)",
        textTransform: "uppercase",
        letterSpacing: "0.04em",
        paddingBlock: "var(--spacing-2)",
        paddingInline: "var(--spacing-3)",
        fontVariantNumeric: "tabular-nums",
      },
    },
    "table-cell": {
      base: {
        paddingInline: "var(--spacing-3)",
        fontVariantNumeric: "tabular-nums",
      },
    },
    "table-row": {
      base: { ":hover": { backgroundColor: "var(--app-surface-subtle)" } },
    },
    // Disclosure labels never outrank the section that owns them.
    "collapsible-trigger": {
      base: {
        fontSize: "var(--text-body-size)",
        fontWeight: "var(--font-weight-semibold)",
        color: "var(--color-text-secondary)",
        ":hover": { color: "var(--color-text-primary)" },
      },
    },
    "collapsible-content": {
      open: { paddingBlockStart: "var(--spacing-3)" },
    },
    banner: {
      base: {
        backgroundColor: "var(--color-background-card)",
        borderInlineStart: "3px solid var(--app-tone-danger)",
      },
    },
    "metadata-list-item": {
      base: {
        "--text-body-size": "0.8125rem",
        "--text-body-leading": "1.3846",
        "--font-weight-medium": "400",
        "--color-text-secondary": "var(--app-text-meta)",
      },
    },
    text: {
      "color:danger": { color: "var(--app-tone-danger)" },
      "color:warning": { color: "var(--app-tone-warning)" },
      "type:fact": {
        fontSize: "0.875rem",
        lineHeight: "1.4286",
        fontWeight: "500",
        color: "var(--color-text-primary)",
      },
      "type:match": {
        backgroundColor: "#FFD60A",
        color: "#000000",
        fontWeight: "600",
      },
    },
  },
});
