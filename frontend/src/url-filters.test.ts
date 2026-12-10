import { test } from "node:test";
import assert from "node:assert/strict";
import type {
  PowerSearchConfig,
  PowerSearchFilter,
} from "@astryxdesign/core/PowerSearch";
import { filtersToSearch, searchToFilters } from "./search/url-filters.ts";
import { timeCodec } from "./search/time.ts";

const values = [
  { value: "allow", label: "allow" },
  { value: "deny", label: "deny" },
];
const custom = {
  type: "custom",
  Editor: () => null,
  getString: (v: string) => v,
} as const;
const config: PowerSearchConfig = {
  name: "Example",
  contentSearchFieldKey: "q",
  fields: [
    {
      key: "q",
      label: "Text",
      operators: [
        { key: "contains", label: "contains", value: { type: "string" } },
      ],
    },
    {
      key: "decision",
      label: "Decision",
      defaultOperator: "is",
      operators: [
        { key: "is", label: "is", value: { type: "enum", values } },
        { key: "in", label: "is any of", value: { type: "enum_list", values } },
      ],
    },
    {
      key: "created",
      label: "Created",
      defaultOperator: "after",
      operators: [
        { key: "after", label: "after", value: custom },
        { key: "before", label: "before", value: custom },
      ],
    },
  ],
};
const opts = { explicit: ["created"], custom: { created: timeCodec } };

test("the address codec round-trips filters in token order", () => {
  const filters: PowerSearchFilter[] = [
    {
      field: "decision",
      operator: "in",
      value: { type: "enum_list", value: ["allow", "deny"] },
    },
    {
      field: "created",
      operator: "after",
      value: { type: "custom", value: "7d" },
    },
    {
      field: "decision",
      operator: "is",
      value: { type: "enum", value: "deny" },
    },
    {
      field: "q",
      operator: "contains",
      value: { type: "string", value: "no match, sorry" },
    },
  ];
  const search = filtersToSearch(config, filters, {}, opts);
  assert.equal(
    search,
    "decision.in=allow,deny&created.after=7d&decision=deny&q=no%20match%2C%20sorry",
  );
  assert.deepEqual(searchToFilters(config, search, opts).filters, filters);
});

test("the address codec names what it cannot take", () => {
  const decoded = searchToFilters(
    config,
    "decision=maybe&colour=red&decision.near=allow&created.after=soon&created=7d",
    opts,
  );
  assert.deepEqual(decoded.filters, [
    {
      field: "created",
      operator: "after",
      value: { type: "custom", value: "7d" },
    },
  ]);
  assert.deepEqual(decoded.rejected, [
    "decision=maybe",
    "colour=red",
    "decision.near=allow",
    "created.after=soon",
  ]);
});

test("reference URLs round-trip ids and restore current human labels", () => {
  const refs: PowerSearchConfig = {
    name: "Refs",
    fields: [
      {
        key: "agent",
        label: "Agent",
        operators: [{ key: "is", label: "is", value: { type: "entity_list" } }],
      },
    ],
  };
  const filters: PowerSearchFilter[] = [
    {
      field: "agent",
      operator: "is",
      value: {
        type: "entity_list",
        value: [{ id: "token:abc", label: "Token identity" }],
      },
    },
  ];
  const codec = {
    entity: { agent: (id: string) => ({ id, label: "Token identity" }) },
  };
  const encoded = filtersToSearch(refs, filters);
  assert.equal(encoded, "agent=token%3Aabc");
  assert.deepEqual(searchToFilters(refs, encoded, codec).filters, filters);
});
