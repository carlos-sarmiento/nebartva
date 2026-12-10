import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { createHash } from "node:crypto";
import {
  validateDigest,
  validateDescriptor,
  validateCapabilities,
  validatePrepareUpload,
  validateToolMetadata,
  validateSigningInput,
  validateSigningResponse,
  validateErrorEnvelope,
  validateLifecycleInput,
  validateFileServices,
} from "../src/index.ts";
const fixtureRoot = new URL(
  "../../../contracts/file-transfers/fixtures/",
  import.meta.url,
);
const read = (name: string) =>
  JSON.parse(readFileSync(new URL(name, fixtureRoot), "utf8"));
const validators: Record<string, (value: unknown) => unknown> = {
  descriptor: validateDescriptor,
  capability: validateCapabilities,
  "prepare-upload": validatePrepareUpload,
  "tool-metadata": validateToolMetadata,
  "sign-request": validateSigningInput,
  "sign-response": validateSigningResponse,
  error: validateErrorEnvelope,
  "lifecycle-input": validateLifecycleInput,
  "file-services": validateFileServices,
};
for (const fixture of read("schemas.json").cases) {
  test(`shared schema: ${fixture.schema}/${fixture.name}`, () => {
    const validator = validators[fixture.schema];
    assert.ok(validator, `missing validator ${fixture.schema}`);
    if (fixture.valid) assert.doesNotThrow(() => validator(fixture.value));
    else assert.throws(() => validator(fixture.value));
  });
}
for (const fixture of read("digests.json").cases) {
  test(`shared digest: ${fixture.name}`, () => {
    if (fixture.valid)
      assert.equal(validateDigest(fixture.value), fixture.value);
    else assert.throws(() => validateDigest(fixture.value));
  });
}
const manifest = read("manifest.json");
for (const fixture of manifest.files) {
  test(`shared binary bytes: ${fixture.size_bytes}`, () => {
    assert.equal(
      manifest.generator.algorithm,
      "byte-at-index = (index + seed) modulo 256",
    );
    const whole = createHash("sha256");
    let offset = 0;
    for (const chunk of fixture.chunks) {
      const bytes = Buffer.alloc(chunk.size_bytes);
      for (let i = 0; i < bytes.length; i++)
        bytes[i] = (offset + i + manifest.generator.seed) % 256;
      assert.equal(
        createHash("sha256").update(bytes).digest("base64url"),
        chunk.sha256,
      );
      whole.update(bytes);
      offset += bytes.length;
    }
    assert.equal(offset, fixture.size_bytes);
    assert.equal(whole.digest("base64url"), fixture.sha256);
  });
}
