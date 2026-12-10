/**
 * Zod schema for services that embed the `nebartva` block in a larger
 * configuration model. Requires the optional `zod` 4 peer dependency.
 */
import { z } from "zod";
import { loadConfig } from "./config.ts";
import type { LoadConfigOptions, ResourceConfig } from "./config.ts";

/** The raw block's shape (strict: unknown keys, including `timeout_seconds`, fail). */
export const nebartvaConfigShape = z
  .object({
    authority_url: z.string(),
    service_id: z.string(),
    service_token: z.string().optional(),
    service_token_file: z.string().optional(),
    validation_token: z.string().optional(),
    validation_token_file: z.string().optional(),
    timeout: z.string().optional(),
    ca_file: z.string().optional(),
  })
  .strict();

/** A schema that validates the block and outputs a `ResourceConfig` (token files are read once). */
export function nebartvaConfigSchema(options: LoadConfigOptions = {}) {
  return nebartvaConfigShape.transform((value, context): ResourceConfig => {
    const mapping = Object.fromEntries(Object.entries(value).filter(([, item]) => item !== undefined));
    try {
      return loadConfig(mapping, options);
    } catch (error) {
      context.addIssue({ code: "custom", message: error instanceof Error ? error.message : "invalid nebartva block" });
      return z.NEVER;
    }
  });
}
