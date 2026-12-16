# Operator policy

The operator policy is the part of Nebartva's configuration that an operator
changes in day-to-day use:

| Section                       | Former YAML key                                 |
| ----------------------------- | ----------------------------------------------- |
| Request signers               | `request_attestation.signers`                   |
| Principal issuers             | `principal_issuers`                             |
| Ikat approver user IDs        | `channels.ikat.approver_user_ids`               |
| Audit-excluded services       | `audit.excluded_event_services`                 |
| Agent-scope rejection switch  | `authorization.reject_agent_scope_checks`       |
| Request lifetime and limits   | `requests.*`                                    |

Secrets, listeners, the data directory, the public origin, identity settings,
the request-attestation replay key and clock skew, the Ikat bot identity, and
the browser identity profile (including `browser.allowed_groups`) stay in
YAML. They are trust roots or need a restart anyway.

## Ownership

The policy is one JSON document in the `operator_policy` table with a revision.
The first start of a policy-capable image copies these YAML keys into it
(audited as `policy.imported`). From then on the database owns them: startup
applies the stored policy over YAML before its registry checks, so stale YAML
can neither take effect nor fail startup. Remove the keys from YAML after the
first start, as for the legacy `agents` and `services` lists.

Request signers still need the `request_attestation` block, with its replay
key, in YAML; a stored signer without it fails startup. Ikat approvers need
the Ikat channel.

## Changing the policy

The operator console's **Administration → Trust and limits** tab edits every
section. Each save sends the whole policy with the revision it was read at:

- `GET /operator/api/policy` returns the revision, the policy, and whether the
  YAML holds the `request_attestation` and Ikat blocks.
- `POST /operator/api/policy` takes `{"expected_revision", "policy"}` and needs
  the operator CSRF token. A stale revision returns `policy_revision_conflict`.

A save is validated exactly as startup validates configuration, including
agent and service references (a signer's allowed agents must be registered, a
relay needs a service with the same ID, an issuer prefix may not overlap
another or begin a registered agent ID, exclusions must name known services).
A refusal returns `policy_invalid` with the validator's reason, which never
echoes a secret. An accepted save is audited as `policy.changed` with the
changed sections and takes effect at once: signer and issuer lookups, the
agent-scope switch, callback timeouts and payload bounds, Ikat approvers, and
audit exclusions all switch to the new version together. Ikat cards already
posted keep their recipients; decisions are checked against the current
approvers.

An agent that a signer allows cannot be deleted (`agent_still_referenced`);
remove it from the signer first. The HTTP write deadline covers the largest
callback timeout the policy accepts (45 seconds), so changing the timeout
needs no restart.

## Rollback

The table is added without a schema version bump, so an older image still
starts on the same database. It reads these settings from YAML again and does
not see policy changes made in the console.
