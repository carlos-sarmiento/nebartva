# Nebartva quick start

This runs Nebartva on one machine with Docker Compose and takes one agent
request from denial through approval to success:

1. The agent calls Canary's `canary_read` tool and is denied: no grant.
2. The agent asks Nebartva for a grant with `request_grant`.
3. You approve the request in the operator UI.
4. The agent calls `canary_read` again and gets `green`.

Every agent and signer key is ML-DSA-65.

> **Development only.** The stack generates throwaway keys and secrets, and its
> gateway signs **every** browser that reaches it in as one fixed operator.
> Its port binds to `127.0.0.1` by default. Never expose it, and never use it
> as a pattern for a real deployment's authentication.

## What runs

| Service    | Role                                                               |
| ---------- | ------------------------------------------------------------------ |
| `setup`    | Writes keys, a TLS certificate, and configuration once, then exits |
| `gateway`  | Dev-only TLS front door; adds the fixed operator identity          |
| `nebartva` | The authority: grants, approvals, and the operator UI              |
| `canary`   | A small resource service whose `canary_read` tool needs a grant    |
| `signer`   | The request signer, which signs each agent request                 |
| `agent`    | Stands in for an agent: `nebartva-agent` and `nebartva-mcp-proxy`  |

`setup` creates two ML-DSA-65 keys (the agent's and the request signer's),
registers their public keys in the authority configuration, and makes a
P-384 certificate authority for the gateway. Browsers do not accept ML-DSA
certificates yet, so TLS uses P-384. All state lives in Docker volumes, so
the stack also works with a remote Docker daemon.

## Run it

From the repository root:

```sh
docker compose -f examples/quickstart/docker-compose.yaml up -d --build
docker compose -f examples/quickstart/docker-compose.yaml ps
```

Wait until `setup` has exited with code 0 and `nebartva` reports healthy.
Set these variables before `up` to change the defaults:

| Variable  | Default     | Meaning                                                |
| --------- | ----------- | ------------------------------------------------------ |
| `QS_PORT` | `8443`      | Host port of the gateway                               |
| `QS_BIND` | `127.0.0.1` | Host address the port binds to                         |
| `QS_UID`  | `10001`     | uid of every container, and the signer's allowed uid   |
| `QS_GID`  | `10001`     | gid of every container                                 |

`setup` writes `QS_PORT` and `QS_UID` into the configuration the first time
it runs. To change them later, remove the stack with `down -v` and start
again.

The commands below use a shell alias:

```sh
alias qs='docker compose -f examples/quickstart/docker-compose.yaml exec agent'
```

### 1. The agent is denied

```sh
qs canary-read
```

The result contains `"error":"no_matching_grant"`. The agent signed the
request and Canary checked it with Nebartva, but no grant allows it.

### 2. The agent asks for a grant

```sh
qs request-grant
```

The result is `"state":"pending"` with a `request_id`. The request now waits
for a person.

### 3. Approve it

Open <https://localhost:8443/operator/>. The browser warns about the
certificate, because the quick start's own certificate authority issued it.
Accept the warning, or trust that authority by importing its certificate into
your browser:

```sh
docker compose -f examples/quickstart/docker-compose.yaml exec agent \
  cat /run/quickstart-ca/ca.pem > quickstart-ca.pem
```

The pending request shows the agent, Canary, and the purpose. Choose
**Approve**.

Without a browser, `qs quickstart approve` makes the same operator API calls
the UI makes.

### 4. The agent succeeds

```sh
qs canary-read
```

The result contains `"value":"green"` and the `grant_id` that allowed it. The
grant lasts one hour. Revoke it in the operator UI and the next
`qs canary-read` is denied again.

## How the agent is wired

The `agent` container runs:

```sh
nebartva-agent session -key /run/quickstart-agent/agent-key.pem \
  -agent quickstart-agent -runtime quickstart-runtime -dir /tmp/session
```

It keeps three short-lived credentials in `/tmp/session` and rewrites them
every four minutes. `nebartva-mcp-proxy` finds them through these variables:

| Variable                           | Used for                                     |
| ---------------------------------- | -------------------------------------------- |
| `NEBARTVA_SESSION_ASSERTION_FILE`  | Asks the request signer to sign each request |
| `NEBARTVA_APPROVAL_ASSERTION_FILE` | Proves the agent to the authority's own MCP  |
| `AGENT_SESSION_TOKEN_FILE`         | Session token for the authority's own MCP    |
| `NEBARTVA_REQUEST_SIGNER_SOCKET`   | Unix socket of the request signer            |

`canary-read` and `request-grant` (in [`bin/`](bin/)) each pipe one MCP
JSON-RPC message through the proxy. To use the stack from a real MCP client,
run the client inside the `agent` container with the same proxy commands:

```sh
nebartva-mcp-proxy https://canary.quickstart.test:8443/mcp \
  --upstream-kind resource --identity-mode request-attestation \
  --service-id canary
nebartva-mcp-proxy https://nebartva.quickstart.test:8443/mcp \
  --upstream-kind authority --identity-mode legacy-v1
```

To register an agent of your own, run `nebartva-agent keygen -out key.pem`,
add the printed public key to a new agent in the operator UI, and add the
agent to the request signer's `allowed_agents`.

## Clean up

```sh
docker compose -f examples/quickstart/docker-compose.yaml down -v
```

`-v` removes the volumes, including every generated key and the database.
