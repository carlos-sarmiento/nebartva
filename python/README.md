# Python packages

| Directory                           | Package                   | Purpose                                                      |
| ----------------------------------- | ------------------------- | ------------------------------------------------------------ |
| [`resource/`](resource/README.md)   | `nebartva-resource`       | Resource-service authorization and grant callbacks (ASGI)    |
| [`file-transfers/`](file-transfers) | `nebartva-file-transfers` | MCP file-transfer contract primitives                        |

Neither is published to a public index yet. `nebartva-resource` shares the
release counter of the other resource packages;
`nebartva-file-transfers` uses calendar versions.

The shared conformance vectors in
[`conformance/resource/`](../conformance/resource/README.md) run against
`nebartva-resource`.
