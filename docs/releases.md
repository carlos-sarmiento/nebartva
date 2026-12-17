# Releases

Nebartva's client libraries are licensed under the LGPL-3.0-or-later and
published to the public registries: the Python packages on PyPI, the
TypeScript packages on npm under the `@oripoto` scope, and the Rust crates on
crates.io. Go modules are fetched from GitHub by tag.

## Resource packages

The four resource packages (Python `python/resource`, TypeScript
`typescript/resource`, Rust `rust/nebartva-resource`, and Go
`go/nebartvaresource`) are one library in four languages: they behave
identically (see [behavior parity](resource-sdk.md#behavior-parity)), share
one version, and are released together.

### The shared version

[`RESOURCE_VERSION`](../RESOURCE_VERSION) at the repository root holds the
version, one `1.y.0` line. It is a release counter, not semver: each release
takes the next value (`1.1.0`, `1.2.0`, ...), and the number does not encode
compatibility. Any release may change an API, a wire shape, or a conformance
outcome, so pin the exact version.

Build tools need a literal version in each manifest, so these repeat it:

- `python/resource/pyproject.toml` (`project.version`);
- `typescript/resource/package.json` and both version fields of its
  `package-lock.json`;
- `rust/nebartva-resource/Cargo.toml` and the crate's own `Cargo.lock` entry.

`python3 scripts/resource_versions.py check` compares every copy with
`RESOURCE_VERSION`, and CI runs it, so a manifest that disagrees fails. A
change to any package takes the next counter value for all four.

### Tags

The Go module is released as the tag `go/nebartvaresource/v<version>`.
Tags never move; a fix is a new version. Go has no version in `go.mod`; its
release is the tag. The counter stays on major version 1, so the module path
never needs a `/vN` suffix. The Python, TypeScript, and Rust packages are
published to PyPI, npm, and crates.io at the same version. Rust
`0.1.0` is yanked (it shipped the unverified digest reader), and
`go/nebartvaresource/go.mod` retracts `v0.1.0` and `v0.1.1`.

## File-transfer libraries

The file-transfer libraries (Go `pkg/filetransfers`, Python
`python/file-transfers`, TypeScript `typescript/file-transfers`) share a
calendar version. Python and npm carry it as `YYYY.MM.DD` (with a `.N` or
`-N` suffix for a second release on one day). The Go module is tagged
`pkg/filetransfers/v0.YYYYMMDD.N`; for example `2026.11.11.1` is
`pkg/filetransfers/v0.20261111.1`.

## Using a release

Pin exact versions.

```sh
go get github.com/carlos-sarmiento/nebartva/go/nebartvaresource@v1.6.0
go get github.com/carlos-sarmiento/nebartva/pkg/filetransfers@v0.20261217.0
uv pip install nebartva-resource==1.6.0 nebartva-file-transfers==2026.12.17
pnpm add --save-exact @oripoto/nebartva-resource@1.6.0 @oripoto/nebartva-file-transfers@2026.12.17
```

```toml
[dependencies]
nebartva-resource = "=1.6.0"
nebartva-client = "=0.3.0"
```

Each package README covers configuration and use.
