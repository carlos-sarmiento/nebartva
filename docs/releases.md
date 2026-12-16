# Releases

Nebartva's client libraries are released from this repository as source.
Nothing is published to PyPI, npm, or crates.io. Go modules are fetched from
GitHub by tag; the Python, TypeScript, and Rust packages are built from a
checkout.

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
outcome; the [decisions](resource-sdk.md#decisions) record what changed. Pin
the exact version and read them before moving to a newer one.

Build tools need a literal version in each manifest, so these repeat it:

- `python/resource/pyproject.toml` (`project.version`);
- `typescript/resource/package.json` and both version fields of its
  `package-lock.json`;
- `rust/nebartva-resource/Cargo.toml` and the crate's own `Cargo.lock` entry.

`python3 scripts/resource_versions.py check` compares every copy with
`RESOURCE_VERSION`, and CI runs it, so a manifest that disagrees fails. A
change to any package takes the next counter value for all four.

### Tags

| Language   | Release tag                           |
| ---------- | ------------------------------------- |
| Go         | `go/nebartvaresource/v<version>`      |
| Python     | `nebartva-resource-python-v<version>` |
| TypeScript | `nebartva-resource-npm-v<version>`    |
| Rust       | `nebartva-resource-rust-v<version>`   |

Tags never move; a fix is a new version. Go has no version in `go.mod`; its
release is the tag. The counter stays on major version 1, so the module path
never needs a `/vN` suffix. Rust `0.1.0` is yanked (it shipped the
unverified digest reader), and `go/nebartvaresource/go.mod` retracts
`v0.1.0` and `v0.1.1`.

## File-transfer libraries

The file-transfer libraries (Go `pkg/filetransfers`, Python
`python/file-transfers`, TypeScript `typescript/file-transfers`) share a
calendar version. Python and npm carry it as `YYYY.MM.DD` (with a `.N` or
`-N` suffix for a second release on one day). The Go module is tagged
`pkg/filetransfers/v0.YYYYMMDD.N`; for example `2026.11.11.1` is
`pkg/filetransfers/v0.20261111.1`.

## Using a release

Go: require the module at its tag.

```sh
go get github.com/carlos-sarmiento/nebartva/go/nebartvaresource@v1.5.0
go get github.com/carlos-sarmiento/nebartva/pkg/filetransfers@v0.20261111.1
```

Python: build from a checkout of the release and pin the exact version.

```sh
uv pip install ./python/resource
```

TypeScript: build a tarball and install it.

```sh
npm ci --prefix typescript/resource
npm run --prefix typescript/resource build
npm pack ./typescript/resource
```

Rust: depend on the crate by Git tag.

```toml
[dependencies]
nebartva-resource = { git = "https://github.com/carlos-sarmiento/nebartva", tag = "nebartva-resource-rust-v1.5.0" }
```

Each package README covers configuration and use.
