# PatchKeep Collectors

You shouldn't have to trust a black-box binary just to know when a new vulnerability hits your stack. Audit every line here, compile it offline with `GOPROXY=off`, or skip our binaries altogether and talk straight to the HTTP API — [PatchKeep](https://patkp.com) is built around effortless inventory submission and secure, reliable, fast notifications the moment risks emerge.

This repository contains the command-line client (`patkp`), macOS Desktop app (`PatchKeep`), zero-install POSIX shell helper, and full Collector HTTP API specification. You can inspect, test, and build everything locally without a PatchKeep account.

## Everything that leaves your machine fits on one screen

Before anything is sent, collectors reduce lockfiles, binaries, images, and package databases down to package coordinates and versions only:

```json
{
  "run_id": "7f9c2a10-4b22-4a81-9e01-2b4d6f8a0c12",
  "sequence": 1798382594,
  "collected_at": "2026-12-27T14:43:14Z",
  "omitted_count": 0,
  "components": [
    { "ecosystem": "npm", "name": "express", "version": "4.21.2" },
    { "ecosystem": "golang", "name": "golang.org/x/net", "version": "v0.33.0" }
  ]
}
```

**Never leaves your machine:** source code, file paths, hostnames, environment variables, secrets, or git remotes.

## Command line (`patkp`)

Go standard library only. There is no `go.sum` because there is nothing to sum.

Use the Go version in [go.mod](go.mod) and a local toolchain — zero network fetches required:

```sh
mkdir -p build
GOWORK=off GOPROXY=off CGO_ENABLED=0 go build -trimpath -buildvcs=false -o build/patkp ./cmd/patkp
./build/patkp --help
./build/patkp collect --explain
```

Run `./build/patkp` in a terminal to pair a source in seconds. If you already have a source configuration, inspect the exact payload locally with `./build/patkp collect --config SOURCE.json --review --full`. Treat `--review` output as private: it can show local names that are stripped before upload. Unattended runs spool pending reports locally for retry if the network is down.

### CI, Automation & Agent Core Loop (`PATKP_API_KEY`)

All API-key automation uses one unified environment variable — `PATKP_API_KEY` (`pk_api_...`, fallback `PATCHKEEP_API_KEY`) — with explicit least-privilege grants (`ingest:write`, `ingest:prune`, `summary:read`, `metrics:read`, `risk:read`, `config:read`, `triage:propose`, `triage:mark`). API keys are read strictly from the environment and never accepted as CLI flags.

- **Verify key & grants:** `patkp auth test [--require-grant risk:read,triage:mark] [--json]`
- **Submit & verify:** `patkp push --name production/api --repo . --ci --wait [--verify-action pk-act-...] [--fail-on urgent,regression,unverified] [--json]` and `patkp k8s sync ... --wait`
- **Verify a run independently:** `patkp verify --run <run-uuid> [--external-key KEY] [--action pk-act-...] --wait [--fail-on ...] [--json]`
- **Review risks & upgrade stops:** `patkp risk [--urgent] [--source UUID|EXT] [--json]`, `patkp finding <finding-uuid> [--json]`, `patkp packages --ecosystem pypi --name starlette [--json]`, `patkp sources [--json]`
- **Inspect project posture:** `patkp config [--json]` (non-secret alerting/key/source posture plus Console deep links for human-only configuration changes)
- **Guarded triage & work links:** `patkp triage mark`, `patkp triage escalate`, `patkp triage withdraw <marker-id>`, `patkp triage list`, `patkp triage link <action-ref> --kind pr --url-ref https://... --label "PR #412"`
- **Local stdio MCP server:** `patkp mcp` (pure Go stdlib JSON-RPC 2.0 over `stdin`/`stdout`, zero network listeners; exposes strictly the tools matching active `PATKP_API_KEY` grants and always enforces `--keep-local-held` on uploads)

Exit codes `0`–`9` are preserved across all commands, with exit code **`10`** reserved for verification failures (`action_still_open`, `unverified_fix`, `incomplete_cohort`, `regression_introduced`, `drop_flagged`, `action_not_found`, or `--fail-on` threshold breaches). Waiting timeouts exit **`6`** and print the exact `patkp verify --run ... --wait` resume command without re-uploading.

Prefer zero compilation? The standalone [POSIX shell helper](scripts/patchkeep-inventory.sh) collects inventories using your local tools. Container and Kubernetes scans can invoke Docker, `kubectl`, and credential helpers or query configured registries and clusters; pairing, report delivery, and opt-in diagnostics contact only your configured PatchKeep origins.

## Roll your own collector (HTTP API)

Want to submit inventories directly from CI, an internal agent, or a 10-line `curl` script? Everything you need is public:

- [Collector API Reference](docs/collector-api.md) — auth scopes, wire rules, pairing, `POST /v1/reports`, CI/K8s `POST /v1/ingest` & fleet prune
- [OpenAPI 3.1 Specification](docs/collector-api.openapi.yaml) — machine-readable contract
- [Local Inventory Format](docs/prompts/inventory-format.json) — JSON schema accepted by `patkp`
- [PatchKeep Documentation](https://patkp.com/docs) — end-to-end setup and notification guides

## Desktop app (`PatchKeep`)

Install Rust and the platform dependencies for `eframe`. Fetch locked crates once with `cargo fetch --locked --manifest-path collector-rust/Cargo.toml`, then test and build offline:

```sh
cargo test --locked --offline --manifest-path collector-rust/Cargo.toml
cargo build --locked --offline --release --manifest-path collector-rust/Cargo.toml
```

The resulting binary is `PatchKeep`. Some source types invoke the `patkp` CLI for extraction — keep your built `patkp` on `PATH` during local development.

## Verification & offline source audit

From a clean checkout, run:

```sh
go test -race ./...
cargo test --locked --offline --manifest-path collector-rust/Cargo.toml
python3 -B scripts/test-source.py
sh scripts/patchkeep-inventory-test.sh
```

The shell suite uses locally installed ecosystem tools and skips unavailable ecosystems cleanly.

To verify every tracked file, permission bit, and zero-dependency Go import graph across all five release targets (`darwin/amd64`, `darwin/arm64`, `linux/amd64`, `linux/arm64`, `windows/amd64`), export a clean tree and run `audit-source.py`:

```sh
tree=$(mktemp -d)
git archive HEAD | tar -xf - -C "$tree"
(cd "$tree" && python3 -B scripts/audit-source.py)
rm -rf "$tree"
```

`source-manifest.json` records hashes for every tracked file except itself (it catches drift within a revision; it does not authenticate the publisher). After staging edits, refresh it with `python3 -B scripts/audit-source.py --refresh-index` and stage `source-manifest.json`. Use synthetic data for new tests; never commit local configs, reports, or credentials.

## License & security

[Apache License 2.0](LICENSE). Questions or help: `support@patkp.com`. Vulnerability reports: see [SECURITY.md](SECURITY.md).
