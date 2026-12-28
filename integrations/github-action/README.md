# PatchKeep GitHub Action (`patkp`)

A self-contained composite GitHub Action with zero third-party dependencies that downloads the static `patkp` binary, verifies its SHA-256 digest against `SHA256SUMS` (or a pinned `sha256` input), caches it by version and architecture, and runs `patkp push` or `patkp k8s sync` with an atomic JSON receipt.

## Security practices

- **Pin by full commit SHA**, never a mutable branch or floating tag.
- **Pass `PATKP_API_KEY` only via `env:`** from GitHub Actions secrets — never as an action input or CLI flag.
- Optionally pin `sha256` to lock the exact binary checksum in your workflow.

## Usage: Push a repository and/or Go binary

```yaml
jobs:
  patchkeep-push:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@11bd71901bbe5b1630ceea73d27597364c9af683 # v4.2.2

      - name: Push dependency inventory to PatchKeep
        id: patkp
        uses: PatchKeep/collectors/integrations/github-action@<FULL_40_CHAR_COMMIT_SHA>
        env:
          PATKP_API_KEY: ${{ secrets.PATKP_API_KEY }}
        with:
          mode: push
          version: v0.1
          name: production/api
          repository: .
          # Optional: binary: ./dist/api
          # Optional: sbom: ./bom.cdx.json
          # Optional: deploy-ts: ${{ steps.deploy.outputs.ts }}
          output: json

      - name: Inspect receipt outputs
        if: always()
        run: |
          echo "status=${{ steps.patkp.outputs.status }}"
          echo "exit_code=${{ steps.patkp.outputs.exit-code }}"
          cat "${{ steps.patkp.outputs.receipt-path }}"
```

## Usage: Targeted Kubernetes deploy sync

```yaml
      - name: Sync deployed Kubernetes workload
        uses: PatchKeep/collectors/integrations/github-action@<FULL_40_CHAR_COMMIT_SHA>
        env:
          PATKP_API_KEY: ${{ secrets.PATKP_API_KEY }}
        with:
          mode: k8s-sync
          version: v0.1
          namespace: prod
          workload: deployment/api
          container: api
          repository: .
          deploy-ts: ${{ steps.deploy.outputs.ts }}
```

## Inputs

| Input | Default | Description |
| --- | --- | --- |
| `mode` | `push` | `push` or `k8s-sync` |
| `version` | `v0.1` | Release channel/version segment under `https://patkp.com/dl/<version>` |
| `sha256` | `""` | Optional pinned 64-hex SHA-256 digest (otherwise verified against `SHA256SUMS`) |
| `dl-origin` | `https://patkp.com` | HTTPS download origin |
| `name` | `""` | Service or deployment label (`--name`, required for `push`) |
| `repository` | `""` | Local repository directory (`--repo`) |
| `image` | `""` | Remote OCI image reference (`--image`, `push` mode) |
| `platform` | `""` | Target platform (`--platform`, e.g. `linux/amd64`) |
| `binary` | `""` | Compiled Go binary (`--binary`) |
| `sbom` | `""` | CycloneDX or SPDX JSON SBOM (`--sbom`) |
| `namespace` | `""` | Kubernetes namespace (`--namespace`, `k8s-sync` mode) |
| `workload` | `""` | Kubernetes workload `kind/name` (`--workload`, `k8s-sync` mode) |
| `container` | `""` | Kubernetes container name (`--container`, `k8s-sync` mode) |
| `deploy-ts` | `""` | Deploy-start timestamp in Unix ms or RFC3339 (`--deploy-ts`) |
| `run-id` | `""` | Explicit UUID for idempotent retries (`--run-id`) |
| `receipt` | `""` | Receipt file path (defaults to `${RUNNER_TEMP}/patkp-receipt.json`) |
| `output` | `text` | CLI stdout format: `text` or `json` |
| `extra-args` | `""` | Additional whitespace-separated CLI flags |

## Outputs

| Output | Description |
| --- | --- |
| `receipt-path` | Path to the `patkp.receipt/v1` JSON receipt file |
| `status` | Receipt status (`ok`, `reviewed`, or `error`) |
| `exit-code` | Numeric exit code (`0`, `2`–`9`) |
