# supply-core

**Local-first supply-chain security firewall & silent daily vulnerability radar.**

Knows what your code depends on. Tells you what's bad before it ruins your morning.  
No SaaS accounts. No cloud dashboards. No agent daemons. Zero telemetry.

[![CI](https://github.com/jakubkrzysztofsikora/supply-core/actions/workflows/ci.yml/badge.svg)](https://github.com/jakubkrzysztofsikora/supply-core/actions/workflows/ci.yml)
[![Rust](https://img.shields.io/badge/rust-2021%20edition-orange.svg)](https://www.rust-lang.org)
[![OSV](https://img.shields.io/badge/vulnerability%20source-OSV.dev-blue.svg)](https://osv.dev)
[![License: MIT](https://img.shields.io/badge/license-MIT-green.svg)](LICENSE)

Live status — quarantined versions, confirmed CVEs, and scan-suspected packages
(rendered on demand by the official server at
`/api/v1/status/card.svg`):

[![supply-core live status](https://supply-core.tail5d39b4.ts.net/api/v1/status/card.svg)](https://supply-core.tail5d39b4.ts.net/api/v1/status)

---

## The 10-Second Pitch (Why You Need This)

Every modern project imports hundreds of third-party dependencies and uses unpinned GitHub Actions:

- **0-Day NPM Poisoning**: Malicious packages sit on the public registry for an average of 48 hours before takedown. `supply-core` automatically quarantines packages published <24h/72h and transparently falls back to known-good frozen versions.
- **Floating GitHub Actions**: If you use `actions/checkout@v4`, anyone compromising that tag gets write tokens in your CI pipeline. `supply-core` catches and flags floating tags in milliseconds.
- **Morning Snapshot**: A passive daily LaunchAgent checks every Git repository under your configured roots, inventories lockfiles (`package-lock.json`, `yarn.lock`, `requirements.txt`, `packages.lock.json`), checks OSV.dev, and leaves a crisp `report.md` on your desk.

---

## Quickstart

### 1. The One-Line Docker Setup
Run the local caching firewall & health endpoint in one command:

```bash
docker compose up --build
```
> Ready on `http://localhost:4873/health`

### 2. Instant CI Workflow Scan
Check your current repository for unpinned GitHub Actions or dangerous floating tags:

```bash
cargo run -- scan-actions .
```

*Want GitHub Actions annotations?*
```bash
cargo run -- scan-actions . --annotations
```
*Emits escaped GitHub workflow errors and exits `2` on policy findings.*

### 3. Azure DevOps Pipeline Scan
Check your repository for unpinned Azure DevOps tasks, external checkouts, or floating repository resources:

```bash
cargo run -- scan-pipelines .
```

*Want Azure DevOps pipeline annotations?*
```bash
cargo run -- scan-pipelines . --annotations
```
*Emits escaped Azure DevOps error logging commands (`##vso[task.logissue...]`) and exits `2` on policy findings.*

### 4. Package & Container Policy Scans
Evaluate exact dependency pins before you install them:

```bash
# npm: semver deps -> registry metadata, age quarantine, integrity, OSV
cargo run -- snapshot-npm .

# pip: exact requirements.txt pins -> PyPI age, sha256, --hash validation
cargo run -- snapshot-pip .

# NuGet: registry metadata age and OSV snapshot
cargo run -- snapshot-nuget .

# Docker: flag FROM/image references without a sha256 digest
cargo run -- scan-docker .
```

*`snapshot-*` prints a JSON report; `scan-docker` exits `2` when an image is unpinned.*

On macOS, built-in HTTPS clients trust the system certificate store alongside
bundled public roots. `SSL_CERT_FILE` or `SSL_CERT_DIR` replaces the system
store, but does not replace the bundled public roots.

Inspect local image archives without starting containers. Set
`SUPPLY_SCRATCH_DIR` to an existing real directory. Compressed image archives
above 64 MiB need a user-owned, non-shared directory on a Unix volume separate
from `/`, with at least 10 GiB free. Compressed input is capped at 2 GiB.

```bash
SUPPLY_SCRATCH_DIR=/path/to/private-scratch \
  cargo run -- scan-image ./image.oci.tar --json
```

Require cosign verification for OCI archives:

```bash
SUPPLY_SCRATCH_DIR=/path/to/private-scratch \
COSIGN_BIN=/path/to/cosign \
  cargo run -- scan-image ./image.oci.tar \
  --image-ref 'registry.example/app@sha256:<digest>' \
  --require-signature \
  --certificate-identity '<certificate identity>' \
  --certificate-oidc-issuer '<OIDC issuer>' \
  --json
```

For Docker-save archives, also set `CRANE_BIN` to the crane executable:

```bash
SUPPLY_SCRATCH_DIR=/path/to/private-scratch \
CRANE_BIN=/path/to/crane COSIGN_BIN=/path/to/cosign \
  cargo run -- scan-image ./image.docker.tar \
  --image-ref 'registry.example/app@sha256:<digest>' \
  --require-signature \
  --certificate-identity '<certificate identity>' \
  --certificate-oidc-issuer '<OIDC issuer>' \
  --json
```

Required verification needs a digest-pinned `--image-ref` and configured
certificate identity and OIDC issuer. For OCI archives, the digest must match
an index or manifest in the archive. For Docker-save archives, `crane` fetches
the registry manifest at that immutable reference. Verification succeeds only
when its manifest digest, config descriptor, and ordered uncompressed layer
digests match the local archive and config diff IDs. Compressed Docker-save
layers remain incomplete. Archives with more than one image also remain
incomplete, because one signature cannot cover the other images. Only `crane`
and `cosign` receive network access.
Their Linux sandbox mounts one public system CA bundle read-only; private-key
directories remain hidden. Image contents never execute. Archive and layer
inputs remain read-only. All tools share a separate private writable scratch
directory. Trivy, YaraHunter, capa, crane, and cosign run in isolated sandboxes.
Each Linux sandbox starts a new session without a controlling terminal, so a
scanner cannot inject input into the operator's terminal.

Set `TRIVY_BIN` and `TRIVY_CACHE_DIR`, `YARAHUNTER_BIN` and
`YARAHUNTER_RULES_DIR`, and `CAPA_BIN` and `CAPA_RULES_DIR` for required image
scanners. Build YaraHunter at commit
`8cb5a008056a407cf5a273fabb0ecf6626acd50e` and apply
`patches/yarahunter-coverage.patch`. Image scanner resource limits currently
require Linux. The Linux sandbox mounts its private scratch directory over
`/tmp`, so install scanner binaries outside `/tmp`.

CAPA shares a 300-second budget across its version probe and executable scans.
It reports incomplete coverage when that budget expires.

Trivy preserves native vulnerability severity and applies the configured
`vulnerabilities.block_severities` threshold, including more severe findings.
For CI, scan committed lockfiles without snapshotting to current registry state:

```bash
cargo run -- scan-packages \
  --npm-lock package-lock.json \
  --npm-lock Circit.Frontend/package-lock.json \
  --nuget-lock Src/App/packages.lock.json \
  --nuget-packages "$NUGET_PACKAGES" \
  --policy pipelines/supply-core.yml \
  --json
```

Repeat each lock option for every lockfile in the restore graph. The scanner
checks exact registry metadata, requires every npm SRI digest for the strongest
algorithm present in the lock to match registry metadata (including historical
SHA-1 locks through `dist.shasum`), and fails closed when registry metadata lacks
the locked algorithm. Full npm registry URL paths keep same-host feeds
independently assessed. It recomputes NuGet's signature-excluded `contentHash`
and checks archive SHA-512 against the cache sidecar and registry catalog. When
an Azure Artifacts feed lacks a catalog hash, configured first-party packages
are compared with a fresh authenticated feed download; mirrored packages are
compared with nuget.org's catalog. See the [threat model](docs/threat-model.md)
for the trust boundaries. It also checks publication age and OSV advisories.
The JSON `source` retains validated feed paths and
rejects URL credentials, queries, and fragments; keep scan artifacts within the
CI access boundary because feed paths can identify private organization and
project names. Exit `0` means complete with no policy findings, `2` means policy
findings, and `1` means incomplete input or assessment. A scan
with no registry packages across all inputs is incomplete, even when local
links or empty locks are recorded as not-applicable. This gate verifies package
archive bytes, not the extracted package tree or package malware.

### 5. Quarantine Content Scanning (0-day and AI-agent threats)

Inspect package bytes **while a version sits in the quarantine window** — before
any advisory exists. npm and PyPI scans need three engines for complete
coverage: the built-in static scanner, GuardDog and OSSGadget (NuGet: static and
OSSGadget). External engines run only on Linux, inside bubblewrap with
address-space, CPU and file-size limits, and count as complete only when an
install manifest attests their version and rule bytes. Anything else reports
`partial` with a reason, for example `scanner_memory_limit_unavailable` on macOS
or `engine_revision_unavailable` for an unattested GuardDog.

Install pinned, attested engines on Linux x86-64 (GuardDog needs Python 3 with
`venv`; OSSGadget needs .NET 8, Git and Python 3):

```bash
scripts/install-guarddog.sh "$HOME/.local/lib/supply-core/guarddog"
export GUARDDOG_BIN="$HOME/.local/lib/supply-core/guarddog/venv/bin/guarddog"
export GUARDDOG_MANIFEST="$HOME/.local/lib/supply-core/guarddog/supply-guarddog-manifest.json"

scripts/install-ossgadget.sh "$HOME/.local/lib/supply-core/ossgadget"
export OSSGADGET_BIN="$HOME/.local/lib/supply-core/ossgadget/ossgadget"
export OSSGADGET_MANIFEST="$HOME/.local/lib/supply-core/ossgadget/supply-ossgadget-manifest.json"

# Large scans need separate Unix scratch, 10 GiB free, one job per directory.
# External scanners stay incomplete for large archives until per-scan scratch quotas exist.
export SUPPLY_SCRATCH_DIR=/path/to/dedicated-scratch
cargo run -- scan-package npm ./evil.tgz --name evil --version 1.2.3 \
  --scratch-dir "$SUPPLY_SCRATCH_DIR" --json --findings-out findings.jsonl
```

The GuardDog manifest binds the console script and every file of the installed
`guarddog` package; its other Python dependencies are pinned by the install but
not re-verified per scan. OSSGadget never executes package files. Its .NET runtime
gets a 4 GiB address-space cap with a bounded GC region and heap, and 480 s per
scan; other engines keep 2 GiB. GuardDog may write files up to 64 MiB, since it
copies the input archive before unpacking it. Each sandbox mounts the public system CA bundle
read-only, because GuardDog's `pygit2` aborts at import without it. The static
scanner rejects text members above 16 MiB. OSSGadget reports one finding per
rule and file, and each engine report retains at most 1024 findings; a report
over that limit is incomplete rather than silently truncated. OSSGadget also
scans inside nested archives; their matches count against
the archive member. Binary members keep a scan incomplete unless their header is
wasm, zip, gzip, PNG, JPEG or TrueType.

The `scanner` Docker target (`ghcr.io/jakubkrzysztofsikora/supply-core:<tag>-scanner`,
built by `.github/workflows/scanner-image.yml`) contains all three attested
engines.

The daily capture wires this automatically: every version held by the
quarantine window is downloaded from the registry, verified against
`dist.integrity` (sha512), scanned, and its findings appended to
`experiments/data/content-findings.jsonl`. That file is then passed to
`snapshot-npm --findings`, so block-level findings turn into `Block`/`Fallback`
decisions on the next capture:

```bash
python3 experiments/scan-quarantine.py experiments/data/2026-09-13 \
  --bin target/release/supply-core    # one capture; the cron wrapper does this daily
```

On a macOS capture host, set `SUPPLY_SCAN_IMAGE` to a scanner image in the
publisher env file. `experiments/remote-scan.sh` then runs the scan in a
short-lived pod (`SUPPLY_SCAN_NAMESPACE`, default `supply-core`; `SUPPLY_SCAN_NODE`,
default `k3s-node-1`). It copies in that day's snapshots and findings, streams
the ledger over standard input, and copies results back after a completed scan.
If WebSocket streaming fails, set `KUBECTL_REMOTE_COMMAND_WEBSOCKETS=false` to use SPDY.
Concurrent captures and remote scans in one checkout share a lock. If the pod
cannot run, the capture scans locally and the results stay incomplete.

Verify local ledger consistency:

```bash
cargo run -- ledger verify
```

By default, this checks `$HOME/.local/share/supply-core/ledger.sqlite`.
Verification requires an existing database and opens it read-only.

### 6. Machine-Wide Daily Radar (macOS)
Scan **all** git repositories across your machine every morning at 08:30 AM:

```bash
cargo build --release --locked && python3 experiments/install_machine_eval.py --home-scope
```

- Discovers all git checkouts under your home directory.
- Maps and parses `package-lock.json`, Yarn Classic `yarn.lock`, exact `requirements.txt` pins, and resolved `packages.lock.json` entries.
- Queries OSV.dev with local 24-hour response caching.
- Zero battery drain: runs while logged in, coalesces sleep events.

### 7. Official Server & Self-Hosting
Run `supply-core` as an HTTP microservice with remote scanning and binary distribution endpoints:

```bash
# Start server locally
cargo run -- serve --addr 0.0.0.0:4873

# Or run via docker-compose
docker compose up -d
```

**Whole system with the daily radar (self-hosted):**

```bash
# 1. List your checkouts for the radar (paths are container paths)
cp radar/candidates.example.txt radar/candidates.txt

# 2. Shared token: the server rejects quarantine-status writes without one
echo "SUPPLY_AUTH_TOKEN=$(openssl rand -hex 32)" > .env
echo "SUPPLY_WORKSPACE=$HOME/Repos" >> .env

# 3. Start server + radar
docker compose --profile radar up -d --build
```

The radar container runs the quarantine capture immediately and every 24 h
(`SUPPLY_INTERVAL_SECONDS`), then publishes the dashboard snapshot to the
server over the compose network. Captures land in `radar/data/`. Without the
`radar` profile the server alone needs no token.

**Self-hosted service (optional public endpoint):**
- Service URL (example): `https://supply-core.example.com`
- Local health check: `curl http://localhost:4873/health`
- Pre-built binary download: `curl -sSL https://supply-core.example.com/api/v1/download/supply-core-linux-x86_64 -o supply-core` (falls back to a redirect to GitHub Releases when the artifact cache is empty)
- Remote pipeline scan: set `SUPPLY_AUTH_TOKEN` on the server and include a matching bearer token in scan requests.
- **Server state**: `GET /api/v1/health` returns `status`, `service`, `version`, `features`, `artifacts_dir_configured`, `auth_configured`, and `tailnet` when configured. `GET /api/v1/version` returns `version`, `service`, `repository`, `download_base`, and downloadable `artifacts`.
- **TLS-inspecting networks:** The Kubernetes Tailscale sidecar trusts the public Cato root in `deploy/k8s/cato-root-ca.yaml` in addition to the image's standard roots. The application container's trust store is unchanged. Rotate the ConfigMap and its deployment reference together when the approved root changes.
- **Status card**: `GET /api/v1/status/card.svg` renders quarantine, confirmed CVEs, suspected scan findings, and incomplete scans. `GET /api/v1/status` returns service metadata, quarantine data, and optional scan details. Both GET endpoints are public and read-only; the SVG card caches for 5 minutes. `/health`, `/api/v1/health`, `/api/v1/status`, `/api/v1/status/card.svg`, and `/api/v1/version` send `Access-Control-Allow-Origin: *` for `GET`, so other sites can read them from the browser. Write and scan endpoints send no CORS headers.
- **Status publishing**: the daily capture publishes package/version results, quarantine records, and sanitized scan details. Incomplete records cap at 1,000, with omitted count reported. No repository paths, file contents, raw scanner errors, or arbitrary tool output leave the publisher. Store publisher settings outside the repository at `~/.config/supply-core/status-publisher.env`:

  ```bash
  SUPPLY_STATUS_URL=https://supply-core.example.com
  SUPPLY_STATUS_AUTH_TOKEN=the-matching-SUPPLY_AUTH_TOKEN
  ```

  Each dashboard response shows the latest successful published capture, not a registry-wide real-time feed.
  The dashboard marks captures older than 36 hours as stale and reports missing snapshot counts as unknown. Capture ages update once per minute while the page remains open. Service health and snapshot freshness are shown separately.

  `PUT /api/v1/status/quarantine` requires `Authorization: Bearer <SUPPLY_AUTH_TOKEN>` and accepts a JSON snapshot. `captured_at` must be RFC 3339; `packages` is required. `confirmed`, `suspected`, `scan_incomplete`, and `scan_incomplete_truncated` default to empty arrays or zero. The new `scan` object is optional, so older uploads remain valid. The publisher sends `scan.captured_at`, `candidate_count`, sanitized `scanned` rows, and `error_count` only. A valid upload returns `204 No Content`; invalid data returns `400`, invalid credentials return `401`, and missing auth or storage configuration returns `503`:

  ```json
  {
    "captured_at": "2026-11-15T08:00:00Z",
    "packages": [],
    "scan": {
      "captured_at": "2026-11-15T08:30:00Z",
      "candidate_count": 1,
      "scanned": [
        {
          "name": "example-package",
          "version": "1.2.3",
          "decision": "block",
          "coverage": "complete",
          "findings": 1,
          "score": "8.25",
          "rules": ["nuget-init-ps1"],
          "sources": ["static-heuristics"]
        }
      ],
      "error_count": 0
    }
  }
  ```

  Each scan row has only `name`, `version`, `decision`, `coverage`, `findings`, `score`, `rules`, `sources`, and optional `reasons`. Decisions are `pass`, `review`, `block`, or `incomplete`. Coverage is `complete`, `partial`, or `unknown`. `score` is `null` or an exact decimal string from 0 through 10. `reasons` lists `engine:reason` identifiers for engines that did not finish, such as `ossgadget:scanner_execution_failed`. It uses the same limits as `rules` and defaults to `[]`, which the status endpoint also returns for older uploads. `error_count` counts failures; it never includes error text. The upload does not accept a `blocked` list.

  `GET /api/v1/status` is public and returns `200` with `generated_at`, `service`, `version`, `health`, existing `quarantine` data, and top-level `scan`. `scan` is `null` when no scan summary exists. Otherwise it contains `captured_at`, `candidate_count`, `scanned_count`, `blocked_count`, `error_count`, `scanned`, and `blocked`. `blocked` contains full scanned rows whose decision is `block`; the server derives this list from `scanned`. The public page shows confirmed OSV blocks separately; scan-block counts do not include OSV rows. The quarantine table shows each package's `Block` or `Fallback` status.

  ```json
  {
    "generated_at": "2026-11-15T08:32:00Z",
    "service": "supply-core",
    "version": "0.5.5",
    "health": {"status": "ok"},
    "quarantine": {
      "enabled": true,
      "minimum_age_days": 7,
      "captured_at": "2026-11-15T08:00:00Z",
      "packages": [],
      "confirmed": [],
      "suspected": [],
      "scan_incomplete": [],
      "scan_incomplete_truncated": 0
    },
    "scan": {
      "captured_at": "2026-11-15T08:30:00Z",
      "candidate_count": 1,
      "scanned_count": 1,
      "blocked_count": 1,
      "error_count": 0,
      "scanned": [
        {
          "name": "example-package",
          "version": "1.2.3",
          "decision": "block",
          "coverage": "complete",
          "findings": 1,
          "score": "8.25",
          "rules": ["nuget-init-ps1"],
          "sources": ["static-heuristics"],
          "reasons": []
        }
      ],
      "blocked": [
        {
          "name": "example-package",
          "version": "1.2.3",
          "decision": "block",
          "coverage": "complete",
          "findings": 1,
          "score": "8.25",
          "rules": ["nuget-init-ps1"],
          "sources": ["static-heuristics"],
          "reasons": []
        }
      ]
    }
  }
  ```

  The publisher rejects `content-scan.json` files larger than 1,000,000 bytes, more than 1,000 scanned rows, or more than 100,000 candidates, errors, or findings per row. Names and versions cap at 256 UTF-8 bytes. Each `rules` or `sources` list caps at 16 identifiers; each identifier caps at 120 bytes. Error text caps at 2,048 bytes for validation, then is discarded. Scan timestamps cap at 64 bytes. Scores cap at 32 bytes, 29 digits, and 28 fractional digits. Unknown row fields are dropped by the publisher and rejected by the upload API. The API also rejects invalid decisions, coverage, paths, scores, and oversized lists. Existing incomplete records cap at 1,000; `scan_incomplete_truncated` reports omissions.

  Existing `quarantine` rows retain these fields: `packages[]` has `name`, `version`, non-negative `age_days`, and `status` (`Block` or `Fallback`); `confirmed[]` has `name`, `version`, `advisory`, and `severity`; `suspected[]` has `name`, `version`, integer `score` from 0 through 10, and `rules`; `scan_incomplete[]` has `name`, `version`, and verdict `scan_incomplete`. `scan_incomplete_truncated` counts omitted incomplete rows. Upload limits are 5,000 packages; 1,000 confirmed, suspected, or incomplete rows; and 16 rules per suspected row, with each rule capped at 120 bytes. Confirmed advisory and severity strings cap at 256 and 32 bytes.

### Detonation evidence replay

Replay API publishes only signed, revalidated public projections. It never serves private raw evidence. Automatic redaction can miss unknown secrets. Existing `/api/v1/status` remains unchanged.

| Method | Path | Purpose |
|---|---|---|
| GET | `/api/v1/detonations?limit=50&cursor=<opaque>` | List sealed runs, newest first. |
| GET | `/api/v1/detonations/{run_id}` | Read run metadata, counts, provenance, and coverage. |
| GET | `/api/v1/detonations/{run_id}/events?after_seq=0&limit=50` | Read ordered public events and loss markers. |
| GET | `/api/v1/detonations/{run_id}/logs?stream=stdout&after=0&limit=65536` | Read redacted output bytes and markers. `limit` counts bytes; it defaults to 65536 and caps at 1048576. Use `stderr` for stderr. |
| PUT | `/api/v1/detonations/{run_id}` | Upload one signed public bundle. |

Pages default to 50 records and cap at 100. Run IDs use 32 lowercase hexadecimal characters. Responses use `Cache-Control: no-store` and `X-Content-Type-Options: nosniff`. Uploads return `201` when sealed, `202` when pending version review, `200` for an identical sealed retry, and `409` for conflicting bytes.

Set `SUPPLY_DETONATION_ROUTES_ENABLED=1` to enable routes. This switch applies per request. Set `SUPPLY_DETONATION_PUBLIC_STORE` to a private mode-0700 directory. Set `SUPPLY_DETONATION_INGEST_TOKEN_FILE` to a file containing the publisher bearer token. Set `SUPPLY_DETONATION_INGEST_KEYS_FILE` to a private JSON file with `{"keys":[{"key_id":"publisher-1","key_hex":"<64-128 lowercase hex characters>"}]}` entries. Server keys must contain 32–64 decoded bytes.

Producing sealed runs: the sandbox harness that executes detonations writes runs with the `EvidenceStore` API (`supply_core::adapters::storage::detonation::EvidenceStore::new` → `begin_run_with_metadata` → event recording → `seal`). `EvidenceStore` is a library contract only; this repository ships no producer CLI. The harness must run in a bubblewrap sandbox with the private evidence directory in mode 0700, and it must embed the same `REDACTION_POLICY_VERSION` the server enforces — a policy mismatch files the projection in the server's pending review area instead of the public store.

Store publisher HMAC credentials as `publisher-hmac-key.json` inside the private evidence directory, using `{"key_id":"publisher-1","key_hex":"<64-128 lowercase hex characters>"}`. Publish sealed projections explicitly (binary `supply-core`; the container image also exposes it as `supply`):

```bash
supply-core publish-detonation --pending \
  --public-url https://supply-core.example.com \
  --ingest-token-file ~/.config/supply-core/detonation-token \
  --evidence-dir /var/lib/supply-core/evidence
```

The publisher follows no redirects and requires HTTPS outside loopback. It streams acknowledgements with a 4 KiB limit. HTTP `202` keeps bundles for retry. A sealed acknowledgement must match the run ID and bundle digest. A `409` response or mismatched sealed digest records an endpoint-scoped conflict marker, retains pending bytes, and prevents repeat uploads until the bundle changes. Matching receipts prevent repeat uploads to that endpoint while allowing publication elsewhere. After correcting server state, remove the matching `.conflict` marker from `.detonation-pending` to retry; removing a stale `.bundle` regenerates it from sealed evidence.

**Deploy to Kubernetes:**
```bash
# Create the runtime secrets first (Tailscale sidecar auth key + server token):
kubectl create namespace supply-core
kubectl -n supply-core create secret generic ts-sidecar-auth --from-literal=TS_AUTHKEY=<tailscale-auth-key>
kubectl -n supply-core create secret generic supply-core-auth --from-literal=SUPPLY_AUTH_TOKEN=<long-random-token>
kubectl -n supply-core create secret generic supply-core-detonation-ingest \
  --from-literal=detonation-ingest-token=<long-random-ingest-token> \
  --from-file=detonation-ingest-keys.json=<server-keys.json>
# The manifests match the official homelab: storageClassName nfs-studio and a
# nodeSelector/toleration for k3s-node-1. Adjust both, plus sizing, for your cluster.
kubectl apply -k deploy/k8s
```

---

### Docker Hub mirror

The server enables a read-only Docker Registry V2 pull-through mirror at `/v2/`
by default. Add its HTTPS URL to the Docker Engine daemon configuration, then
restart Docker.

```json
{
  "registry-mirrors": ["https://supply-core.example.com"]
}
```

You can also pull using the mirror address directly, for example
`docker pull supply-core.example.com/library/alpine:3.23`. Use the explicit
address or restrict client egress to Docker Hub if pulls must enforce Supply
Core's policy. Docker Engine can try Docker Hub directly after a configured
mirror denies a pull.

The mirror resolves mutable tags against Docker Hub and records the first time
it sees each repository and manifest digest. Registry responses lack a trusted
publish timestamp, so even older Hub images spend the default seven days in
quarantine on their first pull through this mirror. Tags that move to a new
digest start a new window. The mirror verifies the content digests and scans
each runnable platform with Trivy. It serves the index, child manifests, and
blobs only after the age window and a complete passing scan. With the default
policy, any reported vulnerability keeps the image held. A missing or failing
scan also keeps it held. Scan results are reused for 24 hours.

The mirror keeps up to 4096 image metadata records without cached content and
prunes them after 90 days. Cache eviction drops cached content and scan results
while preserving first-seen time. The schema migration marks legacy uncached
rows as capacity-prune candidates because their old state is ambiguous. At
capacity, it prunes the oldest candidate; without one, new digests fail closed.
Reobserving a pruned digest starts a new quarantine window. Failed scans remove
new pending metadata, so retries start a new window. Failed evicted-image
rescans preserve first-seen time and remain held until a successful rescan.
The mirror keeps up to 8192 tag aliases. At capacity, it skips new aliases
without failing pulls. `/tags/list` can omit those aliases until space opens.
Existing aliases update when a new digest is admitted for scanning. A new digest
rejected because another scan is busy leaves existing aliases unchanged.

| Setting | Default and behavior |
| --- | --- |
| `SUPPLY_DOCKER_MIRROR_ENABLED` | Enabled. Set to `false` to remove the mirror routes. |
| `SUPPLY_DOCKER_MIRROR_DIR` | `data/docker-mirror` on the host and `/app/docker-mirror` in the container. Persist this directory for both quarantine timestamps and cached content. Use one server per directory. |
| `SUPPLY_DOCKER_MIRROR_POLICY` | Optional Supply Core policy file. Also accepted as `serve --policy PATH`. |
| `TRIVY_BIN` | `trivy` on `PATH`. The supplied server image bundles a pinned build. |
| `TRIVY_CACHE_DIR` | Optional operator-managed Trivy database directory. By default the mirror fetches its vulnerability and Java databases from Aqua's GHCR repositories. An external cache needs a vulnerability database updated within 48 hours and a Java database to scan Java packages. |

The mirror accepts up to 8 GiB of content per image graph. The cache stores up
to 20 GiB of image content and evicts the oldest scans as needed. Reserve
additional space for databases, scan scratch, and incoming content.
Starting a first scan of a never-cached image is rate limited to 4 images per
client per hour. Direct connections use the socket peer address; requests
proxied from a loopback peer (for example the Tailscale Funnel sidecar) use
the last `X-Forwarded-For` entry, which that proxy sets. Requests without a
usable client identity are exempt, so local probes keep working.
For a native installation run the server as an unprivileged Linux user
with Trivy, Bubblewrap, and unprivileged user namespaces available. The Compose
configuration permits Bubblewrap to create its isolated scanner namespaces.
If running the image directly, use `--init` and the Compose security options
or a seccomp profile that permits the required namespace and mount operations.

The official Kubernetes deployment uses a retained 40Gi hostPath volume pinned
to `k3s-node-1`. Move its data before replacing that node; an empty volume
restarts first-seen quarantine windows.

Public Docker Hub pulls are supported, with Docker schema 2 and OCI images and
indexes. The mirror supports pull by tag and digest, manifest and blob HEAD,
blob range requests, and pagination of released cache entries. Push and delete
operations, private Hub authentication, and standalone OCI artifacts are outside
this mirror's scope.

Upstream redirects are restricted to exact Docker Hub CDN hosts, including `docker-images-prod.s3.dualstack.us-east-1.amazonaws.com` for regional blob delivery. Redirect targets require HTTPS on port 443, no embedded credentials, and fewer than 5 hops. Arbitrary S3 buckets and hostname suffix matches are not allowed; downloaded content still undergoes digest and vulnerability checks.

Run the Docker Engine integration test against a local daemon.

```sh
cargo test --locked docker_engine_cannot_pull_until_release -- --ignored
```

With a current Trivy database in `TRIVY_CACHE_DIR`, run
`cargo test --locked docker_hub_cve_keeps_image_quarantined -- --ignored` to
verify the release gate against a pinned Docker Hub image and the real scanner.

[Docker Hub pull-through mirror documentation](https://docs.docker.com/docker-hub/image-library/mirror/#run-a-registry-as-a-pull-through-cache)

## Features at a Glance

| Feature | What It Does | Why It Matters |
|---|---|---|
| **Age Quarantine** | Blocks packages younger than policy threshold (e.g. 72h) | Mitigates fresh npm 0-day account takeovers |
| **Frozen Fallback** | Serves latest frozen version satisfying your semver range | Prevents builds from breaking while staying safe |
| **Actions SHA Pinning** | Enforces immutable 40-character commit SHAs in CI | Blocks malicious workflow tag mutability attacks |
| **OSV.dev Integration** | Real-time vulnerability batch query with CVSS & severity | Immediate awareness of newly disclosed CVEs |
| **Passive Machine Scan** | Fast traversal of your repositories, worktree deduplication; npm, pip and NuGet advisories | Total situational awareness of local attack surface |
| **PyPI Quarantine** | `snapshot-pip` checks exact requirements.txt pins: publish age, sha256, OSV advisories | Catches fresh malicious pip uploads before they reach your build |
| **NuGet Quarantine** | `scan-packages` verifies restored archives against `packages.lock.json` and registry hashes; `snapshot-nuget` checks registry publication age and OSV | Catches fresh NuGet publishes with the same policy engine |
| **Docker Digest Pinning** | `scan-docker` flags `FROM`/`image:` references that lack an `@sha256:` digest | Mutable tags can be silently replaced under you |
| **Quarantine Content Scan** | GuardDog plus built-in AI/agent rules over every version held by the quarantine window | Catches malware and prompt-injection payloads that have no CVE yet |
| **Local Analysis** | Package coordinates and versions go to registry/OSV metadata APIs; private code and lockfiles stay local | Your private code and lockfiles never leave your machine |

### Supported ecosystems

| Ecosystem | Inputs | Checks | Command |
|---|---|---|---|
| npm | `package.json` deps | age quarantine, integrity, OSV, frozen fallback | `snapshot-npm` |
| PyPI (pip) | `requirements.txt` exact pins (`==`, `===`) | age quarantine, sha256 integrity, `--hash` validation, OSV | `snapshot-pip` |
| NuGet | `packages.lock.json` plus restored package cache | age quarantine, signature-excluded `contentHash`, archive SHA-512 vs cache and registry, OSV | `scan-packages` |
| Docker images | `Dockerfile*`, `docker-compose*.yml`, `compose.yml` | static `@sha256:<64-hex>` digest pinning | `scan-docker` |
| GitHub Actions | `.github/workflows/*` | full-SHA pinning, `docker://` digest rule | `scan-actions` |
| Azure Pipelines | `azure-pipelines*.yml` | task pinning rules | `scan-pipelines` |

**Not yet supported:** RubyGems, Cargo, Maven/Gradle, Go modules, pnpm/bun
lockfiles, Yarn Berry (classic Yarn is mapped). pip requirements that are ranges
(`>=`, `~=`) or carry markers/URLs are reported as coverage gaps — only exact
pins are evaluated. Docker scanning is static: it does not query registries for
image age or CVEs. NuGet hashes come from nuget.org catalog metadata; pip
hashes come from the PyPI JSON API.

---

## Architecture & Data Flow

```text
[ Developer Machine / CI ]
         │
         ├───► `cargo run -- scan-actions .` ──► Checks .github/workflows/*.yml (SHA-pinned?)
         │
         ├───► `docker compose up` ────────────► Local npm proxy (:4873)
         │                                        ├── Age < 72h? ──► Quarantine + Fallback
         │                                        └── Vulnerable? ──► Block or Warn
         │
         ├───► Daily LaunchAgent (08:30) ──────► Discovers Git repositories under configured roots
         │                                        ├── Maps lockfiles (npm, Yarn, pip, NuGet)
         │                                        ├── Queries OSV batch API (cached 24h)
         │                                        └── Generates runs/<ts>/report.md
         │
         └───► Quarantine content scan (08:45) ─► GuardDog + AI/agent rules over held versions
                                                  ├── findings.jsonl ──► blocks later captures
                                                  └── snapshot ──► server card (/api/v1/status/card.svg)
```

---

## Morning Report Example

Every morning, open `~/.local/share/supply-core/latest.json` or `runs/<timestamp>/report.md`:

```markdown
# Machine-wide supply-chain evaluation
**Timestamp:** 2026-09-07T18:42:30Z | **Repositories:** 24 | **Exact versions:** 1,830

### Top Findings
- `Repos/dashboard` (yarn.lock): 411 advisory hits (Prototype Pollution, ReDoS)
- `Repos/api` (.github/workflows/deploy.yml): 8 unpinned actions (`actions/checkout@v4`)

### Status
- Cached OSV lookups: 1,772 / 1,830 (96.8% cache hit rate)
- Evaluation runtime: 4.2 seconds
```

---

## Quarantine Content Scanning

Time-based quarantine keeps a fresh version out of the build; the content scan
looks *inside* the bytes while upstream has reported nothing yet. `scan-package`
accepts npm, pypi/pip, and NuGet archives. Built-in static rules run for all.
GuardDog runs automatically only for npm/PyPI:

1. **GuardDog 3.2** — YARA-style heuristics for install hooks, credential
   access, exfiltration, obfuscation, bundled binaries, and typosquat metadata.
2. **Built-in static rules** — capability/threat correlation plus an
   AI/agent-targeting set:

| Rule | Catches |
|---|---|
| `ai-prompt-injection` | Role tokens (`<\|im_start\|>`, `[INST]`, …) or instruction-override text aimed at an agent reading the package |
| `ai-agent-config` | The same payloads inside `CLAUDE.md`, `AGENTS.md`, `.cursorrules`, `SKILL.md`, `.mcp.json` |
| `ai-agent-secrets` | Agent state (`~/.claude`, `~/.codex`, `.claude.json`) or hardcoded provider keys combined with exfiltration capability |
| `ai-hidden-instructions` | Zero-width / bidirectional Unicode smuggling around instructions |
| `ai-install-script` | Lifecycle scripts touching agent state or provider credentials |
| `slopsquat-name` | Package name one edit away from a popular package (the LLM-hallucination shape) |
| `nuget-init-ps1` | NuGet `tools/init.ps1` installation hooks |
| `nuget-inline-using-task` | MSBuild inline-code tasks in NuGet build definitions |

Findings score 0–10 and are enforced per policy: `block_score` (default 8)
blocks or falls back, `review_score` (default 4) warns, and verified npm build
provenance lowers a score by 3. Every extracted file is scored, including test
and coverage paths; dynamic-evaluation signals only escalate when an encoded
payload is present, so ordinary `new Function`/coverage builds stay quiet.
NuGet scans flag `tools/init.ps1` and `CodeTaskFactory` or
`RoslynCodeTaskFactory` tasks in `.props`/`.targets` under `build/`,
`buildMultiTargeting/`, and `buildTransitive/`. These findings score 8,
blocking at the default threshold. The scanner parses these files; it never
executes package code. DTDs, custom XML entities, and malformed build files
leave coverage incomplete.

A scan that fails (registry, integrity, GuardDog, timeout) persists a
block-level `scan-incomplete` finding instead of failing open, so the version
stays held even if it leaves the quarantine window before a successful scan.
Failed versions are retried on later captures until a scan with the same
engines succeeds — a static-only run cannot clear a GuardDog-pending hold —
and the passing scan clears the record.

The daily capture scans every version held by the quarantine window through
`experiments/scan-quarantine.py`: it resolves each version on the registry,
verifies the tarball against `dist.integrity` (sha512) before any scanner sees
it, appends findings to `experiments/data/content-findings.jsonl`, and the next
capture loads that file into `snapshot-npm --findings` (enabled by
`experiments/policy.yml`). Confirmed advisories and suspected scan findings are
published with the snapshot and rendered on the status card.
`supply report findings.json --submit` exports OSV records plus the manual
disclosure checklist — nothing is submitted automatically.

### Approving one scanner finding

Use exact values from the scan report. `--policy-sha256` takes its
`engine_policy_revision_sha256`, not its separate `policy_sha256` field.

```sh
cargo run -- approve-rule \
  --artifact-sha256 "$ARTIFACT_SHA256" \
  --finding-id "$FINDING_ID" \
  --policy-sha256 "$ENGINE_POLICY_REVISION_SHA256" \
  --expires-at "$FUTURE_RFC3339" \
  --reason "Reviewed false positive"
```

Approval changes only the matching `scan-package` decision for that finding,
artifact, and engine-policy revision. It expires at the supplied RFC 3339
time. The ledger retains the original finding; incomplete coverage remains
incomplete. This does not change `--findings` JSONL or snapshot decisions.
The command requires a same-UID Unix operator and a private ledger file.

The self-hosted radar container runs the same scan after each capture (the
image ships `scan-quarantine.py` and `policy.yml`); install GuardDog into a
derived image or set `GUARDDOG_BIN` to add the external engine — the static
AI/agent rules run either way.

---

## Configuration & Policy

Policies are defined in a clean YAML structure (see [`examples/supply-core.yml`](examples/supply-core.yml)):

```yaml
quarantine:
  enabled: true
  minimum_age_days: 7
  cve_keeps_quarantined: true   # Also blocks non-OSV findings at every severity
  # OSV advisories always block, regardless of severity or this setting.

vulnerabilities:
  block_severities: [High, Critical]

npm:
  require_integrity: true
  fallback_to_frozen: true

pip:
  require_integrity: true
  fallback_to_frozen: true

nuget:
  require_integrity: true
  fallback_to_frozen: true
  first_party_packages: []
  # Replace [] with a list to attest first-party ids that Azure Artifacts cannot hash. The
  # source must be a Circit-organization Azure Artifacts feed; ids with the prefix are trusted
  # only when restored from that exact feed and must not exist on nuget.org:
  #   first_party_packages:
  #     - prefix: "Circit."
  #       source: "https://pkgs.dev.azure.com/Circit/Circit/_packaging/Backend/nuget/v3/index.json"

docker:
  require_digest_pin: true

quarantine_scanner:          # content scan findings, when a --findings file is supplied
  enabled: true
  review_score: 4            # warn at/above this score
  block_score: 8             # block/fall back at/above this score

github_actions:
  require_full_sha_pin: true
```

### Correcting an advisory's affected ranges

`vulnerabilities.range_corrections` replaces the affected-version ranges for an exact advisory ID, ecosystem and package. Each entry has `id`, `ecosystem`, `package` and `ranges`; each range supports inclusive `introduced`, exclusive `fixed`, or inclusive `last_affected` bounds. No corrections are enabled by default.

Use reviewed advisory data to supply the complete affected range set. A matching finding is removed only when the queried version is outside every corrected range. Versions inside any range remain reported. Empty ranges, invalid versions, malformed bounds and inverted ranges retain the finding rather than suppressing it. Existing exact-version `vulnerabilities.exceptions` remain available independently.

---

## Development & Testing

```bash
# Run all unit and integration tests
cargo test

# Run the Python experiment suite (machine eval + quarantine scan)
python3 -m unittest discover -s experiments -p 'test_*.py'

# Run real-world registry E2E tests (hits live npmjs.org)
cargo test -- --ignored
```

CI checks formatting, tests, Clippy, and maintains an 85% library line-coverage floor via `cargo-llvm-cov`.

CI and Linux release builds support both GitHub-hosted and self-hosted runners. Pushes, schedules and release tags default to GitHub-hosted runners; manual workflow runs accept `linux_runner=hosted` or `linux_runner=self-hosted`. Self-hosted jobs require both `self-hosted` and `supply-core-linux` labels. This is explicit selection, not automatic failover for a queued job.

The full sandbox suite and Docker quarantine check remain GitHub-hosted; macOS binaries remain on macOS runners. All existing tests and coverage floors apply regardless of the selected Linux runner. Linux jobs install Rust into a job-local `RUSTUP_HOME` under `RUNNER_TEMP`.

```bash
gh workflow run ci.yml -f linux_runner=hosted
gh workflow run ci.yml -f linux_runner=self-hosted
gh workflow run release.yml -f tag=v0.5.6 -f linux_runner=self-hosted
```

---

## Deep Dive & Specifications

- [Machine-wide Evaluation Spec](docs/machine-evaluation.md) — Multi-repo discovery, LaunchAgent setup, evidence structure.
- [Quarantine Scanning & Public Disclosure](docs/quarantine-scanning-and-disclosure.md) — In-window content scanning for hidden 0-days and how findings get reported.
- [Threat Model & Security Assumptions](docs/threat-model.md) — Trust boundaries, attack vectors, residual risks.
- [E2E Registry Validation Plan](docs/e2e-npm-plan.md) — Real-world registry testing tier.
- [Vertical Slice MVP Plan](docs/vertical-slice-mvp-plan.md) — Ports & adapters design, application core.
- [Adversarial Security Review](docs/adversarial-review.md) — Edge case analysis and bypass defenses.

---

## License

MIT License. Designed for developers who value security, speed, and clean code.
