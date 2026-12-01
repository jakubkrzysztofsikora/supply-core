# Enclave acceptance record

Recorded 2026-11-26 against implementation commit `bf48eb0`. The macOS run
also enabled the existing transport fixtures for that platform.

| Check | Result |
| --- | --- |
| Linux x86-64 | 451 standard tests passed. All three dedicated enclave sandbox tests passed separately. |
| Native macOS 26.5.1 on Apple Silicon | The arm64 CLI built and ran. Eight enclave fixtures passed, including SNP report verification against a recorded AMD fixture, pinned TLS, fail-closed identity checks, and atomic output publication. |
| Windows through Ubuntu WSL2 | Bubblewrap started with UID 65534 and rejected a write to the sandbox root. The native client build stalled during dependency compilation and the WSL service stopped responding to additional commands. |
| Self-hosted AMD SEV-SNP boot and live attestation | Pending. The Codex Linux VM has an EPYC CPU but lacks KVM, SEV, and vhost-vsock devices. The Windows host uses Intel. |
| Live probe, call, command, and application from all three clients | Pending a reachable SNP host. Local fixtures exercise the client's verification and transport without a live enclave. |
| Hardware-backed performance and overhead | Pending a live SNP host. The table below supplies a local baseline. |

Re-run the host-independent fixtures with
`cargo test --locked --lib application::enclave -- --nocapture`. For the
hardware gate, use the [operator runbook](README.md).

On 2026-11-26, the Scaleway CLI advertised an hourly Elastic Metal
EM-I220E in Warsaw with an AMD EPYC 8124P at €0.63/hour before tax.
The virtual Instance type inventory did not advertise SNP or nested
virtualization controls. The existing verifier is configured for Milan;
the available Siena server uses AMD's Genoa attestation chain.

## Package containment canary

The [canary npm package](../../tests/fixtures/enclave-canary/package.json)
uses disposable files and a loopback listener. A direct Node control run
proved that the package could read and modify both fixture files, write the
scratch marker, and reach the observer. Before the sandbox run, the test
restored both files, removed the scratch marker, and drained the listener.

| Canary operation | Worker sandbox result |
| --- | --- |
| Read or overwrite a file outside the mounts | Both attempts failed. The observer verified that the file was unchanged. |
| Read or overwrite a declared read-only input | The read succeeded and the write failed. The observer verified that the input was unchanged. |
| Write a marker to permitted scratch | The write succeeded and the observer verified the marker. |
| Connect to the caller-side loopback listener | Socket creation failed and the observer accepted no connection. |
| Run the npm install hook | The package installed offline and its lifecycle marker was absent. |

The runtime test uses the worker's Bubblewrap launcher, seccomp filter, and
Node adapter. These checks passed on Linux. The remaining hardware test is
to run the same package through an attested SEV-SNP guest and observe the
canaries from the host.

## Local performance baseline

Measured on the Codex Linux machine with Node 24.22.1 and Bubblewrap 0.12.0.
Each row uses 30 samples after three warm-ups. The comparison uses identical
Node code directly and in a local sandbox with read-only runtime and input
mounts. Output equivalence was checked before timing.

| Workload | Input | Direct Node p50 / p95 | Local Bubblewrap p50 / p95 |
| --- | ---: | ---: | ---: |
| Normalize a JSON array of 2,048 strings | 36 KiB | 40.7 / 66.5 ms | 44.9 / 67.9 ms |
| Hash a file with SHA-256 | 512 KiB | 40.5 / 48.9 ms | 48.7 / 63.3 ms |
| Normalize the same array four times in one invocation | 36 KiB | 45.5 / 61.9 ms | 46.9 / 55.5 ms |

Normalization trims and lowercases each string and joins the results.
The hash fixture repeats bytes 0 through 255. Each sample starts a fresh
Node process. The batch repeats the transformation within that process.
[The benchmark helper](benchmark.py) measures wall time with a monotonic
clock and a separate timeout so process polling does not quantize short runs.

These measurements cover process launch and local sandbox overhead.
Enclave boot, hardware attestation, upload/download, and bundle preparation
require the live benchmark. No production latency budget has been validated.

## Full-project dependency vault follow-up

The 2026-12-01 review pinned Supply Core to
[`fc14f4e`](https://github.com/jakubkrzysztofsikora/supply-core/commit/fc14f4e1feb2bab343fa87f1024691db7717390b)
and Skuba to
[`f2ed4f2`](https://github.com/projektlustro/mod-my-page/commit/f2ed4f26a02ee6257b0204333c196b9f07da1409).
The reviewer observed the 128 MiB npm download ceiling before installation.
The installed dependency tree would also exceed the original 64 MiB staging
filesystem and extraction ceilings. The tar capture and npm cache had
separate limits.

All 268 unique locked archives at the Skuba revision totaled 838,540,827
bytes after integrity verification. The 145 archives retained by the
Linux x86-64 selection totaled 179,815,380 bytes. npm installed 141 packages
offline from that set outside Bubblewrap and produced a 448,358,400-byte
dependency tar. The staged budgets in the [builder runbook](README.md) cover
those measured sizes. The official command was attempted with a reconstructed
manifest, the same dependency inputs, Node 22.23.5, and static Bubblewrap
0.11.1. The Cloud executor refused the direct npm registry connection. Its
cgroup v2 mount was read-only and the pinned sandbox policy could not start.
The three dedicated sandbox tests failed to launch on both revisions.
The native Skuba build and design check passed. The serial Skuba run
against disposable PostgreSQL 17 failed 15 of 436 tests, including the 11
analyzer-moderation failures in the original review. This run could not
replay the reviewer's integrated workflow.

### Remaining acceptance checks

1. Recover the reviewer's manifest, stage runner, workflow, and raw logs.
   On a trusted Linux x86-64 builder with registry access, a delegated
   cgroup v2 parent, and pinned static Bubblewrap, rerun `enclave prepare`
   for the review fixture. Compare the prepared dependency set and TypeScript
   output with the native install at the same pin. Preserve the bundle
   digest, preparation timings, and full command output.
2. Rerun the three dedicated Bubblewrap tests with the original namespace
   policy and the pinned versions of Node and npm. Repeat the client
   install, help, and cryptographic fixtures on native macOS. The Linux
   builder owns preparation and macOS can use the prepared release.
3. Build and sign a workload image from the prepared bundle. On an AMD
   SEV-SNP host with KVM, SEV, and vhost-vsock devices and a verifier-supported
   certificate chain, run `enclave doctor` and the official vault-backed
   TypeScript job. Retain the release ID, attestation result, containment
   observations, and stage output.
4. Fix and rerun the Skuba analyzer-gate cases in the fixture repository.
   Use clean disposable PostgreSQL databases for the native and integrated
   runs. Once both routes give comparable results, measure native and
   official vault runs over 20 samples after two warm-ups. Report p50 and
   p95 for cold preparation, prepared execution with guest boot and
   attestation, and the full workflow.
