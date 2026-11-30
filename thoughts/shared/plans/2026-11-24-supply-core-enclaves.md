---
date: 2026-11-24
commit: c051aa3
branch: work
status: implementation-reviewed-hardware-verification-pending
---

# Supply Core enclaves for third-party dependencies

## Goal

Build and operate our own confidential execution stack in Supply Core. Use AMD SEV-SNP for the hardware boundary and QEMU/KVM for virtualization on a compatible Linux host. Supply Core owns the guest, launch protocol, attestation policy, client, and workload sandbox. Clients can run on Linux, macOS, or Windows through WSL2 and connect to a compatible enclave host. The design assumes an operator can provision and patch that host.

The enclave protects workload inputs from the host operator under the SEV-SNP threat model. A second sandbox inside the enclave limits what third-party code can read, write, and contact. Attestation establishes which approved system booted. Treat results as untrusted and assume each package can read every input its invocation receives. A host operator can deny service or observe traffic timing and size. The initial implementation covers AMD SEV-SNP with VCEK-backed attestation.

See the [AMD SEV documentation](https://www.amd.com/en/developer/sev.html), [SNP firmware ABI](https://www.amd.com/content/dam/amd/en/documents/developer/56860.pdf), and [QEMU SEV documentation](https://www.qemu.org/docs/master/system/i386/amd-memory-encryption.html).

## Phase 1 — Boot our guest and attest a connection

- Add `supply-core enclave doctor` and a separate Linux host launcher. Pin QEMU, OVMF, Linux, and the guest toolchain for the reference host. Build a minimal initramfs with our supervisor, attestation helper, and a pinned dm-verity root digest. Boot without a guest NIC, host directory shares, or management devices available to the workload. Forward only the attestation and job protocol ports through a host TCP-to-vsock relay. The guest terminates TLS. Treat the relay and host launcher as untrusted for input confidentiality and integrity.
- Generate an ephemeral TLS key in the guest. For each client challenge, request an SNP report whose 64-byte `REPORT_DATA` contains SHA-512 over a domain label, the fresh client nonce, and the hash of the guest TLS public key. The client verifies the AMD chain, report signature, VCEK identity and TCB binding, approved minimum TCB, guest policy with debugging and migration disabled, expected launch measurement, and exact nonce and key binding. Establish TLS with the attested key pin before sending authentication material, arguments, or files. Use maintained SNP parsing and cryptographic libraries. Fail closed on unsupported evidence, stale trust material, or unapproved deployments.
- Sign a release descriptor containing the protocol version, expected measurement, boot artifact digests, verified root digest, group policy digest, and minimum TCB. Pin the release-signing public key in client configuration. Generate expected measurements from the pinned artifacts and launch configuration in the trusted release pipeline. Prove on hardware that changes to the kernel, initramfs, command line, or verified root cause refusal before accepting data. Enforce dm-verity in the measured initramfs and fail boot on invalid root contents.
- Add CLI dispatch in `src/main.rs` and client policy and wire types under `src/application/enclave/`. Keep the trusted guest and host launcher in separate binaries so workloads never receive host-side privileges or release-signing keys.

```text
Client → relay → guest   fresh nonce
Guest  → relay → client  SNP report and TLS certificate
Client                   verify signed release, provisioned VCEK, report and key binding
Guest  → relay → client  root and group identity over guest-terminated pinned TLS
Client ⇄ relay ⇄ guest   signed job request and bounded result over pinned TLS
```

**Acceptance.** A supported AMD host boots the guest and a client completes one attested TLS request. Hardware integration tests prove that the client sends zero workload bytes after a wrong measurement, certificate, nonce, key, or guest policy. Emulator fixtures are sufficient for protocol tests and provide no confidential-execution claim.

**Implementation status.** The first reference target is AMD EPYC Milan with VCEK-backed evidence. The supervisor switches to a private root mount before starting and reports root and policy identity before accepting operations. The operator provisions the VCEK separately. The verifier checks it against the signed, expiring release descriptor. The adversarial review led to identity gating, hard relay deadlines, and guest init and QEMU lifecycle fixes. See the [hardware runbook](../../../deploy/enclave/README.md).

## Phase 2 — Isolate packages and enforce grouping

- Add a versioned `supply-enclave.toml` for targets, exact dependency closures, explicit group names, executables or methods, declared file access, and resource limits. `enclave plan --json` explains the effective policy and grouping without connecting to the host. Each target is its own group by default. Explicitly grouped targets must match project trust identity, runtime, dependency closure, and effective permissions. Reject mismatches. Bind the fully resolved, canonical group policy to the signed release and verified guest filesystem.
- Reuse applicable npm lock parsing and integrity logic starting at `src/application/packages.rs:239` and `src/application/mod.rs:305`. In the trusted preparation pipeline, download public npm lockfile v3 tarballs and verify their integrity. Install offline in a separate restricted staging job using pinned npm and disabled lifecycle scripts. Publish the prepared tree read-only in the verified guest filesystem. Keep credentials and signing keys outside the staging job. Key reusable artifacts by locked inputs, runtime, platform, policy, and runner version.
- Start one VM for each invocation or explicitly declared same-group batch. Inside it, use a dedicated unprivileged UID, mount and PID isolation, read-only inputs and dependency trees, fresh bounded scratch, cgroup limits, and a seccomp policy that denies sockets and privileged operations. Close all supervisor file descriptors before executing the worker. Apply restrictions before npm plugins or third-party code run. The supervisor alone handles attestation, authentication, transport, deadlines, and result transfer. Tear down the VM after a job, successful or otherwise. An optional pool can hold measured, prebooted guests that have never received a job.
- Start with one async Node call. `enclave call <target> <method>` submits bounded JSON to an explicitly reviewed CommonJS or ESM adapter in the guest. The request includes the approved target ID and release digest, a random request ID, and a deadline. The supervisor accepts one authenticated invocation per guest and dispatches only declared methods.

**Acceptance.** Benign fixtures cannot access supervisor credentials or channels, undeclared paths, networking, or previous jobs' scratch. Tests verify blocked cross-group reuse, deterministic release inputs, integrity failures, output and process limits, timeout teardown, and one successful Node call through hardware attestation.

**Implementation status.** Group canonicalization and mismatch rejection, signed one-shot job requests, explicit hashed application files, offline npm preparation, the bounded sandbox, and the Node library path are implemented. The adversarial review led to shared scratch and output quotas, a builder cgroup, validated npm tree extraction, structured sandbox status, and signed TCB enforcement on both sides. Local Linux fixtures exercise a real Bubblewrap Node call and offline npm install. The builder cgroup and real enclave call remain hardware and deployment checks.

## Phase 3 — Add command and offline application workflows

- Add `enclave run <target> -- <args>…` for approved commands and offline applications with native imports. Carry bounded stdio and declared files over the same attested channel. Preserve exit status and provide explicit sandbox, timeout, and transport errors. Use fixed executable paths and argv arrays. Keep package logs out of the control protocol. Support ordered batches with one shared scratch area for approved targets in the same group. Stop the batch at the first failure.
- Validate output names, file types, counts, and sizes on the client. Publish successful results atomically into a new output directory. Preserve no result on failure. Enforce deadlines inside the guest and stop host-side resources on cancellation when the launcher is reachable. A dropped response is reported as an unknown outcome. Automatic retries are disabled once a job has been submitted. Keep input, output, and credential contents out of operational logs.
- Compare p50 and p95 guest boot, attestation, preparation, file transfer, Node call, and batch latency against a local sandbox on representative workloads. Confirm cached verified artifacts avoid reinstalling packages between jobs. Measure prebooted, single-use guests separately. Set performance budgets from the pilot before wider rollout.

**Acceptance.** All three workflows pass on macOS, Linux, and Windows via WSL2 clients against the reference AMD host. The trust-group and cleanup suite passes on real hardware. Run `cargo fmt --all --check`, `cargo test --locked`, and `cargo clippy --locked --all-targets -- -D warnings`. Publish setup instructions for the reference host, measurement rotation, client key provisioning, and recovery. Roll back by withdrawing the affected deployment and explicitly approving a previously verified release that still meets the current TCB floor.

**Implementation status.** Command, application, and same-group batch dispatch, validated atomic publication, and timing tools are implemented. The adversarial review led to sealed stdin, separate Node result capture, portable output names, and QEMU parent-death cleanup. Remote Desktop Commander verified Bubblewrap starts under WSL2 with UID 65534 and the sandbox root is read-only. Its Intel host has no SEV device, and the workspace lacks the necessary KVM and SEV devices. Hardware acceptance, macOS and WSL2 end-to-end client tests, and representative performance measurements remain pending.
