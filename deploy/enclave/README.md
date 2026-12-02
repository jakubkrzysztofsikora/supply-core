# Supply Core enclave hardware probe

This development probe boots an x86-64 Linux guest on AMD EPYC Milan with
SEV-SNP. It authenticates a TLS endpoint and exchanges one fixed health
message. Use it on a reference host before enabling any workload execution.

## Build and authorize a release

Use a trusted build machine. Pin the toolchain, QEMU, the SNP-aware
`AmdSevX64` OVMF build, the guest kernel, BusyBox, cryptsetup, and the expected
measurement utility in the release build record. Use a dedicated host with
SNP enabled in firmware, KVM, and permission to open `/dev/kvm`, `/dev/sev`,
and `/dev/vhost-vsock`. Enable the guest kernel's SEV guest, virtio PCI,
virtio block, vsock, devtmpfs, dm-verity, SquashFS, and initramfs support
as built-in features. Build the BusyBox and veritysetup tools as static
x86-64 Linux executables with the required applets and dm-verity support.

```sh
cargo build --locked --release --bin supply-core --bin supply-enclave-host
cargo build --locked --release --bin supply-enclave-guest --target x86_64-unknown-linux-musl
deploy/enclave/build-image.sh \
  target/x86_64-unknown-linux-musl/release/supply-enclave-guest \
  ./busybox-static ./veritysetup-static ./enclave-image
```

Run the [expected measurement utility](https://github.com/virtee/sev-snp-measure)
on trusted inputs. The launcher's CPU, vCPU count, and kernel command line
must match those inputs. Provision the host's DER VCEK from AMD's Key
Distribution Service using an inventory you control. Check AMD's current
certificate revocation information and firmware advisories before each release
authorization. Distribute the VCEK and the release-signing public key through
an independently trusted channel.

Generate an unsigned descriptor with Python 3.11 or later. Set
`SNP_GUEST_POLICY` to the approved numeric policy and `SNP_MIN_TCB` to the
approved comma-separated bootloader, TEE, SNP, and microcode floors.

```sh
python3 deploy/enclave/release-descriptor.py --measure-tool /path/to/sev-snp-measure \
  --qemu /path/to/qemu-system-x86_64 --firmware ./OVMF.fd --kernel ./vmlinuz \
  --initramfs ./enclave-image/initramfs.cpio.gz --root-digest ./enclave-image/root-digest \
  --vcek ./vcek.der --guest-policy "$SNP_GUEST_POLICY" --minimum-tcb "$SNP_MIN_TCB" > release.json
```

| Fields | Values |
| --- | --- |
| `version`, `issued_at`, `expires_at` | Version 1 and Unix seconds, with an authorization period no longer than seven days |
| `measurement` | 48-byte expected SNP launch measurement |
| `guest_policy` | Exact unsigned numeric SNP policy, with migration and debug bits clear |
| `minimum_tcb` | Object containing numeric `bootloader`, `tee`, `snp`, and `microcode` floors set from current AMD guidance |
| `vcek_sha256`, `qemu_sha256`, `kernel_sha256`, `initramfs_sha256`, `firmware_sha256` | SHA-256 of each approved artifact |
| `root_digest`, `group_policy_sha256` | The dm-verity root hash and the probe policy digest |

Generate and keep the Ed25519 signing key on the trusted build side. Export a
raw 32-byte public key and sign the exact JSON bytes with the domain prefix.
Run these commands from a shell with pipeline error reporting enabled.

```sh
openssl genpkey -algorithm ED25519 -out release-private.pem
openssl pkey -in release-private.pem -pubout -outform DER | tail -c 32 > release.pub
{ printf 'supply-core enclave release v1\000'; cat release.json; } > release-message
openssl pkeyutl -sign -rawin -inkey release-private.pem -in release-message -out release.sig
```

## Run the manual gate

On the host, run one disposable probe from its own supervised process group.
The loopback listener can also be forwarded over SSH to a remote client.
The trust decision always uses SNP evidence and guest-terminated TLS.

```sh
supply-enclave-host --qemu /path/to/qemu-system-x86_64 --firmware ./OVMF.fd \
  --kernel ./vmlinuz --initramfs ./enclave-image/initramfs.cpio.gz \
  --root ./enclave-image/root.img --release ./release.json \
  --signature ./release.sig --release-key ./release.pub
```

From the client, using its own trusted copies of the release approval files:

```sh
supply-core enclave doctor --address 127.0.0.1:4050 --release ./release.json \
  --signature ./release.sig --release-key ./release.pub --vcek ./vcek.der
```

A successful probe prints the verified SNP release and TLS endpoint status.
Repeat with a wrong signed measurement, wrong VCEK, modified boot image, and
wrong nonce or substituted TLS key through a test relay. Verify with a
protocol trace that the probe message is sent only after a successful
attestation and TLS handshake. Tamper with a copy of the root image and
verify that the guest refuses to bring up the endpoint. Record the exact
hardware, software, and release details with the gate results.

## Prepare a workload group

Run `enclave prepare` on a dedicated, trusted Linux x86-64 builder. macOS
and other client platforms can plan workloads and submit them to an attested
guest using a bundle and release prepared on that builder. The host can see
the contents of the boot disk. Put public dependencies and approved
application files in the image,
and send confidential inputs only over the attested connection. Keep release
keys, credentials, and unrelated project files out of the build tree.
Install and pin a static x86-64 Bubblewrap 0.11.1 or later with
`--json-status-fd` support. When building it, use a static libc and static
dependencies, disable optional SELinux support if the static library is
unavailable, and confirm `readelf -lW supply-bwrap` has no INTERP segment.
Build BusyBox with `switch_root` and mount support, and build veritysetup
without requiring a userspace udev daemon. The guest kernel needs Linux
namespaces, seccomp BPF, tmpfs, and cgroup v2 memory, process, and CPU controls.

Create an uncompressed runtime tar containing top-level `usr`, `lib`, and
`lib64` directories as needed by the chosen binaries. Optional `bin` and
`etc` must also come from the curated runtime. Include only regular files
and directories and dereference approved runtime symlinks while creating the
tar. Include Node at `usr/bin/node` for library calls. To prepare npm
dependencies, include the pinned npm at `usr/lib/npm/bin/npm-cli.js` and
GNU tar at `usr/bin/tar`. Pin the tar SHA-256 in policy.

Generate an independent Ed25519 client key with the same OpenSSL commands
as for the release key. Export the raw public key and put its hexadecimal
encoding in the manifest. Export the raw 32-byte seed from the generated
Ed25519 PKCS#8 file in a private directory. Limit that file to its owner.

```sh
umask 077
openssl genpkey -algorithm ED25519 -out client-private.pem
openssl pkey -in client-private.pem -outform DER | tail -c 32 > client.seed
openssl pkey -in client-private.pem -pubout -outform DER | tail -c 32 > client.pub
od -An -v -tx1 client.pub | tr -d ' \n'
od -An -v -tx1 release.pub | tr -d ' \n'
```

A minimal manifest for a Node adapter looks like this. Replace the digest
and key placeholders with lowercase hexadecimal values from your build.

```toml
version = 1
project = "example"
client_public_key = "<32-byte client public key>"
release_public_key = "<32-byte release public key>"

[targets.text.permissions]
runtime_sha256 = "<sha256 of runtime tar>"
inputs = []
outputs = []

[targets.text.permissions.app_files]
"adapter.mjs" = "<sha256 of adapter.mjs>"

[targets.text.permissions.limits]
memory_mib = 256
processes = 32
timeout_ms = 5000
output_bytes = 65536
scratch_mib = 16

[targets.text.program]
kind = "call"
adapter = "adapter.mjs"
adapter_sha256 = "<sha256 of adapter.mjs>"
methods = ["normalize"]
```

The adapter can export `export async function normalize(s) { return s.trim(); }`.
For a CommonJS adapter put the function on `module.exports`. npm targets also
list `package.json` and `package-lock.json` under `app_files` and set
`[targets.text.permissions.npm]` with their `manifest_sha256` and
`lock_sha256`. Use an exact public npm lockfile v3. Supply the absolute path
to a writable, delegated cgroup v2 parent with `cpu`, `memory`, and `pids`
enabled in its subtree. The builder verifies tarball SRI before installation,
runs npm offline with lifecycle scripts disabled inside a restricted staging
sandbox, and validates the installed tree before publishing it. Optional
archives whose lock entries explicitly exclude Linux or x86-64 are omitted
from the download when every reference to that archive qualifies. npm still
selects the appropriate libc variant from the original lockfile.

The builder allows up to 256 MiB of downloaded npm archives, a 512 MiB
staging application filesystem, a 384 MiB npm cache and scratch filesystem,
and 576 MiB of combined installer output. It streams the tar to a temporary
file and additionally caps installer diagnostics at 1 MiB. The builder
reports npm or tar exit codes and escapes the last 4 KiB of stderr on
installer and sandbox startup failures.
Timeouts and output-limit failures have separate error messages. The
installed tree is limited to 512 MiB of regular-file contents and 20,000
tar entries. Curated source files have a separate 64 MiB total limit.
Allow about 2 GiB of free space for a large staging run, and allow the npm
staging cgroup up to 1,536 MiB
of memory for tmpfs and installation processes.

Keep the delegated parent empty of processes and run the builder in a leaf
under it, with permission to migrate children across the common ancestor.
The guest and builder kernels need `cgroup.kill` and `memory.swap.max`, as
provided by Linux 5.14 or later with the required controllers enabled.

```sh
supply-core enclave plan --manifest ./supply-enclave.toml --json
supply-core enclave prepare --manifest ./supply-enclave.toml --target text \
  --runtime ./runtime.tar --bubblewrap ./supply-bwrap --app ./curated-app \
  --output ./prepared
deploy/enclave/build-image.sh \
  target/x86_64-unknown-linux-musl/release/supply-enclave-guest \
  ./busybox-static ./veritysetup-static ./workload-image ./prepared
```

Add `--staging-cgroup /sys/fs/cgroup/path` to `prepare` when npm is configured.
Reuse a prepared bundle from a trusted immutable artifact store only when its
group policy digest, input and runtime digests, and pinned runner and build
tools match. `prepare` prints a bundle key derived from the canonical policy,
platform, builder binary, and Bubblewrap bytes. The guest image measures this
identity and the actual installed tree.
Pass `--group-policy ./workload-image/policy.json` to the release descriptor
generator, sign the new release, and launch the workload image with
`supply-enclave-host`. Each connection consumes a fresh guest.
Rebuild the client and guest together for the JOB2 workload protocol.

## Use commands, apps, and library calls

Set the `--address`, `--release`, `--signature`, `--release-key`, and `--vcek`
options as for the probe. Add `--client-key ./client.seed` and point
`--manifest` to the original manifest. Pass confidential JSON through
`--arguments-file -` or a private file to keep it out of shell history and
process listings. The async Node client in [client.mjs](client.mjs) accepts
the same connection options as an argv array and passes arguments through
stdin.

```sh
printf '["  hello  "]' | supply-core enclave call "${connection[@]}" \
  --client-key ./client.seed --arguments-file - text normalize
```

For a command, use `kind = "command"` and a fixed `executable` under
`/usr/bin`. For an offline Node app, use `kind = "app"`,
`executable = "/usr/bin/node"`, and `arguments = ["/app/main.mjs"]`, then
include `main.mjs` and its imports in `app_files`. Ordinary package imports
run inside the workload sandbox. All fixed arguments precede the caller's
arguments. Use `--stdin-file -` for bounded pipeline input.

```sh
supply-core enclave run "${connection[@]}" --client-key ./client.seed \
  --output-dir ./new-results my-app -- --format json
```

Workloads read declared input files under `/inputs` and write declared files
under `/out`. `/scratch` and `/out` share a byte quota and are erased when
the guest exits. Declare individual portable relative filenames. Avoid
case-equivalent names and Windows device names. The output directory must
be new and have an existing parent. The client publishes only declared
regular files after the entire successful response is validated.
The CLI escapes control characters in workload output when writing to a
terminal. Redirected stdout and stderr preserve the original bytes, which
downstream programs should treat as untrusted data.

To batch, explicitly assign the same `group` to each target and make their
permission tables identical. Pass a JSON array such as
`[{"target":"step-one","argv":[]},{"target":"step-two","argv":[]}]`
to `supply-core enclave batch "${connection[@]}" --client-key ./client.seed steps.json`.
A batch shares scratch, stops on the first failed step, and consumes one
guest. A failed or interrupted submission is never retried automatically.
The signed job carries a time budget bounded by the group policy. The guest
starts that budget on its monotonic clock after authenticating and validating
the job.

## Verify, measure, and recover

See the [acceptance record](acceptance.md) for observed platform checks and
local baseline measurements.

On the reference AMD host, run probe, call, command, and app smoke tests.
Exercise a rejected cross-group batch, modified release and guest identity,
output limit, runtime deadline, and client disconnect. Confirm the launcher
reaps QEMU and a new guest starts with empty scratch. Repeat the client
workflows from Linux, macOS, and Windows through WSL2. Use analogous local
sandbox runs as the baseline for boot-to-response, warm preparation, small and
large file transfers, individual calls, and same-group batches. Record p50,
p95, input sizes, hardware and software versions, and whether the bundle was
already prepared. Set interactive and CI budgets from those measurements.

Add `--timings` to the host, client, and preparation commands for boot-to-vsock,
attestation, upload, execution plus download, and preparation timing fields.
Run [benchmark.py](benchmark.py) with a JSON object containing `baseline`
and `enclave` argv arrays for paired p50 and p95 wall times. For the enclave
argv, use a wrapper that starts one launcher per sample, waits for its local
TCP port to appear without connecting, runs the intended client, and waits for
the launcher to exit. Use separate wrappers for cold and prepared runs. Add
`--warmup 0` when measuring cold runs.

For rotation, authorize a new short-lived release against the refreshed
firmware floor and current VCEK, then distribute its files before switching
clients. Rotate a client or release public key by issuing a new measured
group policy. To roll back, withdraw the affected release and authorize a
previously verified image only if it meets the current TCB floor. Protect
both private keys and replace them if exposed. Device availability, package
contents, and an approved signing key each remain separate trust decisions.
