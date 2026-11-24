use super::{pin_connection, policy, read_file, read_frame, wire, write_frame, ACK, IO_TIMEOUT};
use anyhow::{anyhow, ensure, Context, Result};
use clap::{Args, Subcommand};
use ring::signature::{Ed25519KeyPair, KeyPair};
use sha2::{Digest, Sha256};
use std::{
    collections::BTreeMap,
    fs::{self, File},
    io::{self, Read, Write},
    net::SocketAddr,
    path::{Path, PathBuf},
    time::{Duration, Instant},
};

#[derive(Args)]
pub struct Connection {
    #[arg(long)]
    pub address: SocketAddr,
    #[arg(long)]
    pub release: PathBuf,
    #[arg(long)]
    pub signature: PathBuf,
    #[arg(long)]
    pub release_key: PathBuf,
    #[arg(long)]
    pub vcek: PathBuf,
    /// Report timing fields on stderr without logging arguments or results.
    #[arg(long)]
    pub timings: bool,
}

#[derive(Args)]
pub struct JobOptions {
    #[command(flatten)]
    connection: Connection,
    #[arg(long, default_value = "supply-enclave.toml")]
    manifest: PathBuf,
    /// Local raw 32-byte Ed25519 seed authorized by the group policy.
    #[arg(long)]
    client_key: PathBuf,
    /// Publish declared outputs to a new directory.
    #[arg(long)]
    output_dir: Option<PathBuf>,
}

#[derive(Subcommand)]
pub enum EnclaveCommand {
    /// Verify a probe guest, its release and its attested TLS endpoint.
    Doctor {
        #[command(flatten)]
        connection: Connection,
    },
    /// Resolve and explain groups without connecting to an enclave.
    Plan {
        #[arg(long, default_value = "supply-enclave.toml")]
        manifest: PathBuf,
        #[arg(long)]
        json: bool,
        /// Emit the canonical guest policy for this target.
        #[arg(long)]
        target: Option<String>,
    },
    /// Call an approved Node adapter method with JSON array arguments.
    Call {
        #[command(flatten)]
        options: JobOptions,
        target: String,
        method: String,
        #[arg(long, conflicts_with = "arguments_file")]
        arguments: Option<String>,
        /// Read the argument array from a file or pass - for stdin.
        #[arg(long)]
        arguments_file: Option<PathBuf>,
    },
    /// Run an approved command or offline application.
    Run {
        #[command(flatten)]
        options: JobOptions,
        target: String,
        #[arg(long)]
        stdin_file: Option<PathBuf>,
        #[arg(last = true)]
        argv: Vec<String>,
    },
    /// Run an ordered JSON array of same-group command steps.
    Batch {
        #[command(flatten)]
        options: JobOptions,
        steps: PathBuf,
    },
    /// Prepare a verified guest bundle on a trusted Linux builder.
    #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
    Prepare(super::prepare::Prepare),
}

impl EnclaveCommand {
    pub fn run(self) -> Result<()> {
        match self {
            Self::Doctor { connection } => {
                let policy = hex::encode(Sha256::digest(wire::PROBE_POLICY));
                let mut tls = pin_connection(&connection, &policy)?.tls;
                tls.sock.limit(IO_TIMEOUT);
                tls.write_all(wire::PROBE)?;
                tls.flush()?;
                let mut reply = vec![0; ACK.len()];
                tls.read_exact(&mut reply)?;
                ensure!(reply == ACK, "unexpected enclave protocol response");
                println!("Verified AMD SEV-SNP release and its TLS endpoint");
            }
            Self::Plan {
                manifest,
                json,
                target,
            } => {
                let groups = policy::load(&manifest)?;
                if let Some(target) = target {
                    let group = policy::for_target(&groups, &target)?;
                    io::stdout().write_all(&group.bytes()?)?;
                } else if json {
                    println!(
                        "{}",
                        serde_json::to_string_pretty(
                            &groups
                                .iter()
                                .map(|group| Ok(
                                    serde_json::json!({"digest": group.digest()?, "policy": group})
                                ))
                                .collect::<Result<Vec<_>>>()?
                        )?
                    );
                } else {
                    for group in groups {
                        let targets = group.targets.keys().map(String::as_str).collect::<Vec<_>>();
                        println!(
                            "{} / {}  {}  {}",
                            group.project,
                            group.group,
                            group.digest()?,
                            targets.join(", ")
                        );
                    }
                }
            }
            Self::Call {
                options,
                target,
                method,
                arguments,
                arguments_file,
            } => {
                let arguments = if let Some(path) = arguments_file {
                    read_payload(&path)?
                } else {
                    arguments.unwrap_or_else(|| "[]".into()).into_bytes()
                };
                ensure!(
                    arguments.len() <= policy::MAX_FILE,
                    "arguments exceed size limit"
                );
                invoke(
                    options,
                    vec![wire::Step::Call {
                        target,
                        method,
                        arguments: serde_json::from_slice(&arguments)?,
                    }],
                    true,
                )?;
            }
            Self::Run {
                options,
                target,
                stdin_file,
                argv,
            } => {
                let stdin = stdin_file
                    .map(|path| read_payload(&path))
                    .transpose()?
                    .unwrap_or_default();
                invoke(
                    options,
                    vec![wire::Step::Run {
                        target,
                        argv,
                        stdin: wire::encode(&stdin),
                    }],
                    false,
                )?;
            }
            Self::Batch { options, steps } => {
                let steps: Vec<BatchStep> =
                    serde_json::from_slice(&read_file(&steps, policy::MAX_FILE)?)?;
                let steps = steps
                    .into_iter()
                    .map(|step| wire::Step::Run {
                        target: step.target,
                        argv: step.argv,
                        stdin: String::new(),
                    })
                    .collect();
                invoke(options, steps, false)?;
            }
            #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
            Self::Prepare(options) => options.run()?,
        }
        Ok(())
    }
}

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct BatchStep {
    target: String,
    #[serde(default)]
    argv: Vec<String>,
}

fn read_payload(path: &Path) -> Result<Vec<u8>> {
    if path == Path::new("-") {
        let mut bytes = Vec::new();
        io::stdin()
            .lock()
            .take(policy::MAX_FILE as u64 + 1)
            .read_to_end(&mut bytes)?;
        ensure!(bytes.len() <= policy::MAX_FILE, "stdin exceeds size limit");
        Ok(bytes)
    } else {
        read_file(path, policy::MAX_FILE)
    }
}

fn invoke(options: JobOptions, steps: Vec<wire::Step>, call: bool) -> Result<()> {
    let groups = policy::load(&options.manifest)?;
    let first = steps.first().context("empty enclave batch")?;
    let group = policy::for_target(&groups, first.target())?;
    let permissions = &group.permissions;
    ensure!(
        permissions.outputs.is_empty() || options.output_dir.is_some(),
        "declared outputs require --output-dir"
    );
    if let Some(output) = &options.output_dir {
        let parent = parent_directory(output);
        ensure!(
            parent.metadata()?.is_dir(),
            "output parent is not a directory"
        );
        ensure!(
            matches!(output.symlink_metadata(), Err(error) if error.kind() == io::ErrorKind::NotFound),
            "output directory already exists"
        );
    }
    let key = Ed25519KeyPair::from_seed_unchecked(&read_file(&options.client_key, 32)?)
        .map_err(|_| anyhow!("invalid client signing key"))?;
    ensure!(
        hex::encode(key.public_key().as_ref()) == group.client_public_key,
        "client key is unauthorized for this group"
    );
    let mut id = [0; 16];
    getrandom::fill(&mut id).map_err(|error| anyhow!("cannot generate request ID: {error}"))?;
    let mut request = wire::Request {
        release: "0".repeat(64),
        release_descriptor: String::new(),
        release_signature: String::new(),
        request_id: hex::encode(id),
        expires_at_ms: 0,
        inputs: inputs(&options.manifest, &permissions.inputs)?,
        steps,
    };
    wire::validate_request(&request, group)?;
    let session = pin_connection(&options.connection, &group.digest()?)?;
    ensure!(
        hex::encode(&session.release_key) == group.release_public_key,
        "release signing key differs from the attested group policy"
    );
    let mut tls = session.tls;
    request.release = session.release_sha256;
    request.release_descriptor = wire::encode(&session.release_bytes);
    request.release_signature = wire::encode(&session.signature);
    request.expires_at_ms = wire::now_ms()? + permissions.limits.timeout_ms + 5_000;
    let bytes = serde_json::to_vec(&request)?;
    ensure!(
        bytes.len() <= policy::MAX_WIRE,
        "request exceeds wire limit"
    );
    let signature = key.sign(&wire::auth_message(&session.binding, &bytes));
    tls.sock.limit(Duration::from_millis(
        permissions.limits.timeout_ms + 10_000,
    ));
    let submitted = Instant::now();
    let reply = (|| -> Result<Vec<u8>> {
        tls.write_all(wire::JOB)?;
        tls.write_all(signature.as_ref())?;
        write_frame(&mut tls, &bytes, policy::MAX_WIRE)?;
        tls.flush()?;
        let sent = Instant::now();
        let bytes = read_frame(&mut tls, policy::MAX_WIRE)?;
        if options.connection.timings {
            eprintln!(
                "{}",
                serde_json::json!({
                    "send_ms": sent.duration_since(submitted).as_millis(),
                    "execute_and_receive_ms": sent.elapsed().as_millis()
                })
            );
        }
        Ok(bytes)
    })()
    .context("transport failed after submission; job outcome is unknown")?;
    let response: wire::Response =
        serde_json::from_slice(&reply).context("invalid enclave response")?;
    ensure!(
        response.request_id == request.request_id,
        "enclave response identifier mismatch"
    );
    match response.outcome {
        wire::Outcome::Success { steps, outputs } => {
            ensure!(
                steps.len() == request.steps.len(),
                "enclave response step count mismatch"
            );
            let outputs = wire::decode_files(&outputs, &permissions.outputs, true)?;
            let captured = validate_capture(steps, permissions.limits.output_bytes, call)?;
            if let Some(path) = options.output_dir {
                publish(&path, outputs)?;
            }
            display(captured)?;
        }
        wire::Outcome::Exit { code, steps } => {
            ensure!(
                (1..=255).contains(&code) && (1..=request.steps.len()).contains(&steps.len()),
                "invalid enclave exit result"
            );
            display(validate_capture(
                steps,
                permissions.limits.output_bytes,
                false,
            )?)?;
            std::process::exit(code);
        }
        wire::Outcome::Rejected => anyhow::bail!("enclave rejected the invocation"),
        wire::Outcome::TimedOut => anyhow::bail!("enclave invocation timed out"),
        wire::Outcome::SandboxFailure => anyhow::bail!("enclave sandbox failed closed"),
        wire::Outcome::OutputLimit => anyhow::bail!("enclave invocation exceeded output limits"),
    }
    Ok(())
}

type Capture = Vec<(Vec<u8>, Vec<u8>)>;

fn validate_capture(steps: Vec<wire::Completed>, cap: usize, call: bool) -> Result<Capture> {
    let mut remaining = cap;
    let mut validated = Vec::with_capacity(steps.len());
    for output in steps {
        let stdout = wire::decode(&output.stdout, remaining)?;
        remaining -= stdout.len();
        let stderr = wire::decode(&output.stderr, remaining)?;
        remaining -= stderr.len();
        if call {
            let _: serde_json::Value =
                serde_json::from_slice(&stdout).context("adapter returned invalid JSON")?;
        }
        validated.push((stdout, stderr));
    }
    Ok(validated)
}

fn display(captured: Capture) -> Result<()> {
    for (stdout, stderr) in captured {
        io::stdout().write_all(&stdout)?;
        io::stderr().write_all(&stderr)?;
    }
    Ok(())
}

fn inputs(manifest: &Path, declared: &[String]) -> Result<BTreeMap<String, String>> {
    let root = manifest
        .parent()
        .filter(|path| !path.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    let mut remaining = policy::MAX_TOTAL;
    let mut result = BTreeMap::new();
    for name in declared {
        let bytes = read_relative(root, name, remaining.min(policy::MAX_FILE))?;
        remaining -= bytes.len();
        result.insert(name.clone(), wire::encode(&bytes));
    }
    Ok(result)
}

pub(crate) fn read_relative(root: &Path, path: &str, maximum: usize) -> Result<Vec<u8>> {
    ensure!(policy::file_path(path), "invalid enclosed file path");
    #[cfg(unix)]
    {
        use std::{
            ffi::CString,
            os::{
                fd::{AsRawFd, FromRawFd},
                unix::fs::OpenOptionsExt,
            },
        };
        let mut current = fs::OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW)
            .open(root)?;
        let mut segments = path.split('/').peekable();
        while let Some(segment) = segments.next() {
            let directory = if segments.peek().is_some() {
                libc::O_DIRECTORY
            } else {
                0
            };
            let segment = CString::new(segment)?;
            // A successful openat call returns a new owned descriptor beneath the opened parent.
            let fd = unsafe {
                libc::openat(
                    current.as_raw_fd(),
                    segment.as_ptr(),
                    libc::O_RDONLY
                        | libc::O_CLOEXEC
                        | libc::O_NOFOLLOW
                        | libc::O_NONBLOCK
                        | directory,
                )
            };
            if fd < 0 {
                return Err(io::Error::last_os_error()).context("cannot open declared file");
            }
            current = unsafe { File::from_raw_fd(fd) };
        }
        ensure!(
            current.metadata()?.is_file(),
            "declared path must be a regular file"
        );
        let mut bytes = Vec::new();
        current.take(maximum as u64 + 1).read_to_end(&mut bytes)?;
        ensure!(bytes.len() <= maximum, "declared file exceeds size limit");
        Ok(bytes)
    }
    #[cfg(not(unix))]
    {
        let _ = (root, maximum);
        anyhow::bail!("declared file access requires a Unix client, including WSL2")
    }
}

fn parent_directory(output: &Path) -> &Path {
    output
        .parent()
        .filter(|path| !path.as_os_str().is_empty())
        .unwrap_or(Path::new("."))
}

fn publish(output: &Path, files: BTreeMap<String, Vec<u8>>) -> Result<()> {
    let temporary = tempfile::tempdir_in(parent_directory(output))?;
    for (name, bytes) in files {
        let path = temporary.path().join(name);
        fs::create_dir_all(path.parent().context("output file has no parent")?)?;
        fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(path)?
            .write_all(&bytes)?;
    }
    rename_directory(temporary.path(), output)?;
    Ok(())
}

#[cfg(target_os = "linux")]
pub(crate) fn rename_directory(source: &Path, target: &Path) -> Result<()> {
    use std::{ffi::CString, os::unix::ffi::OsStrExt};
    let source = CString::new(source.as_os_str().as_bytes())?;
    let target = CString::new(target.as_os_str().as_bytes())?;
    // RENAME_NOREPLACE makes concurrent publication and preexisting files fail atomically.
    let status = unsafe {
        libc::renameat2(
            libc::AT_FDCWD,
            source.as_ptr(),
            libc::AT_FDCWD,
            target.as_ptr(),
            libc::RENAME_NOREPLACE,
        )
    };
    ensure!(
        status == 0,
        "cannot publish enclave outputs: {}",
        io::Error::last_os_error()
    );
    Ok(())
}

#[cfg(target_os = "macos")]
pub(crate) fn rename_directory(source: &Path, target: &Path) -> Result<()> {
    use std::{ffi::CString, os::unix::ffi::OsStrExt};
    let source = CString::new(source.as_os_str().as_bytes())?;
    let target = CString::new(target.as_os_str().as_bytes())?;
    let status = unsafe { libc::renamex_np(source.as_ptr(), target.as_ptr(), libc::RENAME_EXCL) };
    ensure!(
        status == 0,
        "cannot publish enclave outputs: {}",
        io::Error::last_os_error()
    );
    Ok(())
}

#[cfg(not(any(target_os = "linux", target_os = "macos")))]
pub(crate) fn rename_directory(_source: &Path, _target: &Path) -> Result<()> {
    anyhow::bail!("atomic enclave output publication requires Linux or macOS")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn output_is_published_atomically_and_never_replaces_an_existing_directory() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let output = temp.path().join("output");
        publish(
            &output,
            BTreeMap::from([("inner/a.txt".into(), b"test".to_vec())]),
        )?;
        assert_eq!(fs::read(output.join("inner/a.txt"))?, b"test");
        assert!(publish(&output, BTreeMap::new()).is_err());
        assert_eq!(fs::read(output.join("inner/a.txt"))?, b"test");
        Ok(())
    }

    #[cfg(unix)]
    #[test]
    fn file_staging_refuses_symlinks_and_special_files() -> Result<()> {
        let temp = tempfile::tempdir()?;
        fs::write(temp.path().join("ok"), b"hello")?;
        std::os::unix::fs::symlink("ok", temp.path().join("alias"))?;
        assert_eq!(read_relative(temp.path(), "ok", 5)?, b"hello");
        assert!(read_relative(temp.path(), "ok", 4).is_err());
        assert!(read_relative(temp.path(), "alias", 5).is_err());
        assert!(read_relative(temp.path(), "../ok", 5).is_err());
        Ok(())
    }
}
