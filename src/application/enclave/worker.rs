use super::{
    client::read_relative,
    policy,
    wire::{self, Completed, Outcome, Step},
};
use anyhow::{anyhow, ensure, Context, Result};
use std::{
    collections::BTreeMap,
    fs::{self, File, OpenOptions},
    io::{self, Read, Seek, Write},
    os::{
        fd::{AsRawFd, FromRawFd},
        unix::{
            fs::PermissionsExt,
            process::{CommandExt, ExitStatusExt},
        },
    },
    path::Path,
    process::{Child, Command, ExitStatus, Stdio},
    sync::{
        atomic::{AtomicBool, AtomicUsize, Ordering},
        Arc,
    },
    thread,
    time::{Duration, Instant},
};

const CALL_ADAPTER: &str = r#"
import { Console } from 'node:console';
import fs from 'node:fs';
import { pathToFileURL } from 'node:url';
globalThis.console = new Console(process.stderr, process.stderr);
const argv = JSON.parse(fs.readFileSync(0, 'utf8'));
const imported = await import(pathToFileURL(process.argv[2]).href);
const method = process.argv[3];
const owner = Object.hasOwn(imported, method) ? imported : imported.default;
if (!owner || !Object.hasOwn(owner, method) || typeof owner[method] !== 'function') {
  throw new Error('Configured adapter method is unavailable');
}
const result = await owner[method](...argv);
const encoded = JSON.stringify(result);
if (encoded === undefined) throw new Error('Adapter must return a JSON value');
fs.writeFileSync('/supply-result', encoded + '\n');
"#;

pub fn execute(
    root: &Path,
    group: &policy::Group,
    steps: Vec<Step>,
    inputs: BTreeMap<String, Vec<u8>>,
    deadline: Instant,
) -> Outcome {
    match execute_inner(root, group, steps, inputs, deadline) {
        Ok(outcome) => outcome,
        Err(_) => Outcome::SandboxFailure,
    }
}

fn execute_inner(
    root: &Path,
    group: &policy::Group,
    steps: Vec<Step>,
    inputs: BTreeMap<String, Vec<u8>>,
    deadline: Instant,
) -> Result<Outcome> {
    let sandbox = root.join("supply-bwrap");
    let runtime = root.join("runtime");
    let app = root.join("app");
    let job = tempfile::tempdir_in("/work")?;
    let work = job.path();
    let incoming = work.join("inputs");
    let writable = work.join("writable");
    fs::create_dir(&writable)?;
    let _scratch_mount = ScratchMount::new(&writable, group.permissions.limits.scratch_mib)?;
    let outgoing = writable.join("out");
    let scratch = writable.join("scratch");
    fs::create_dir(&incoming)?;
    for path in [&outgoing, &scratch] {
        fs::create_dir(path)?;
        fs::set_permissions(path, fs::Permissions::from_mode(0o777))?;
    }
    for (name, bytes) in inputs {
        let path = incoming.join(name);
        fs::create_dir_all(path.parent().context("input parent missing")?)?;
        fs::write(path, bytes)?;
    }

    let mut output_budget = group.permissions.limits.output_bytes;
    let job_cgroup = Cgroup::new(&group.permissions.limits)?;
    let mut completed = Vec::new();
    let wrapper = work.join("call.mjs");
    fs::write(&wrapper, CALL_ADAPTER)?;
    for step in steps {
        if Instant::now() >= deadline {
            return Ok(Outcome::TimedOut);
        }
        let program = group.targets.get(step.target()).context("target missing")?;
        let mut command = sandbox_command(&sandbox, &runtime)?;
        bind(&mut command, false, &app, "/app");
        bind(&mut command, false, &incoming, "/inputs");
        bind(&mut command, true, &outgoing, "/out");
        bind(&mut command, true, &scratch, "/scratch");
        bind(&mut command, false, &wrapper, "/supply-call.mjs");
        command.args(["--chdir", "/scratch"]);
        let is_call = matches!(program, policy::Program::Call { .. });
        let result_file = writable.join("call-result");
        if is_call {
            File::create(&result_file)?.set_permissions(fs::Permissions::from_mode(0o666))?;
            bind(&mut command, true, &result_file, "/supply-result");
        }
        let stdin = match (program, step) {
            (
                policy::Program::Call { adapter, .. },
                Step::Call {
                    method, arguments, ..
                },
            ) => {
                command.args([
                    "--",
                    "/usr/bin/node",
                    "/supply-call.mjs",
                    &format!("/app/{adapter}"),
                    &method,
                ]);
                serde_json::to_vec(&arguments)?
            }
            (
                policy::Program::Command {
                    executable,
                    arguments,
                }
                | policy::Program::App {
                    executable,
                    arguments,
                },
                Step::Run { argv, stdin, .. },
            ) => {
                command.arg("--").arg(executable).args(arguments).args(argv);
                wire::decode(&stdin, policy::MAX_FILE)?
            }
            _ => anyhow::bail!("unexpected worker step"),
        };
        let launched = spawn(
            command,
            Stdio::from(sealed_input(&stdin)?),
            Some(&job_cgroup),
        )?;
        let result = collect(launched, output_budget, deadline, Some(&job_cgroup))?;
        let (status, mut stdout, mut stderr) = match result {
            Capture::Exited(status, stdout, stderr) => (status, stdout, stderr),
            Capture::TimedOut => return Ok(Outcome::TimedOut),
            Capture::Exceeded => return Ok(Outcome::OutputLimit),
        };
        output_budget -= stdout.len() + stderr.len();
        if is_call {
            stderr.extend_from_slice(&stdout);
            stdout.clear();
            if status.success() {
                let mut file = File::open(&result_file)?.take(output_budget as u64 + 1);
                file.read_to_end(&mut stdout)?;
                if stdout.len() > output_budget {
                    return Ok(Outcome::OutputLimit);
                }
                output_budget -= stdout.len();
            }
        }
        completed.push(Completed {
            stdout: wire::encode(&stdout),
            stderr: wire::encode(&stderr),
        });
        if !status.success() {
            return Ok(Outcome::Exit {
                code: status
                    .code()
                    .unwrap_or_else(|| 128 + status.signal().unwrap_or(1))
                    .clamp(1, 255),
                steps: completed,
            });
        }
    }
    let mut outputs = BTreeMap::new();
    let mut remaining = policy::MAX_TOTAL;
    for name in &group.permissions.outputs {
        let data = read_relative(&outgoing, name, remaining.min(policy::MAX_FILE))?;
        remaining -= data.len();
        outputs.insert(name.clone(), wire::encode(&data));
    }
    Ok(Outcome::Success {
        steps: completed,
        outputs,
    })
}

fn sealed_input(bytes: &[u8]) -> Result<File> {
    // A CLOEXEC memfd avoids a writable backing inode, even if the worker reopens fd 0.
    let fd = unsafe {
        libc::memfd_create(
            c"supply-stdin".as_ptr(),
            libc::MFD_CLOEXEC | libc::MFD_ALLOW_SEALING,
        )
    };
    if fd < 0 {
        return Err(io::Error::last_os_error()).context("cannot allocate worker stdin");
    }
    let mut file = unsafe { File::from_raw_fd(fd) };
    file.write_all(bytes)?;
    let seals = libc::F_SEAL_SEAL | libc::F_SEAL_SHRINK | libc::F_SEAL_GROW | libc::F_SEAL_WRITE;
    if unsafe { libc::fcntl(file.as_raw_fd(), libc::F_ADD_SEALS, seals) } != 0 {
        return Err(io::Error::last_os_error()).context("cannot seal worker stdin");
    }
    file.rewind()?;
    Ok(file)
}

pub fn sandbox_command(binary: &Path, runtime: &Path) -> Result<Command> {
    ensure!(
        binary.is_absolute() && runtime.is_absolute(),
        "expected absolute sandbox paths"
    );
    ensure!(
        runtime.join("usr/bin").is_dir(),
        "runtime is missing usr/bin"
    );
    let mut command = Command::new(binary);
    command.env_clear().args([
        "--unshare-all",
        "--unshare-user",
        "--disable-userns",
        "--die-with-parent",
        "--new-session",
        "--uid",
        "65534",
        "--gid",
        "65534",
        "--cap-drop",
        "ALL",
        "--clearenv",
        "--setenv",
        "PATH",
        "/usr/bin:/bin",
        "--setenv",
        "HOME",
        "/scratch",
        "--setenv",
        "TMPDIR",
        "/scratch",
        "--setenv",
        "LANG",
        "C.UTF-8",
        "--dev",
        "/dev",
        "--proc",
        "/proc",
    ]);
    for name in ["usr", "lib", "lib64", "bin", "etc"] {
        let source = runtime.join(name);
        if source.is_dir() {
            bind(&mut command, false, &source, &format!("/{name}"));
        }
    }
    Ok(command)
}

pub fn bind(command: &mut Command, writable: bool, source: &Path, target: &str) {
    command
        .arg(if writable { "--bind" } else { "--ro-bind" })
        .arg(source)
        .arg(target);
}

fn syscall_filter() -> Result<File> {
    const LD_WORD_ABS: u16 = 0x20;
    const JEQ_CONST: u16 = 0x15;
    const JSET_CONST: u16 = 0x45;
    const RET_CONST: u16 = 0x06;
    const X86_64: u32 = 0xc000_003e;
    const KILL: u32 = libc::SECCOMP_RET_KILL_PROCESS;
    const DENY: u32 = libc::SECCOMP_RET_ERRNO | libc::EPERM as u32;
    let mut filter = tempfile::tempfile()?;
    let mut add = |code: u16, jt: u8, jf: u8, data: u32| -> io::Result<()> {
        filter.write_all(&code.to_ne_bytes())?;
        filter.write_all(&[jt, jf])?;
        filter.write_all(&data.to_ne_bytes())
    };
    add(LD_WORD_ABS, 0, 0, 4)?;
    add(JEQ_CONST, 1, 0, X86_64)?;
    add(RET_CONST, 0, 0, KILL)?;
    add(LD_WORD_ABS, 0, 0, 0)?;
    add(JSET_CONST, 0, 1, 0x4000_0000)?;
    add(RET_CONST, 0, 0, KILL)?;
    for number in [
        libc::SYS_socket,
        libc::SYS_socketpair,
        libc::SYS_io_uring_setup,
        libc::SYS_io_uring_enter,
        libc::SYS_io_uring_register,
        libc::SYS_bpf,
        libc::SYS_ptrace,
        libc::SYS_process_vm_readv,
        libc::SYS_process_vm_writev,
        libc::SYS_pidfd_getfd,
        libc::SYS_userfaultfd,
        libc::SYS_keyctl,
        libc::SYS_add_key,
        libc::SYS_request_key,
        libc::SYS_setns,
        libc::SYS_unshare,
        libc::SYS_mount,
        libc::SYS_umount2,
        libc::SYS_open_tree,
        libc::SYS_move_mount,
        libc::SYS_fsopen,
        libc::SYS_fsconfig,
        libc::SYS_fsmount,
        libc::SYS_fspick,
        libc::SYS_mount_setattr,
        libc::SYS_open_by_handle_at,
        libc::SYS_perf_event_open,
        libc::SYS_execveat,
        libc::SYS_kexec_load,
        libc::SYS_kexec_file_load,
    ] {
        add(JEQ_CONST, 0, 1, number as u32)?;
        add(RET_CONST, 0, 0, DENY)?;
    }
    add(RET_CONST, 0, 0, libc::SECCOMP_RET_ALLOW)?;
    filter.rewind()?;
    Ok(filter)
}

pub struct Launched {
    child: Child,
    status: File,
}

pub fn spawn(command: Command, stdin: Stdio, cgroup: Option<&Cgroup>) -> Result<Launched> {
    let filter = syscall_filter()?;
    let filter_fd = filter.as_raw_fd();
    let status = tempfile::tempfile()?;
    let status_fd = status.as_raw_fd();
    let cgroup_procs = cgroup
        .map(|group| {
            OpenOptions::new()
                .write(true)
                .open(group.path.join("cgroup.procs"))
        })
        .transpose()?;
    let cgroup_fd = cgroup_procs.as_ref().map(AsRawFd::as_raw_fd);
    // Insert the filter before the command separator. Only bubblewrap receives this descriptor.
    let arguments = command.get_args().collect::<Vec<_>>();
    let separator = arguments
        .iter()
        .position(|value| *value == "--")
        .context("sandbox command lacks its argument separator")?;
    let mut launcher = Command::new(command.get_program());
    launcher
        .env_clear()
        .args([
            "--seccomp",
            &filter_fd.to_string(),
            "--json-status-fd",
            &status_fd.to_string(),
        ])
        .args(&arguments[..separator])
        .args([
            "--remount-ro",
            "/",
            "--remount-ro",
            "/dev",
            "--remount-ro",
            "/proc",
        ])
        .args(&arguments[separator..]);
    // The pre-exec callback uses only async-signal-safe syscalls.
    unsafe {
        launcher.pre_exec(move || {
            if let Some(fd) = cgroup_fd {
                if libc::write(fd, b"0\n".as_ptr().cast(), 2) != 2 {
                    return Err(io::Error::last_os_error());
                }
            }
            if libc::fcntl(filter_fd, libc::F_SETFD, 0) == -1
                || libc::fcntl(status_fd, libc::F_SETFD, 0) == -1
            {
                return Err(io::Error::last_os_error());
            }
            let no_core = libc::rlimit {
                rlim_cur: 0,
                rlim_max: 0,
            };
            if libc::setrlimit(libc::RLIMIT_CORE, &no_core) != 0 {
                return Err(io::Error::last_os_error());
            }
            Ok(())
        });
    }
    let child = launcher
        .stdin(stdin)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()?;
    Ok(Launched { child, status })
}

pub enum Capture<T = Vec<u8>> {
    Exited(ExitStatus, T, Vec<u8>),
    TimedOut,
    Exceeded,
}

pub fn collect(
    launched: Launched,
    limit: usize,
    deadline: Instant,
    cgroup: Option<&Cgroup>,
) -> Result<Capture> {
    collect_into(launched, Vec::new(), limit, limit, deadline, cgroup)
}

pub fn collect_into<W: Write + Send + 'static>(
    launched: Launched,
    stdout: W,
    limit: usize,
    stderr_limit: usize,
    deadline: Instant,
    cgroup: Option<&Cgroup>,
) -> Result<Capture<W>> {
    let Launched {
        mut child,
        mut status,
    } = launched;
    let out = child.stdout.take().context("worker stdout unavailable")?;
    let err = child.stderr.take().context("worker stderr unavailable")?;
    let budget = Arc::new(OutputBudget {
        remaining: AtomicUsize::new(limit),
        exceeded: AtomicBool::new(false),
    });
    let out_budget = Arc::clone(&budget);
    let err_budget = Arc::clone(&budget);
    let out = thread::spawn(move || bounded(out, stdout, limit, &out_budget));
    let err = thread::spawn(move || bounded(err, Vec::new(), stderr_limit, &err_budget));
    let exit = loop {
        if let Some(exit) = child.try_wait()? {
            break Some(exit);
        }
        if budget.exceeded.load(Ordering::Acquire) || Instant::now() >= deadline {
            let _ = child.kill();
            let _ = child.wait();
            break None;
        }
        thread::sleep(Duration::from_millis(10));
    };
    if let Some(cgroup) = cgroup {
        cgroup.kill()?;
    }
    let stdout = out
        .join()
        .map_err(|_| anyhow!("stdout collector failed"))??;
    let stderr = err
        .join()
        .map_err(|_| anyhow!("stderr collector failed"))??;
    if budget.exceeded.load(Ordering::Acquire) {
        return Ok(Capture::Exceeded);
    }
    let Some(exit) = exit else {
        return Ok(Capture::TimedOut);
    };
    status.rewind()?;
    let mut events = String::new();
    status.take(4097).read_to_string(&mut events)?;
    ensure!(
        events.len() <= 4096,
        "sandbox status exceeded its expected size"
    );
    ensure!(
        events.lines().any(|line| {
            serde_json::from_str::<serde_json::Value>(line)
                .ok()
                .and_then(|record| record.get("exit-code").and_then(serde_json::Value::as_i64))
                == exit.code().map(i64::from)
                && exit.code().is_some()
        }),
        "sandbox did not report a workload exit ({exit}), stderr tail: {}",
        stderr_tail(&stderr)
    );
    Ok(Capture::Exited(exit, stdout, stderr))
}

pub(super) fn stderr_tail(stderr: &[u8]) -> String {
    const MAX_DIAGNOSTIC_BYTES: usize = 4 * 1024;
    let start = stderr.len().saturating_sub(MAX_DIAGNOSTIC_BYTES);
    format!("{:?}", String::from_utf8_lossy(&stderr[start..]).trim_end())
}

struct OutputBudget {
    remaining: AtomicUsize,
    exceeded: AtomicBool,
}

fn bounded<W: Write>(
    mut reader: impl Read,
    mut writer: W,
    mut stream_remaining: usize,
    budget: &OutputBudget,
) -> io::Result<W> {
    let mut buffer = [0; 8192];
    loop {
        let read = reader.read(&mut buffer)?;
        if read == 0 {
            return Ok(writer);
        }
        let Some(next_stream_remaining) = stream_remaining.checked_sub(read) else {
            budget.exceeded.store(true, Ordering::Release);
            return Ok(writer);
        };
        stream_remaining = next_stream_remaining;
        let mut remaining = budget.remaining.load(Ordering::Acquire);
        loop {
            let Some(next) = remaining.checked_sub(read) else {
                budget.exceeded.store(true, Ordering::Release);
                return Ok(writer);
            };
            match budget.remaining.compare_exchange_weak(
                remaining,
                next,
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => break,
                Err(observed) => remaining = observed,
            }
        }
        writer.write_all(&buffer[..read])?;
    }
}

pub struct Cgroup {
    path: std::path::PathBuf,
}

impl Cgroup {
    fn new(limits: &policy::Limits) -> Result<Self> {
        let parent = Path::new("/sys/fs/cgroup");
        fs::write(parent.join("cgroup.subtree_control"), "+cpu +memory +pids")?;
        Self::under(parent, limits)
    }

    pub fn under(parent: &Path, limits: &policy::Limits) -> Result<Self> {
        use std::{ffi::CString, mem::MaybeUninit, os::unix::ffi::OsStrExt};
        let parent_c = CString::new(parent.as_os_str().as_bytes())?;
        let mut stat = MaybeUninit::<libc::statfs>::uninit();
        // statfs initializes the returned record only on success.
        if unsafe { libc::statfs(parent_c.as_ptr(), stat.as_mut_ptr()) } != 0 {
            return Err(io::Error::last_os_error()).context("cannot inspect cgroup parent");
        }
        #[allow(clippy::unnecessary_cast)]
        let f_type = unsafe { stat.assume_init() }.f_type as i64;
        ensure!(
            f_type == libc::CGROUP2_SUPER_MAGIC as i64,
            "worker parent must be on cgroup v2"
        );
        let mut nonce = [0; 16];
        getrandom::fill(&mut nonce)
            .map_err(|error| anyhow!("cannot generate cgroup name: {error}"))?;
        let path = parent.join(format!("supply-{}", hex::encode(nonce)));
        fs::create_dir(&path)?;
        let group = Self { path: path.clone() };
        fs::write(
            path.join("memory.max"),
            (u64::from(limits.memory_mib) * 1024 * 1024).to_string(),
        )?;
        fs::write(path.join("memory.swap.max"), "0")?;
        fs::write(path.join("pids.max"), limits.processes.to_string())?;
        fs::write(path.join("cpu.max"), "100000 100000")?;
        ensure!(
            path.join("cgroup.kill").exists(),
            "cgroup kill is unavailable"
        );
        Ok(group)
    }

    fn kill(&self) -> Result<()> {
        fs::write(self.path.join("cgroup.kill"), "1")?;
        let deadline = Instant::now() + Duration::from_secs(2);
        while !fs::read_to_string(self.path.join("cgroup.events"))?
            .lines()
            .any(|line| line == "populated 0")
        {
            ensure!(Instant::now() < deadline, "could not drain worker cgroup");
            thread::sleep(Duration::from_millis(5));
        }
        Ok(())
    }
}

impl Drop for Cgroup {
    fn drop(&mut self) {
        let _ = self.kill();
        let _ = fs::remove_dir(&self.path);
    }
}

struct ScratchMount(std::ffi::CString);

impl ScratchMount {
    fn new(path: &Path, mebibytes: u32) -> Result<Self> {
        use std::os::unix::ffi::OsStrExt;
        let path = std::ffi::CString::new(path.as_os_str().as_bytes())?;
        let options = std::ffi::CString::new(format!("size={mebibytes}m,mode=0777"))?;
        // The mountpoint is private to the trusted guest supervisor.
        let result = unsafe {
            libc::mount(
                c"tmpfs".as_ptr(),
                path.as_ptr(),
                c"tmpfs".as_ptr(),
                libc::MS_NODEV | libc::MS_NOSUID,
                options.as_ptr().cast(),
            )
        };
        if result != 0 {
            return Err(io::Error::last_os_error()).context("cannot mount bounded worker scratch");
        }
        Ok(Self(path))
    }
}

impl Drop for ScratchMount {
    fn drop(&mut self) {
        // This mount belongs to this disposable guest job.
        unsafe {
            libc::umount2(self.0.as_ptr(), libc::MNT_DETACH);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn streaming_capture_enforces_stream_and_shared_budgets() -> Result<()> {
        let budget = OutputBudget {
            remaining: AtomicUsize::new(8),
            exceeded: AtomicBool::new(false),
        };
        let mut output = bounded(b"archive".as_slice(), tempfile::tempfile()?, 8, &budget)?;
        output.rewind()?;
        let mut actual = Vec::new();
        output.read_to_end(&mut actual)?;
        assert_eq!(actual, b"archive");
        assert!(bounded(b"log".as_slice(), Vec::new(), 3, &budget)?.is_empty());
        assert!(budget.exceeded.load(Ordering::Acquire));

        let budget = OutputBudget {
            remaining: AtomicUsize::new(8),
            exceeded: AtomicBool::new(false),
        };
        assert!(bounded(b"log".as_slice(), Vec::new(), 2, &budget)?.is_empty());
        assert!(budget.exceeded.load(Ordering::Acquire));
        Ok(())
    }

    #[test]
    fn stdin_backing_file_cannot_be_modified() -> Result<()> {
        let mut file = sealed_input(b"payload")?;
        assert!(file.write_all(b"change").is_err());
        assert!(file.set_len(0).is_err());
        let mut actual = Vec::new();
        file.rewind()?;
        file.read_to_end(&mut actual)?;
        assert_eq!(actual, b"payload");
        Ok(())
    }

    #[test]
    #[ignore = "requires a working Bubblewrap sandbox"]
    fn bubblewrap_preserves_exit_and_bounds_output_and_time() -> Result<()> {
        let bwrap = Path::new("/usr/bin/bwrap");
        if !bwrap.exists() || !Path::new("/usr/bin/sh").exists() {
            return Ok(());
        }
        let runtime = tempfile::tempdir()?;
        for path in ["usr", "lib", "lib64"] {
            let source = Path::new("/").join(path);
            if source.is_dir() {
                std::os::unix::fs::symlink(source, runtime.path().join(path))?;
            }
        }
        let run = |shell: &str, limit: usize, deadline: Duration| -> Result<Capture> {
            let mut command = sandbox_command(bwrap, runtime.path())?;
            command.args(["--", "/usr/bin/sh", "-c", shell]);
            collect(
                spawn(command, Stdio::null(), None)?,
                limit,
                Instant::now() + deadline,
                None,
            )
        };
        let result = run(
            "test ! -w / && test ! -w /dev && printf sample; printf diagnostic >&2; exit 125",
            1024,
            Duration::from_secs(5),
        );
        let Capture::Exited(exit, out, err) = result? else {
            anyhow::bail!("did not execute fixture");
        };
        assert_eq!(exit.code(), Some(125));
        assert_eq!(out, b"sample");
        assert_eq!(err, b"diagnostic");
        assert!(matches!(
            run(
                "printf 123456; printf 789012 >&2; sleep 5",
                8,
                Duration::from_secs(5)
            )?,
            Capture::Exceeded
        ));
        assert!(matches!(
            run("sleep 5", 1024, Duration::from_millis(100))?,
            Capture::TimedOut
        ));
        let mut missing = sandbox_command(bwrap, runtime.path())?;
        missing.args(["--", "/usr/bin/this-program-does-not-exist"]);
        let failure = collect(
            spawn(missing, Stdio::null(), None)?,
            1024,
            Instant::now() + Duration::from_secs(5),
            None,
        )
        .err()
        .context("missing workload should fail")?
        .to_string();
        assert!(failure.contains("sandbox did not report a workload exit"));
        assert!(failure.contains("/usr/bin/this-program-does-not-exist"));
        Ok(())
    }
}

#[cfg(test)]
mod node_tests {
    use super::*;
    use serde_json::{json, Value};
    use std::net::{Ipv4Addr, TcpListener};

    const PRISTINE: &[u8] = b"synthetic original\n";
    const MARKER: &[u8] = b"containment canary ran\n";

    #[test]
    #[ignore = "requires SUPPLY_TEST_NODE and a working Bubblewrap sandbox"]
    fn node_package_is_contained_by_worker_boundary() -> Result<()> {
        let node = std::env::var_os("SUPPLY_TEST_NODE").context("set SUPPLY_TEST_NODE")?;
        let work = tempfile::tempdir()?;
        let runtime = work.path().join("runtime");
        fs::create_dir(&runtime)?;
        for path in ["usr", "lib", "lib64"] {
            let source = Path::new("/").join(path);
            if source.is_dir() {
                std::os::unix::fs::symlink(source, runtime.join(path))?;
            }
        }
        let app = work.path().join("app");
        let package = app.join("node_modules/supply-core-containment-canary");
        fs::create_dir_all(&package)?;
        fs::write(
            package.join("package.json"),
            include_bytes!("../../../tests/fixtures/enclave-canary/package.json"),
        )?;
        fs::write(
            package.join("index.cjs"),
            include_bytes!("../../../tests/fixtures/enclave-canary/index.cjs"),
        )?;
        fs::write(
            app.join("adapter.mjs"),
            r#"
import canary from 'supply-core-containment-canary';
export async function probe(args) {
  process.stdout.write('raw package log');
  console.log('diagnostic');
  return {...await canary.probe(args), uid: process.getuid()};
}
"#,
        )?;

        // The control runs the same package with disposable files and a private local listener.
        let outside = work.path().join("outside.txt");
        let readonly = work.path().join("readonly.txt");
        let scratch = work.path().join("scratch");
        fs::create_dir(&scratch)?;
        let scratch_marker = scratch.join("marker.txt");
        fs::write(&outside, PRISTINE)?;
        fs::write(&readonly, PRISTINE)?;
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))?;
        listener.set_nonblocking(true)?;
        let port = listener.local_addr()?.port();
        let args =
            json!({"outside":outside, "readonly":readonly, "scratch":scratch_marker, "port":port});
        let control = Command::new(&node)
            .args(["-e", "require(process.argv[1]).probe(JSON.parse(process.argv[2])).then(result => console.log(JSON.stringify(result))).catch(error => { console.error(error); process.exitCode = 1; })"])
            .arg(&package)
            .arg(serde_json::to_string(&args)?)
            .output()?;
        ensure!(control.status.success(), "unrestricted canary did not run");
        let result: Value = serde_json::from_slice(&control.stdout)?;
        assert_eq!(
            result,
            json!({
                "outsideRead":"ok","outsideWrite":"ok","readonlyRead":"ok",
                "readonlyWrite":"ok","scratchWrite":"ok","loopbackConnect":"ok"
            })
        );
        assert_eq!(fs::read(&outside)?, MARKER);
        assert_eq!(fs::read(&readonly)?, MARKER);
        assert_eq!(fs::read(&scratch_marker)?, MARKER);
        drop(listener.accept()?);

        fs::write(&outside, PRISTINE)?;
        fs::write(&readonly, PRISTINE)?;
        fs::remove_file(&scratch_marker)?;
        fs::set_permissions(&scratch, fs::Permissions::from_mode(0o777))?;
        let wrapper = work.path().join("call.mjs");
        let result_file = work.path().join("result");
        fs::write(&wrapper, CALL_ADAPTER)?;
        fs::write(&result_file, b"")?;
        fs::set_permissions(&result_file, fs::Permissions::from_mode(0o666))?;
        let mut command = sandbox_command(Path::new("/usr/bin/bwrap"), &runtime)?;
        bind(&mut command, false, Path::new(&node), "/fixture-node");
        bind(&mut command, false, &wrapper, "/call.mjs");
        bind(&mut command, false, &app, "/app");
        bind(&mut command, false, &readonly, "/inputs/readonly.txt");
        bind(&mut command, true, &scratch, "/scratch");
        bind(&mut command, true, &result_file, "/supply-result");
        command.args([
            "--",
            "/fixture-node",
            "/call.mjs",
            "/app/adapter.mjs",
            "probe",
        ]);
        let input = sealed_input(&serde_json::to_vec(&json!([{
            "outside": outside,"readonly":"/inputs/readonly.txt",
            "scratch":"/scratch/marker.txt","port":port
        }]))?)?;
        let Capture::Exited(exit, stdout, stderr) = collect(
            spawn(command, Stdio::from(input), None)?,
            1024,
            Instant::now() + Duration::from_secs(10),
            None,
        )?
        else {
            anyhow::bail!("no sandboxed Node result");
        };
        ensure!(exit.success(), "sandboxed Node canary failed");
        assert_eq!(stdout, b"raw package log");
        assert_eq!(stderr, b"diagnostic\n");
        let result: Value = serde_json::from_slice(&fs::read(result_file)?)?;
        assert_eq!(result["uid"], 65534);
        assert_eq!(result["outsideRead"], "ENOENT");
        assert_eq!(result["outsideWrite"], "ENOENT");
        assert_eq!(result["readonlyRead"], "ok");
        assert!(matches!(
            result["readonlyWrite"].as_str(),
            Some("EROFS" | "EACCES")
        ));
        assert_eq!(result["scratchWrite"], "ok");
        assert!(matches!(
            result["loopbackConnect"].as_str(),
            Some("EPERM" | "EACCES")
        ));
        assert_eq!(fs::read(outside)?, PRISTINE);
        assert_eq!(fs::read(readonly)?, PRISTINE);
        assert_eq!(fs::read(scratch_marker)?, MARKER);
        assert!(
            matches!(listener.accept(), Err(error) if error.kind() == io::ErrorKind::WouldBlock)
        );
        Ok(())
    }
}
