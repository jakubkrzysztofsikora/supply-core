use super::{
    client::read_relative,
    policy, read_file,
    worker::{bind, collect_into, sandbox_command, spawn, stderr_tail, Capture, Cgroup},
};
use crate::{
    adapters::{crypto::ShaHasher, npm::validate_locked_registry_source},
    ports::Hasher,
};
use anyhow::{ensure, Context, Result};
use clap::Args;
use sha2::{Digest, Sha256};
use std::{
    collections::BTreeMap,
    fs::{self, File, OpenOptions},
    io::{self, Read, Seek, Write},
    os::unix::fs::PermissionsExt,
    path::{Path, PathBuf},
    process::Stdio,
    time::{Duration, Instant},
};

const MIB: u64 = 1024 * 1024;
const MAX_RUNTIME: u64 = 384 * MIB;
const MAX_APP: u64 = 64 * MIB;
const MAX_NPM_DOWNLOAD: u64 = 256 * MIB;
const MAX_NPM_TREE: u64 = 512 * MIB;
const MAX_NPM_CACHE: u64 = 384 * MIB;
const MAX_NPM_TAR: usize = 576 * MIB as usize;
const REGISTRY: &str = "https://registry.npmjs.org/";
const INSTALLER: &str = r#"
import { spawnSync } from 'node:child_process';
import { copyFileSync, mkdirSync, readdirSync, writeFileSync } from 'node:fs';
copyFileSync('/npm-input/package.json', '/app/package.json');
copyFileSync('/npm-input/package-lock.json', '/app/package-lock.json');
writeFileSync('/scratch/npm-user', '');
writeFileSync('/scratch/npm-global', '');
const checkChild = (result, task) => {
  if (result.status === 0) return;
  if (result.error) {
    console.error(task + ' could not start: ' + result.error.message);
  } else if (result.signal) {
    console.error(task + ' terminated by ' + result.signal);
  }
  process.exit(result.status ?? 1);
};
const run = (...args) => {
  const result = spawnSync('/usr/bin/node', ['/usr/lib/npm/bin/npm-cli.js',
    '--offline', '--ignore-scripts', '--no-audit', '--no-fund',
    '--cache=/scratch/cache', '--userconfig=/scratch/npm-user', '--globalconfig=/scratch/npm-global',
    ...args
  ], {stdio: ['ignore', 2, 2]});
  checkChild(result, 'npm ' + args[0]);
};
const files = readdirSync('/archives').sort();
for (let start = 0; start < files.length; start += 16) {
  run('cache', 'add', ...files.slice(start, start + 16).map(file => '/archives/' + file));
}
run('ci');
mkdirSync('/app/node_modules', {recursive: true});
const packed = spawnSync('/usr/bin/tar', ['--hard-dereference', '-cf', '-', 'node_modules'],
  {stdio: 'inherit'});
checkChild(packed, 'tar');
"#;

#[derive(Args)]
pub struct Prepare {
    #[arg(long, default_value = "supply-enclave.toml")]
    manifest: PathBuf,
    #[arg(long)]
    target: String,
    /// Reviewed tar containing regular files and directories for the guest runtime.
    #[arg(long)]
    runtime: PathBuf,
    /// Trusted static bubblewrap binary, also used in the guest.
    #[arg(long)]
    bubblewrap: PathBuf,
    /// Delegated cgroup v2 parent with cpu, memory and pids enabled for the npm staging job.
    #[arg(long)]
    staging_cgroup: Option<PathBuf>,
    /// Curated source tree to include in the guest.
    #[arg(long)]
    app: PathBuf,
    /// New output directory for the prepared and policy-bound bundle.
    #[arg(long)]
    output: PathBuf,
    #[arg(long)]
    timings: bool,
}

impl Prepare {
    pub fn run(self) -> Result<()> {
        let start = Instant::now();
        let groups = policy::load(&self.manifest)?;
        let group = policy::for_target(&groups, &self.target)?;
        let parent = self
            .output
            .parent()
            .filter(|path| !path.as_os_str().is_empty())
            .unwrap_or(Path::new("."));
        ensure!(
            !self.output.exists(),
            "bundle output must be a new directory"
        );
        let temp = tempfile::tempdir_in(parent)?;
        let root = temp.path().canonicalize()?;
        let runtime = root.join("runtime");
        let app = root.join("app");
        fs::create_dir(&runtime)?;
        fs::create_dir(&app)?;
        let mut archive = File::open(&self.runtime)?;
        ensure!(
            archive.metadata()?.is_file() && archive.metadata()?.len() <= MAX_RUNTIME,
            "invalid runtime tar"
        );
        let mut hash = Sha256::new();
        let mut approved_snapshot = tempfile::tempfile()?;
        {
            let mut source = Read::by_ref(&mut archive).take(MAX_RUNTIME + 1);
            let mut buffer = [0; 65536];
            loop {
                let count = source.read(&mut buffer)?;
                if count == 0 {
                    break;
                }
                hash.update(&buffer[..count]);
                approved_snapshot.write_all(&buffer[..count])?;
            }
        }
        ensure!(
            approved_snapshot.metadata()?.len() <= MAX_RUNTIME
                && hex::encode(hash.finalize()) == group.permissions.runtime_sha256,
            "runtime tar digest does not match policy"
        );
        approved_snapshot.rewind()?;
        extract_runtime(approved_snapshot, &runtime)?;
        copy_application(&self.app, &app, &group.permissions.app_files)?;
        for program in group.targets.values() {
            if let policy::Program::Call {
                adapter,
                adapter_sha256,
                ..
            } = program
            {
                let bytes = read_relative(&app, adapter, policy::MAX_FILE)?;
                ensure!(
                    hex::encode(Sha256::digest(bytes)) == *adapter_sha256,
                    "application adapter digest does not match policy"
                );
            }
        }
        let bwrap_path = self.bubblewrap.canonicalize()?;
        ensure!(
            bwrap_path.metadata()?.is_file()
                && bwrap_path.metadata()?.permissions().mode() & 0o111 != 0,
            "expected an executable Bubblewrap file"
        );
        let elf = std::process::Command::new("readelf")
            .env("LC_ALL", "C")
            .args(["-hlW"])
            .arg(&bwrap_path)
            .output()?;
        ensure!(
            elf.status.success()
                && String::from_utf8_lossy(&elf.stdout).contains("X86-64")
                && !String::from_utf8_lossy(&elf.stdout).contains("INTERP"),
            "guest bubblewrap must be a static executable"
        );
        if let Some(closure) = &group.permissions.npm {
            let staging_cgroup = self
                .staging_cgroup
                .as_deref()
                .context("npm requires --staging-cgroup")?;
            fetch_and_install(
                &root,
                &app,
                &runtime,
                &bwrap_path,
                closure,
                staging_cgroup,
                self.timings,
            )?;
        }
        fs::write(root.join("policy.json"), group.bytes()?)?;
        let bundled_bwrap = root.join("supply-bwrap");
        fs::copy(bwrap_path, &bundled_bwrap)?;
        let identity = serde_json_canonicalizer::to_vec(&serde_json::json!({
            "format": 1,
            "platform": "x86_64-linux",
            "policy_sha256": group.digest()?,
            "bubblewrap_sha256": sha256_file(&bundled_bwrap)?,
            "runner_sha256": sha256_file(&std::env::current_exe()?)?,
        }))?;
        let bundle_key = hex::encode(Sha256::digest(&identity));
        fs::write(root.join("bundle.json"), identity)?;
        super::client::rename_directory(&root, &self.output)?;
        if self.timings {
            eprintln!(
                "{}",
                serde_json::json!({"prepare_ms": start.elapsed().as_millis()})
            );
        }
        println!("{bundle_key}");
        Ok(())
    }
}

fn sha256_file(path: &Path) -> Result<String> {
    let mut hash = Sha256::new();
    io::copy(&mut File::open(path)?, &mut hash)?;
    Ok(hex::encode(hash.finalize()))
}

fn extract_runtime(archive: File, target: &Path) -> Result<()> {
    let mut total = 0_u64;
    for (index, entry) in tar::Archive::new(archive).entries()?.enumerate() {
        ensure!(index < 20_000, "runtime has too many entries");
        let mut entry = entry?;
        let name = entry.path()?;
        let name = name
            .to_str()
            .context("non-UTF-8 runtime entry")?
            .trim_end_matches('/');
        ensure!(
            policy::file_path(name)
                && matches!(
                    name.split('/').next(),
                    Some("usr" | "lib" | "lib64" | "bin" | "etc")
                ),
            "invalid runtime archive path"
        );
        let destination = target.join(name);
        if entry.header().entry_type().is_dir() {
            fs::create_dir_all(destination)?;
        } else {
            ensure!(
                entry.header().entry_type().is_file(),
                "unexpected runtime archive entry type"
            );
            total = total
                .checked_add(entry.size())
                .context("runtime size overflow")?;
            ensure!(total <= MAX_RUNTIME, "expanded runtime exceeds size limit");
            fs::create_dir_all(destination.parent().context("runtime path lacks parent")?)?;
            let mut file = OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(destination)?;
            io::copy(&mut entry, &mut file)?;
            file.set_permissions(fs::Permissions::from_mode(
                0o644 | (entry.header().mode()? & 0o111),
            ))?;
        }
    }
    Ok(())
}

fn copy_application(
    source: &Path,
    destination: &Path,
    files: &BTreeMap<String, String>,
) -> Result<()> {
    let mut total = 0_u64;
    for (name, expected) in files {
        let bytes = read_relative(
            source,
            name,
            (MAX_APP - total).min(8 * 1024 * 1024) as usize,
        )?;
        total += bytes.len() as u64;
        ensure!(
            hex::encode(Sha256::digest(&bytes)) == *expected,
            "application file digest mismatch: {name}"
        );
        let path = destination.join(name);
        fs::create_dir_all(path.parent().context("application path lacks a parent")?)?;
        let mut file = OpenOptions::new().write(true).create_new(true).open(path)?;
        file.write_all(&bytes)?;
    }
    Ok(())
}

fn lock_urls(lock: &[u8]) -> Result<BTreeMap<String, String>> {
    let lock: serde_json::Value = serde_json::from_slice(lock)?;
    ensure!(
        lock["lockfileVersion"].as_u64() == Some(3),
        "prepare requires npm lockfile version 3"
    );
    let packages = lock["packages"]
        .as_object()
        .context("npm lock is missing packages")?;
    ensure!(
        packages.len() <= 4096 && packages.contains_key(""),
        "unsupported npm lock layout"
    );
    let mut archives: BTreeMap<String, (&str, bool)> = BTreeMap::new();
    for (path, record) in packages {
        if path.is_empty() {
            ensure!(
                record.get("workspaces").is_none(),
                "npm workspaces are unsupported"
            );
            continue;
        }
        ensure!(
            path.starts_with("node_modules/")
                && policy::file_path(path)
                && record["link"].as_bool() != Some(true)
                && record["inBundle"].as_bool() != Some(true),
            "unsupported npm dependency entry"
        );
        let url = record["resolved"]
            .as_str()
            .context("npm dependency is missing its resolved URL")?;
        ensure!(
            url.starts_with(REGISTRY) && url.ends_with(".tgz"),
            "npm dependency must use the public registry"
        );
        validate_locked_registry_source(Some(url), REGISTRY, path)?;
        let integrity = record["integrity"]
            .as_str()
            .context("npm dependency is missing integrity")?;
        ShaHasher.verified_npm_reader(Box::new(io::empty()), integrity)?;
        let needed = record["optional"].as_bool() != Some(true)
            || !(excludes_platform(&record["os"], "linux")
                || excludes_platform(&record["cpu"], "x64"));
        let (previous, selected) = archives.entry(url.to_owned()).or_insert((integrity, false));
        ensure!(*previous == integrity, "inconsistent npm archive integrity");
        *selected |= needed;
    }
    Ok(archives
        .into_iter()
        .filter(|(_, (_, needed))| *needed)
        .map(|(url, (integrity, _))| (url, integrity.to_owned()))
        .collect())
}

fn excludes_platform(list: &serde_json::Value, platform: &str) -> bool {
    // Keep libc variants and ambiguous platform declarations for the pinned npm to resolve.
    list.as_array().is_some_and(|values| {
        !values.is_empty()
            && values.iter().all(|value| {
                value.as_str().is_some_and(|name| {
                    !name.is_empty() && !name.starts_with('!') && name != "any" && name != platform
                })
            })
    })
}

fn fetch_and_install(
    bundle: &Path,
    app: &Path,
    runtime: &Path,
    bwrap: &Path,
    closure: &policy::NpmClosure,
    staging_cgroup: &Path,
    timings: bool,
) -> Result<()> {
    let manifest = read_file(&app.join("package.json"), policy::MAX_FILE)?;
    let lock = read_file(&app.join("package-lock.json"), 4 * policy::MAX_FILE)?;
    ensure!(
        hex::encode(Sha256::digest(manifest)) == closure.manifest_sha256
            && hex::encode(Sha256::digest(&lock)) == closure.lock_sha256,
        "npm inputs do not match policy"
    );
    let archives = lock_urls(&lock)?;
    let staging = tempfile::tempdir_in(bundle)?;
    let downloads = staging.path().join("downloads");
    fs::create_dir(&downloads)?;
    let client = reqwest::blocking::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .no_proxy()
        .https_only(true)
        .timeout(Duration::from_secs(30))
        .build()?;
    let fetch_start = Instant::now();
    let fetch_deadline = fetch_start + Duration::from_secs(240);
    let mut remaining = MAX_NPM_DOWNLOAD;
    for (index, (url, integrity)) in archives.into_iter().enumerate() {
        let timeout = fetch_deadline
            .checked_duration_since(Instant::now())
            .context("npm download deadline exceeded")?
            .min(Duration::from_secs(30));
        let response = client
            .get(url)
            .timeout(timeout)
            .send()?
            .error_for_status()?;
        ensure!(
            response.status().is_success(),
            "npm registry response was not successful"
        );
        let mut source = ShaHasher.verified_npm_reader(Box::new(response), &integrity)?;
        let mut archive = File::create(downloads.join(format!("{index:04}.tgz")))?;
        let copied = io::copy(
            &mut Read::by_ref(&mut source).take(remaining + 1),
            &mut archive,
        )?;
        ensure!(
            copied <= remaining,
            "npm archives exceed download limit ({} MiB)",
            MAX_NPM_DOWNLOAD / MIB
        );
        remaining -= copied;
    }
    let fetched = Instant::now();
    let script = staging.path().join("install.mjs");
    fs::write(&script, INSTALLER)?;
    let limits = policy::Limits {
        memory_mib: 1536,
        processes: 64,
        timeout_ms: 240_000,
        output_bytes: policy::MAX_FILE,
        scratch_mib: 64,
    };
    let staging_cgroup =
        Cgroup::under(staging_cgroup, &limits).context("npm staging cgroup is unavailable")?;
    install_offline(
        app,
        runtime,
        bwrap,
        &downloads,
        &script,
        Some(&staging_cgroup),
    )?;
    if timings {
        eprintln!(
            "{}",
            serde_json::json!({
                "download_ms": fetched.duration_since(fetch_start).as_millis(),
                "install_ms": fetched.elapsed().as_millis()
            })
        );
    }
    Ok(())
}

fn install_offline(
    app: &Path,
    runtime: &Path,
    bwrap: &Path,
    downloads: &Path,
    script: &Path,
    cgroup: Option<&Cgroup>,
) -> Result<()> {
    let mut cmd = sandbox_command(bwrap, runtime)?;
    bind(
        &mut cmd,
        false,
        &app.join("package.json"),
        "/npm-input/package.json",
    );
    bind(
        &mut cmd,
        false,
        &app.join("package-lock.json"),
        "/npm-input/package-lock.json",
    );
    bind(&mut cmd, false, downloads, "/archives");
    bind(&mut cmd, false, script, "/supply-install.mjs");
    cmd.args([
        "--size",
        &MAX_NPM_TREE.to_string(),
        "--perms",
        "0777",
        "--tmpfs",
        "/app",
        "--size",
        &MAX_NPM_CACHE.to_string(),
        "--perms",
        "0777",
        "--tmpfs",
        "/scratch",
        "--chdir",
        "/app",
        "--",
        "/usr/bin/node",
        "/supply-install.mjs",
    ]);
    let packed = tempfile::tempfile_in(app.parent().context("application path lacks a parent")?)?;
    let process = spawn(cmd, Stdio::null(), cgroup)?;
    let captured = collect_into(
        process,
        packed,
        MAX_NPM_TAR,
        policy::MAX_FILE,
        Instant::now() + Duration::from_secs(240),
        cgroup,
    )?;
    let mut packed = check_installer_output(captured)?;
    packed.rewind()?;
    extract_installed(packed, app)
}

fn check_installer_output(captured: Capture<File>) -> Result<File> {
    match captured {
        Capture::TimedOut => anyhow::bail!("offline npm installation timed out"),
        Capture::Exceeded => anyhow::bail!(
            "offline npm installation exceeded its output limit ({} MiB combined, {} MiB stderr)",
            MAX_NPM_TAR / MIB as usize,
            policy::MAX_FILE / MIB as usize
        ),
        Capture::Exited(status, packed, _) if status.success() => Ok(packed),
        Capture::Exited(status, _, stderr) => {
            anyhow::bail!(
                "offline npm installation failed ({status}), stderr tail: {}",
                stderr_tail(&stderr)
            )
        }
    }
}

fn extract_installed(archive: impl Read, app: &Path) -> Result<()> {
    let mut seen = std::collections::BTreeSet::new();
    let mut links = BTreeMap::new();
    let mut total = 0_u64;
    for (index, entry) in tar::Archive::new(archive).entries()?.enumerate() {
        ensure!(index < 20_000, "installed npm tree has too many files");
        let mut entry = entry?;
        let name = entry
            .path()?
            .to_str()
            .context("invalid npm archive path")?
            .trim_end_matches('/')
            .to_owned();
        ensure!(
            policy::file_path(&name)
                && (name == "node_modules" || name.starts_with("node_modules/"))
                && seen.insert(name.clone()),
            "invalid or duplicate installed npm path"
        );
        let path = app.join(&name);
        let kind = entry.header().entry_type();
        if kind.is_dir() {
            fs::create_dir_all(path)?;
        } else if kind.is_file() {
            total = total
                .checked_add(entry.size())
                .context("invalid npm file size")?;
            ensure!(
                total <= MAX_NPM_TREE,
                "installed npm tree exceeds its limit ({} MiB)",
                MAX_NPM_TREE / MIB
            );
            fs::create_dir_all(path.parent().context("npm path lacks a parent")?)?;
            let mut file = OpenOptions::new().write(true).create_new(true).open(path)?;
            io::copy(&mut entry, &mut file)?;
            file.set_permissions(fs::Permissions::from_mode(
                0o644 | (entry.header().mode()? & 0o111),
            ))?;
        } else if kind.is_symlink() {
            ensure!(
                name.split('/').rev().nth(1) == Some(".bin"),
                "unexpected npm symlink"
            );
            let target = entry
                .link_name()?
                .context("npm symlink is missing its target")?;
            let target = target.to_str().context("invalid npm symlink target")?;
            ensure!(
                target.len() <= 240
                    && !target.contains(['\\', ':'])
                    && !target.chars().any(char::is_control),
                "invalid npm symlink target"
            );
            let mut resolved = name.split('/').collect::<Vec<_>>();
            resolved.pop();
            for part in target.split('/') {
                match part {
                    ".." => {
                        ensure!(resolved.len() > 1, "npm symlink escapes dependencies");
                        resolved.pop();
                    }
                    "" | "." => anyhow::bail!("invalid npm symlink component"),
                    part => resolved.push(part),
                }
            }
            let resolved = resolved.join("/");
            links.insert(name, (target.to_owned(), resolved));
        } else {
            anyhow::bail!("unexpected installed npm entry type");
        }
    }
    // Install links last so archive paths can never traverse them during extraction.
    for (path, (link, resolved)) in links {
        ensure!(
            app.join(resolved).symlink_metadata()?.is_file(),
            "npm bin target must be a regular file"
        );
        let path = app.join(path);
        fs::create_dir_all(path.parent().context("npm link lacks a parent")?)?;
        std::os::unix::fs::symlink(link, path)?;
    }
    ensure!(
        app.join("node_modules").is_dir(),
        "installer did not produce a dependency tree"
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::application::enclave::wire;
    use sha2::Sha512;
    use std::os::unix::process::ExitStatusExt;

    const LARGE_NPM_FIXTURE_BYTES: u64 = 81 * MIB;

    #[test]
    fn installer_errors_distinguish_limits_and_escape_bounded_diagnostics() -> Result<()> {
        let timeout = check_installer_output(Capture::TimedOut);
        assert_eq!(
            timeout.err().context("expected timeout")?.to_string(),
            "offline npm installation timed out"
        );
        let exceeded = check_installer_output(Capture::Exceeded);
        assert!(exceeded
            .err()
            .context("expected output limit")?
            .to_string()
            .contains("output limit"));
        let mut stderr = vec![b'x'; 8192];
        stderr.extend_from_slice(b"npm error\nENOSPC: no space left\x1b[2J\n");
        let capture = Capture::Exited(
            std::process::ExitStatus::from_raw(1 << 8),
            tempfile::tempfile()?,
            stderr,
        );
        let message = check_installer_output(capture)
            .err()
            .context("expected installation failure")?
            .to_string();
        assert!(message.contains("exit status: 1"));
        assert!(message.contains("ENOSPC"));
        assert!(!message.contains('\x1b'));
        assert!(!message.contains('\n'));
        assert!(message.len() < 5000);
        Ok(())
    }

    #[test]
    fn registry_locks_are_strict_and_integrity_is_checked() -> Result<()> {
        let tarball = b"test archive";
        let integrity = format!("sha512-{}", wire::encode(&Sha512::digest(tarball)));
        let lock = |url: &str| {
            serde_json::to_vec(&serde_json::json!({
                "lockfileVersion": 3,
                "packages": {"": {}, "node_modules/demo": {"resolved": url, "integrity": &integrity}}
            }))
        };
        let registry = "https://registry.npmjs.org/demo/-/demo-1.0.0.tgz";
        let found = lock_urls(&lock(registry)?)?;
        assert_eq!(found.get(registry), Some(&integrity));
        assert!(lock_urls(&lock("https://example.com/demo.tgz")?).is_err());
        let mut bad =
            ShaHasher.verified_npm_reader(Box::new(io::Cursor::new(b"wrong bytes")), &integrity)?;
        assert!(io::copy(&mut bad, &mut io::sink()).is_err());
        Ok(())
    }

    #[test]
    fn lock_skips_only_clearly_incompatible_optional_archives() -> Result<()> {
        let integrity = format!("sha512-{}", wire::encode(&Sha512::digest(b"test archive")));
        let url = |name| format!("https://registry.npmjs.org/demo/-/{name}.tgz");
        let lock = serde_json::to_vec(&serde_json::json!({
            "lockfileVersion": 3,
            "packages": {
                "": {},
                "node_modules/mac": {"resolved": url("mac"), "integrity": integrity, "optional": true, "os": ["darwin"]},
                "node_modules/arm": {"resolved": url("arm"), "integrity": integrity, "optional": true, "cpu": ["arm64"]},
                "node_modules/required": {"resolved": url("required"), "integrity": integrity, "os": ["darwin"]},
                "node_modules/linux": {"resolved": url("linux"), "integrity": integrity, "optional": true, "os": ["darwin", "linux"]},
                "node_modules/uncertain": {"resolved": url("uncertain"), "integrity": integrity, "optional": true, "os": ["!win32", "darwin"]},
                "node_modules/libc": {"resolved": url("libc"), "integrity": integrity, "optional": true, "libc": ["musl"]},
                "node_modules/shared": {"resolved": url("shared"), "integrity": integrity},
                "node_modules/shared-optional": {"resolved": url("shared"), "integrity": integrity, "optional": true, "cpu": ["arm64"]}
            }
        }))?;
        assert_eq!(
            lock_urls(&lock)?.into_keys().collect::<Vec<_>>(),
            ["libc", "linux", "required", "shared", "uncertain"].map(url)
        );
        Ok(())
    }

    #[test]
    fn installed_dependencies_can_exceed_the_curated_source_limit() -> Result<()> {
        let staging = tempfile::tempdir()?;
        let size = 65 * 1024 * 1024;
        let mut archive = tar::Builder::new(tempfile::tempfile_in(staging.path())?);
        let mut header = tar::Header::new_gnu();
        header.set_size(size);
        header.set_mode(0o644);
        archive.append_data(
            &mut header,
            "node_modules/demo/data",
            io::repeat(0).take(size),
        )?;
        let mut archive = archive.into_inner()?;
        archive.rewind()?;
        extract_installed(archive, staging.path())?;
        assert_eq!(
            fs::metadata(staging.path().join("node_modules/demo/data"))?.len(),
            size
        );
        Ok(())
    }

    #[test]
    fn installed_tree_allows_only_contained_bin_symlinks() -> Result<()> {
        let archive = |target: &str| -> Result<Vec<u8>> {
            let mut archive = tar::Builder::new(Vec::new());
            let mut header = tar::Header::new_gnu();
            header.set_size(2);
            header.set_mode(0o755);
            header.set_cksum();
            archive.append_data(&mut header, "node_modules/demo/run", b"ok".as_slice())?;
            let mut header = tar::Header::new_gnu();
            header.set_entry_type(tar::EntryType::Symlink);
            header.set_size(0);
            header.set_mode(0o777);
            archive.append_link(&mut header, "node_modules/.bin/demo", target)?;
            Ok(archive.into_inner()?)
        };
        let app = tempfile::tempdir()?;
        extract_installed(archive("../demo/run")?.as_slice(), app.path())?;
        assert_eq!(fs::read(app.path().join("node_modules/.bin/demo"))?, b"ok");
        let other = tempfile::tempdir()?;
        assert!(extract_installed(archive("../../outside")?.as_slice(), other.path()).is_err());
        Ok(())
    }

    fn package_archive(files: &[(&str, &[u8])], large: bool) -> Result<Vec<u8>> {
        let mut tar = tar::Builder::new(flate2::write::GzEncoder::new(
            Vec::new(),
            flate2::Compression::fast(),
        ));
        for (name, bytes) in files {
            let mut header = tar::Header::new_gnu();
            header.set_size(bytes.len() as u64);
            header.set_mode(0o644);
            tar.append_data(&mut header, format!("package/{name}"), *bytes)?;
        }
        if large {
            let mut header = tar::Header::new_gnu();
            header.set_size(LARGE_NPM_FIXTURE_BYTES);
            header.set_mode(0o644);
            tar.append_data(
                &mut header,
                "package/payload.bin",
                io::repeat(0).take(LARGE_NPM_FIXTURE_BYTES),
            )?;
        }
        Ok(tar.into_inner()?.finish()?)
    }

    fn stage_installer_fixture(
        app: &Path,
        downloads: &Path,
        canary: &[(&str, &[u8])],
    ) -> Result<()> {
        let mut dependencies = BTreeMap::new();
        let mut optional_dependencies = BTreeMap::new();
        let mut packages = serde_json::Map::new();
        let mut archives = BTreeMap::new();
        let mut add = |name: &str, archive: Vec<u8>, optional: bool| {
            let url = format!("{REGISTRY}{name}/-/{name}-1.0.0.tgz");
            let integrity = format!("sha512-{}", wire::encode(&Sha512::digest(&archive)));
            let mut record = serde_json::json!({
                "version": "1.0.0",
                "resolved": &url,
                "integrity": integrity,
            });
            if optional {
                optional_dependencies.insert(name.to_owned(), "1.0.0");
                record["optional"] = true.into();
                record["os"] = serde_json::json!(["darwin"]);
            } else {
                dependencies.insert(name.to_owned(), "1.0.0");
            }
            packages.insert(format!("node_modules/{name}"), record);
            archives.insert(url, archive);
        };
        let canary_name = "supply-core-containment-canary";
        add(canary_name, package_archive(canary, false)?, false);
        for index in 1..=16 {
            let name = format!("vault-demo-{index:02}");
            let manifest = serde_json::to_vec(&serde_json::json!({
                "name": &name,
                "version": "1.0.0",
            }))?;
            add(
                &name,
                package_archive(&[("package.json", &manifest)], index == 16)?,
                false,
            );
        }
        let optional_name = "vault-darwin-only";
        let optional_manifest =
            br#"{"name":"vault-darwin-only","version":"1.0.0","os":["darwin"]}"#;
        add(
            optional_name,
            package_archive(&[("package.json", optional_manifest)], false)?,
            true,
        );
        packages
            .get_mut(&format!("node_modules/{canary_name}"))
            .context("missing canary lock entry")?["hasInstallScript"] = true.into();
        let root = serde_json::json!({
            "name": "app",
            "version": "1.0.0",
            "dependencies": dependencies,
            "optionalDependencies": optional_dependencies,
        });
        fs::write(app.join("package.json"), serde_json::to_vec(&root)?)?;
        packages.insert(String::new(), root);
        let lock = serde_json::to_vec(&serde_json::json!({
            "name": "app",
            "version": "1.0.0",
            "lockfileVersion": 3,
            "packages": packages,
        }))?;
        fs::write(app.join("package-lock.json"), &lock)?;
        let selected = lock_urls(&lock)?;
        assert_eq!(selected.len(), 17);
        let optional_url = format!("{REGISTRY}{optional_name}/-/{optional_name}-1.0.0.tgz");
        assert!(!selected.contains_key(&optional_url));
        for (index, (url, integrity)) in selected.into_iter().enumerate() {
            let bytes = archives.remove(&url).context("missing fixture archive")?;
            let mut source =
                ShaHasher.verified_npm_reader(Box::new(io::Cursor::new(bytes)), &integrity)?;
            let mut output = File::create(downloads.join(format!("{index:04}.tgz")))?;
            io::copy(&mut source, &mut output)?;
        }
        Ok(())
    }

    #[test]
    #[ignore = "requires SUPPLY_TEST_NODE, SUPPLY_TEST_NPM and working Bubblewrap"]
    fn npm_installs_verified_archives_offline_inside_bubblewrap() -> Result<()> {
        let node = std::env::var_os("SUPPLY_TEST_NODE").context("set SUPPLY_TEST_NODE")?;
        let npm = std::env::var_os("SUPPLY_TEST_NPM").context("set SUPPLY_TEST_NPM")?;
        let work = tempfile::tempdir()?;
        let fixture: [(&str, &[u8]); 3] = [
            (
                "package.json",
                include_bytes!("../../../tests/fixtures/enclave-canary/package.json"),
            ),
            (
                "index.cjs",
                include_bytes!("../../../tests/fixtures/enclave-canary/index.cjs"),
            ),
            (
                "install.cjs",
                include_bytes!("../../../tests/fixtures/enclave-canary/install.cjs"),
            ),
        ];
        let control = work.path().join("control");
        fs::create_dir(&control)?;
        for (name, bytes) in fixture {
            fs::write(control.join(name), bytes)?;
        }
        let node_dir = Path::new(&node)
            .parent()
            .context("Node has no parent directory")?;
        let path = std::env::join_paths([node_dir, Path::new("/usr/bin"), Path::new("/bin")])?;
        let hook = std::process::Command::new(&node)
            .arg(Path::new(&npm).join("bin/npm-cli.js"))
            .args(["--offline", "--ignore-scripts=false", "run", "install"])
            .current_dir(&control)
            .env_clear()
            .env("PATH", path)
            .env("HOME", &control)
            .output()?;
        ensure!(
            hook.status.success(),
            "npm fixture install hook failed: {}",
            String::from_utf8_lossy(&hook.stderr)
        );
        assert_eq!(
            fs::read(control.join("install-marker.txt"))?,
            b"lifecycle script ran\n"
        );

        let runtime = work.path().join("runtime");
        fs::create_dir_all(runtime.join("usr/bin"))?;
        fs::create_dir_all(runtime.join("usr/lib/npm"))?;
        fs::copy(&node, runtime.join("usr/bin/node"))?;
        fs::copy("/usr/bin/tar", runtime.join("usr/bin/tar"))?;
        ensure!(
            std::process::Command::new("cp")
                .arg("-a")
                .arg(Path::new(&npm).join("."))
                .arg(runtime.join("usr/lib/npm"))
                .status()?
                .success(),
            "cannot stage npm fixture runtime"
        );
        for path in ["lib", "lib64"] {
            let source = Path::new("/").join(path);
            if source.is_dir() {
                std::os::unix::fs::symlink(source, runtime.join(path))?;
            }
        }
        let app = work.path().join("app");
        let archives = work.path().join("archives");
        fs::create_dir(&app)?;
        fs::create_dir(&archives)?;
        stage_installer_fixture(&app, &archives, &fixture)?;
        let script = work.path().join("installer.mjs");
        fs::write(&script, INSTALLER)?;
        let install = || {
            install_offline(
                &app,
                &runtime,
                Path::new("/usr/bin/bwrap"),
                &archives,
                &script,
                None,
            )
        };
        install()?;
        let installed = app.join("node_modules/supply-core-containment-canary");
        for (name, bytes) in fixture {
            assert_eq!(fs::read(installed.join(name))?, bytes);
        }
        assert!(!installed.join("install-marker.txt").exists());
        for index in 1..=16 {
            assert!(app
                .join(format!("node_modules/vault-demo-{index:02}/package.json"))
                .is_file());
        }
        assert!(!app.join("node_modules/vault-darwin-only").exists());
        assert_eq!(
            app.join("node_modules/vault-demo-16/payload.bin")
                .metadata()?
                .len(),
            LARGE_NPM_FIXTURE_BYTES
        );
        let tar = runtime.join("usr/bin/tar");
        fs::remove_file(&tar)?;
        let failure = install().err().context("missing tar should fail")?;
        assert!(failure.to_string().contains("tar could not start"));

        fs::write(&tar, b"#!/usr/bin/node\nprocess.exit(42);\n")?;
        fs::set_permissions(&tar, fs::Permissions::from_mode(0o755))?;
        let failure = install().err().context("tar failure should propagate")?;
        assert!(failure.to_string().contains("exit status: 42"));
        Ok(())
    }
}
