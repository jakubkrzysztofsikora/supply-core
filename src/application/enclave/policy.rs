use super::{digest, read_file};
use anyhow::{ensure, Context, Result};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{collections::BTreeMap, path::Path};

pub const MAX_POLICY: usize = 128 * 1024;
pub const MAX_FILE: usize = 1024 * 1024;
pub const MAX_TOTAL: usize = 4 * MAX_FILE;
pub const MAX_WIRE: usize = 7 * MAX_FILE;

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Manifest {
    version: u32,
    project: String,
    client_public_key: String,
    release_public_key: String,
    targets: BTreeMap<String, ConfiguredTarget>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct ConfiguredTarget {
    #[serde(default)]
    group: Option<String>,
    permissions: Permissions,
    program: Program,
}

#[derive(Clone, Debug, Deserialize, PartialEq, Eq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Permissions {
    pub runtime_sha256: String,
    pub npm: Option<NpmClosure>,
    #[serde(default)]
    pub app_files: BTreeMap<String, String>,
    #[serde(default)]
    pub inputs: Vec<String>,
    #[serde(default)]
    pub outputs: Vec<String>,
    pub limits: Limits,
}

#[derive(Clone, Debug, Deserialize, PartialEq, Eq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct NpmClosure {
    pub manifest_sha256: String,
    pub lock_sha256: String,
}

#[derive(Clone, Debug, Deserialize, PartialEq, Eq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Limits {
    pub memory_mib: u32,
    pub processes: u32,
    pub timeout_ms: u64,
    pub output_bytes: usize,
    pub scratch_mib: u32,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum Program {
    Call {
        adapter: String,
        adapter_sha256: String,
        methods: Vec<String>,
    },
    Command {
        executable: String,
        #[serde(default)]
        arguments: Vec<String>,
    },
    App {
        executable: String,
        #[serde(default)]
        arguments: Vec<String>,
    },
}

#[derive(Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Group {
    pub project: String,
    pub client_public_key: String,
    pub release_public_key: String,
    pub group: String,
    pub shared: bool,
    pub permissions: Permissions,
    pub targets: BTreeMap<String, Program>,
}

pub fn file_path(path: &str) -> bool {
    !path.is_empty()
        && path.len() <= 240
        && path.split('/').all(|part| {
            !matches!(part, "" | "." | "..")
                && !part.contains(['\\', ':'])
                && !part.chars().any(char::is_control)
        })
}

fn identifier(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 80
        && name
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.'))
        && !matches!(name, "." | "..")
}

fn normalize_files(paths: &mut [String]) -> Result<()> {
    ensure!(paths.len() <= 32, "too many declared files");
    paths.sort_unstable();
    let mut prefixes = BTreeMap::new();
    let mut files = std::collections::BTreeSet::new();
    for path in paths {
        ensure!(
            file_path(path)
                && path.is_ascii()
                && path.split('/').all(|part| !part.ends_with([' ', '.'])
                    && !part.contains(['<', '>', '"', '|', '?', '*'])),
            "invalid or nonportable declared file path"
        );
        let mut prefix = String::new();
        for part in path.split('/') {
            let stem = part
                .split('.')
                .next()
                .unwrap_or_default()
                .to_ascii_uppercase();
            ensure!(
                !matches!(stem.as_str(), "CON" | "PRN" | "AUX" | "NUL")
                    && !((stem.starts_with("COM") || stem.starts_with("LPT"))
                        && stem.len() == 4
                        && matches!(stem.as_bytes()[3], b'1'..=b'9')),
                "nonportable declared file name"
            );
            if !prefix.is_empty() {
                prefix.push('/');
            }
            prefix.push_str(part);
            let folded = prefix.to_ascii_lowercase();
            ensure!(!files.contains(&folded), "overlapping declared file paths");
            if let Some(previous) = prefixes.insert(folded, prefix.clone()) {
                ensure!(previous == prefix, "case-equivalent declared file paths");
            }
        }
        files.insert(path.to_ascii_lowercase());
    }
    Ok(())
}

fn canonical_digest(value: &str) -> Result<()> {
    ensure!(
        hex::encode(digest::<32>(value)?) == value,
        "expected lowercase SHA-256"
    );
    Ok(())
}

impl Permissions {
    fn normalize(&mut self) -> Result<()> {
        canonical_digest(&self.runtime_sha256)?;
        if let Some(npm) = &self.npm {
            canonical_digest(&npm.manifest_sha256)?;
            canonical_digest(&npm.lock_sha256)?;
        }
        ensure!(
            self.app_files.len() <= 1024,
            "too many approved application files"
        );
        for (name, hash) in &self.app_files {
            ensure!(
                file_path(name)
                    && !name
                        .split('/')
                        .any(|part| matches!(part, ".npmrc" | ".git" | "node_modules")),
                "invalid approved application path"
            );
            canonical_digest(hash)?;
        }
        if let Some(npm) = &self.npm {
            ensure!(
                self.app_files.get("package.json") == Some(&npm.manifest_sha256)
                    && self.app_files.get("package-lock.json") == Some(&npm.lock_sha256),
                "npm closure must match the approved application files"
            );
        }
        normalize_files(&mut self.inputs)?;
        normalize_files(&mut self.outputs)?;
        let Limits {
            memory_mib,
            processes,
            timeout_ms,
            output_bytes,
            scratch_mib,
        } = self.limits;
        ensure!(
            (64..=640).contains(&memory_mib)
                && (8..=128).contains(&processes)
                && (100..=120_000).contains(&timeout_ms)
                && (1..=MAX_FILE).contains(&output_bytes)
                && (8..=64).contains(&scratch_mib),
            "resource limits exceed the supported guest policy"
        );
        Ok(())
    }
}

impl Program {
    fn normalize(&mut self) -> Result<()> {
        match self {
            Self::Call {
                adapter,
                adapter_sha256,
                methods,
            } => {
                ensure!(
                    file_path(adapter) && (adapter.ends_with(".mjs") || adapter.ends_with(".cjs")),
                    "adapter must be a relative .mjs or .cjs file"
                );
                canonical_digest(adapter_sha256)?;
                ensure!(
                    !methods.is_empty()
                        && methods.len() <= 32
                        && methods.iter().all(|m| identifier(m)),
                    "invalid method allowlist"
                );
                methods.sort_unstable();
                ensure!(
                    !methods.windows(2).any(|pair| pair[0] == pair[1]),
                    "duplicate method"
                );
            }
            Self::Command {
                executable,
                arguments,
            }
            | Self::App {
                executable,
                arguments,
            } => {
                ensure!(
                    executable.starts_with("/usr/bin/") && file_path(&executable[1..]),
                    "executable must be an absolute path under /usr/bin"
                );
                ensure!(
                    arguments.len() <= 32
                        && arguments
                            .iter()
                            .all(|arg| arg.len() <= 4096 && !arg.contains('\0')),
                    "invalid fixed arguments"
                );
            }
        }
        Ok(())
    }
}

impl Group {
    pub fn bytes(&self) -> Result<Vec<u8>> {
        let bytes = serde_json_canonicalizer::to_vec(self)?;
        ensure!(bytes.len() <= MAX_POLICY, "group policy exceeds size limit");
        Ok(bytes)
    }

    pub fn digest(&self) -> Result<String> {
        Ok(hex::encode(Sha256::digest(self.bytes()?)))
    }

    pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
        let mut group: Self = serde_json::from_slice(bytes)?;
        ensure!(
            identifier(&group.project) && identifier(&group.group),
            "invalid group identity"
        );
        ensure!(
            !group.targets.is_empty() && group.targets.len() <= 32,
            "invalid group size"
        );
        if !group.shared {
            ensure!(
                group.targets.len() == 1 && group.targets.contains_key(&group.group),
                "private group must contain only its target"
            );
        }
        canonical_digest(&group.client_public_key)?;
        canonical_digest(&group.release_public_key)?;
        group.permissions.normalize()?;
        for (target, program) in &mut group.targets {
            ensure!(identifier(target), "invalid target identifier");
            program.normalize()?;
        }
        ensure!(
            group.bytes()? == bytes,
            "guest group policy must be canonical"
        );
        Ok(group)
    }
}

pub fn load(path: &Path) -> Result<Vec<Group>> {
    let bytes = read_file(path, MAX_POLICY)?;
    parse(std::str::from_utf8(&bytes)?)
}

fn parse(source: &str) -> Result<Vec<Group>> {
    let manifest: Manifest = toml::from_str(source).context("invalid enclave manifest")?;
    ensure!(
        manifest.version == 1 && identifier(&manifest.project),
        "invalid manifest version or project"
    );
    ensure!(
        !manifest.targets.is_empty() && manifest.targets.len() <= 32,
        "invalid target count"
    );
    canonical_digest(&manifest.client_public_key)?;
    canonical_digest(&manifest.release_public_key)?;
    let mut groups = BTreeMap::new();
    for (name, mut target) in manifest.targets {
        ensure!(identifier(&name), "invalid target identifier");
        target.permissions.normalize()?;
        target.program.normalize()?;
        let shared = target.group.is_some();
        let group_name = target.group.unwrap_or_else(|| name.clone());
        ensure!(identifier(&group_name), "invalid group identifier");
        let entry = groups
            .entry((shared, group_name.clone()))
            .or_insert_with(|| Group {
                project: manifest.project.clone(),
                client_public_key: manifest.client_public_key.clone(),
                release_public_key: manifest.release_public_key.clone(),
                group: group_name.clone(),
                shared,
                permissions: target.permissions.clone(),
                targets: BTreeMap::new(),
            });
        ensure!(entry.permissions == target.permissions,
            "group {group_name}: target {name} has different runtime, locked dependencies, or permissions");
        entry.targets.insert(name, target.program);
    }
    Ok(groups.into_values().collect())
}

pub fn for_target<'a>(groups: &'a [Group], target: &str) -> Result<&'a Group> {
    groups
        .iter()
        .find(|group| group.targets.contains_key(target))
        .with_context(|| format!("unknown enclave target {target}"))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn target(name: &str, group: Option<&str>, outputs: &str) -> String {
        let group = group
            .map(|group| format!("group = {group:?}\n"))
            .unwrap_or_default();
        format!(
            r#"
[targets.{name}]
{group}
[targets.{name}.permissions]
runtime_sha256 = "{hash}"
inputs = ["in.txt"]
outputs = [{outputs}]
[targets.{name}.permissions.limits]
memory_mib = 128
processes = 16
timeout_ms = 1000
output_bytes = 1024
scratch_mib = 8
[targets.{name}.program]
kind = "command"
executable = "/usr/bin/true"
"#,
            hash = "aa".repeat(32)
        )
    }

    fn manifest(targets: &[String]) -> String {
        format!("version = 1\nproject = \"demo\"\nclient_public_key = \"{}\"\nrelease_public_key = \"{}\"\n{}",
            "bb".repeat(32), "cc".repeat(32), targets.join("\n"))
    }

    #[test]
    fn groups_require_explicit_shared_permissions_and_have_stable_digests() -> Result<()> {
        let first = target("first", Some("batch"), "\"z.txt\", \"a.txt\"");
        let second = target("second", Some("batch"), "\"a.txt\", \"z.txt\"");
        let standalone = target("batch", None, "\"a.txt\", \"z.txt\"");
        let groups = parse(&manifest(&[
            first.clone(),
            second.clone(),
            standalone.clone(),
        ]))?;
        let group = for_target(&groups, "first")?;
        assert!(group.shared);
        assert_eq!(group.targets.len(), 2);
        assert!(!for_target(&groups, "batch")?.shared);
        let reverse = parse(&manifest(&[standalone, second, first.clone()]))?;
        assert_eq!(group.digest()?, for_target(&reverse, "first")?.digest()?);
        assert_eq!(
            Group::from_bytes(&group.bytes()?)?.digest()?,
            group.digest()?
        );
        let different = target("second", Some("batch"), "\"b.txt\"");
        assert!(parse(&manifest(&[first, different])).is_err());
        assert!(parse(&manifest(&[target("bad", None, "\"../escape\"")])).is_err());
        Ok(())
    }
}
