use super::policy::{file_path, Group, Program, MAX_FILE, MAX_TOTAL};
use anyhow::{ensure, Context, Result};
use base64::{prelude::BASE64_STANDARD, Engine};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;

pub const JOB: &[u8; 4] = b"JOB2";
pub const PROBE: &[u8; 4] = b"GET1";
pub const PROBE_POLICY: &[u8] = b"supply-core health probe v1";

#[derive(Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Request {
    pub release: String,
    pub release_descriptor: String,
    pub release_signature: String,
    pub request_id: String,
    pub timeout_ms: u64,
    pub inputs: BTreeMap<String, String>,
    pub steps: Vec<Step>,
}

#[derive(Debug, Deserialize, Serialize)]
#[serde(tag = "op", rename_all = "snake_case", deny_unknown_fields)]
pub enum Step {
    Call {
        target: String,
        method: String,
        arguments: Value,
    },
    Run {
        target: String,
        argv: Vec<String>,
        stdin: String,
    },
}

impl Step {
    pub fn target(&self) -> &str {
        match self {
            Self::Call { target, .. } | Self::Run { target, .. } => target,
        }
    }
}

#[derive(Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Response {
    pub request_id: String,
    pub outcome: Outcome,
}

#[derive(Debug, Deserialize, Serialize)]
#[serde(tag = "status", rename_all = "snake_case", deny_unknown_fields)]
pub enum Outcome {
    Success {
        steps: Vec<Completed>,
        outputs: BTreeMap<String, String>,
    },
    Exit {
        code: i32,
        steps: Vec<Completed>,
    },
    Rejected,
    TimedOut,
    SandboxFailure,
    OutputLimit,
}

#[derive(Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Completed {
    pub stdout: String,
    pub stderr: String,
}

pub fn decode(value: &str, cap: usize) -> Result<Vec<u8>> {
    ensure!(
        value.len() <= cap.div_ceil(3) * 4,
        "encoded payload exceeds the limit"
    );
    let result = BASE64_STANDARD.decode(value)?;
    ensure!(result.len() <= cap, "decoded payload exceeds the limit");
    Ok(result)
}

pub fn encode(bytes: &[u8]) -> String {
    BASE64_STANDARD.encode(bytes)
}

pub fn validate_request(request: &Request, group: &Group) -> Result<BTreeMap<String, Vec<u8>>> {
    super::digest::<32>(&request.release)?;
    super::digest::<16>(&request.request_id)?;
    ensure!(
        (1..=group.permissions.limits.timeout_ms).contains(&request.timeout_ms),
        "execution timeout is outside the group limit"
    );
    ensure!(
        (1..=8).contains(&request.steps.len()),
        "invalid batch length"
    );
    ensure!(
        request.steps.len() == 1 || group.shared,
        "batch requires an explicit group"
    );
    for step in &request.steps {
        let program = group
            .targets
            .get(step.target())
            .context("target is outside the group")?;
        match (program, step) {
            (
                Program::Call { methods, .. },
                Step::Call {
                    method, arguments, ..
                },
            ) => {
                ensure!(
                    request.steps.len() == 1
                        && methods.contains(method)
                        && arguments.is_array()
                        && serde_json::to_vec(arguments)?.len() <= MAX_FILE,
                    "invalid library invocation"
                );
            }
            (Program::Command { .. } | Program::App { .. }, Step::Run { argv, stdin, .. }) => {
                ensure!(
                    argv.len() <= 128
                        && argv
                            .iter()
                            .all(|arg| arg.len() <= 4096 && !arg.contains('\0')),
                    "invalid argument vector"
                );
                decode(stdin, MAX_FILE)?;
            }
            _ => anyhow::bail!("target has a different invocation type"),
        }
    }
    decode_files(&request.inputs, &group.permissions.inputs, true)
}

pub fn decode_files(
    files: &BTreeMap<String, String>,
    declared: &[String],
    required: bool,
) -> Result<BTreeMap<String, Vec<u8>>> {
    ensure!(
        files.len() <= declared.len() && (!required || files.len() == declared.len()),
        "payload files differ from policy"
    );
    let mut remaining = MAX_TOTAL;
    let mut result = BTreeMap::new();
    for (name, value) in files {
        ensure!(
            file_path(name) && declared.contains(name),
            "payload contains an undeclared file"
        );
        let bytes = decode(value, remaining.min(MAX_FILE))?;
        remaining -= bytes.len();
        result.insert(name.clone(), bytes);
    }
    Ok(result)
}

pub fn auth_message(binding: &[u8; 64], request: &[u8]) -> Vec<u8> {
    [
        b"supply-core enclave job authentication v2\0".as_slice(),
        binding,
        &Sha256::digest(request),
    ]
    .concat()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn signed_job_timeout_must_fit_the_group_budget() -> Result<()> {
        let group: Group = serde_json::from_value(serde_json::json!({
            "project": "demo",
            "client_public_key": "0".repeat(64),
            "release_public_key": "0".repeat(64),
            "group": "demo",
            "shared": false,
            "permissions": {
                "runtime_sha256": "0".repeat(64),
                "limits": {"memory_mib": 64, "processes": 8, "timeout_ms": 1000,
                           "output_bytes": 4096, "scratch_mib": 16}
            },
            "targets": {"demo": {"kind": "command", "executable": "/usr/bin/demo"}}
        }))?;
        let mut request = Request {
            release: "0".repeat(64),
            release_descriptor: String::new(),
            release_signature: String::new(),
            request_id: "0".repeat(32),
            timeout_ms: 1,
            inputs: BTreeMap::new(),
            steps: vec![Step::Run {
                target: "demo".into(),
                argv: Vec::new(),
                stdin: String::new(),
            }],
        };
        for timeout in [1, 1000] {
            request.timeout_ms = timeout;
            let received = serde_json::from_slice(&serde_json::to_vec(&request)?)?;
            validate_request(&received, &group)?;
        }
        for timeout in [0, 1001] {
            request.timeout_ms = timeout;
            assert!(validate_request(&request, &group).is_err());
        }
        Ok(())
    }
}
