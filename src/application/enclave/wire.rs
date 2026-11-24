use super::policy::{file_path, Group, Program, MAX_FILE, MAX_TOTAL};
use anyhow::{ensure, Context, Result};
use base64::{prelude::BASE64_STANDARD, Engine};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;

pub const JOB: &[u8; 4] = b"JOB1";
pub const PROBE: &[u8; 4] = b"GET1";
pub const PROBE_POLICY: &[u8] = b"supply-core health probe v1";

#[derive(Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Request {
    pub release: String,
    pub release_descriptor: String,
    pub release_signature: String,
    pub request_id: String,
    pub expires_at_ms: u64,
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
        b"supply-core enclave job authentication v1\0".as_slice(),
        binding,
        &Sha256::digest(request),
    ]
    .concat()
}

pub fn now_ms() -> Result<u64> {
    Ok(u64::try_from(
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)?
            .as_millis(),
    )?)
}
