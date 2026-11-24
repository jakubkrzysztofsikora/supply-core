#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
mod guest {
    use anyhow::{anyhow, ensure, Context, Result};
    use rcgen::{generate_simple_self_signed, CertifiedKey};
    use ring::signature::{UnparsedPublicKey, ED25519};
    use rustls::{pki_types::PrivatePkcs8KeyDer, ServerConfig, ServerConnection, StreamOwned};
    use sev::firmware::guest::Firmware;
    use sha2::{Digest, Sha256};
    use socket2::SockAddr;
    use std::{
        io::{Read, Write},
        path::Path,
        sync::Arc,
        time::{Duration, Instant},
    };
    use supply_core::application::enclave::{
        digest,
        linux::{vsock, DeadlineSocket, GUEST_PORT},
        policy::{Group, MAX_POLICY, MAX_WIRE},
        read_file, read_frame, read_release, report_data, verify_report_policy,
        wire::{self, Outcome, Request, Response},
        worker, write_frame, ACK, IO_TIMEOUT, MAX_CERTIFICATE,
    };

    pub fn run() -> Result<()> {
        let root = Path::new("/sysroot");
        let policy_path = root.join("policy.json");
        let group = if policy_path.try_exists()? {
            Some(Group::from_bytes(&read_file(&policy_path, MAX_POLICY)?)?)
        } else {
            None
        };
        let policy_sha: [u8; 32] = if let Some(group) = &group {
            Sha256::digest(group.bytes()?).into()
        } else {
            Sha256::digest(wire::PROBE_POLICY).into()
        };
        let mut arguments = std::env::args().skip(1);
        let root_hash = arguments
            .next()
            .context("expected verified root digest from init")?;
        ensure!(arguments.next().is_none(), "unexpected guest arguments");
        let root_hash = digest::<32>(&root_hash)?;
        let listener = vsock()?;
        listener.bind(&SockAddr::vsock(libc::VMADDR_CID_ANY, GUEST_PORT))?;
        listener.listen(1)?;
        let (socket, peer) = listener.accept()?;
        drop(listener);
        ensure!(
            peer.as_vsock_address()
                .is_some_and(|(cid, _)| cid == libc::VMADDR_CID_HOST),
            "expected connection from the host relay"
        );
        let mut socket = DeadlineSocket::new(socket, Instant::now() + IO_TIMEOUT);
        let mut nonce = [0; 32];
        socket.read_exact(&mut nonce)?;
        let CertifiedKey { cert, key_pair } =
            generate_simple_self_signed(vec!["enclave.invalid".to_string()])?;
        let certificate = cert.der();
        let binding = report_data(&nonce, certificate)?;
        let report = Firmware::open()?.get_report(None, Some(binding), Some(0))?;
        write_frame(&mut socket, &report, 1184)?;
        write_frame(&mut socket, certificate.as_ref(), MAX_CERTIFICATE)?;

        let config =
            ServerConfig::builder_with_provider(Arc::new(rustls::crypto::ring::default_provider()))
                .with_protocol_versions(&[&rustls::version::TLS13])?
                .with_no_client_auth()
                .with_single_cert(
                    vec![certificate.clone()],
                    PrivatePkcs8KeyDer::from(key_pair.serialize_der()).into(),
                )?;
        let mut tls = StreamOwned::new(ServerConnection::new(Arc::new(config))?, socket);
        tls.write_all(&root_hash)?;
        tls.write_all(&policy_sha)?;
        tls.flush()?;
        let mut op = [0; 4];
        tls.read_exact(&mut op)?;
        match (&op, group) {
            (wire::PROBE, None) => tls.write_all(ACK)?,
            (wire::JOB, Some(group)) => {
                let mut signature = [0; 64];
                tls.read_exact(&mut signature)?;
                let bytes = read_frame(&mut tls, MAX_WIRE)?;
                UnparsedPublicKey::new(&ED25519, digest::<32>(&group.client_public_key)?)
                    .verify(&wire::auth_message(&binding, &bytes), &signature)
                    .map_err(|_| anyhow!("invalid job authorization"))?;
                let request: Request = serde_json::from_slice(&bytes)?;
                let now = wire::now_ms()?;
                let release_bytes = wire::decode(&request.release_descriptor, 8192)?;
                ensure!(
                    hex::encode(Sha256::digest(&release_bytes)) == request.release,
                    "signed job release ID mismatch"
                );
                let release = read_release(
                    &release_bytes,
                    &wire::decode(&request.release_signature, 64)?,
                    &digest::<32>(&group.release_public_key)?,
                    now / 1000,
                )?;
                verify_report_policy(&release, &report, binding)?;
                ensure!(
                    digest::<32>(&release.root_digest)? == root_hash
                        && digest::<32>(&release.group_policy_sha256)? == policy_sha,
                    "job release does not identify this measured guest"
                );
                let remaining = request.expires_at_ms.saturating_sub(now);
                let grant = group.permissions.limits.timeout_ms;
                let outcome = if remaining == 0 || remaining > grant + 5_000 {
                    Outcome::Rejected
                } else if let Ok(inputs) = wire::validate_request(&request, &group) {
                    worker::execute(
                        root,
                        &group,
                        request.steps,
                        inputs,
                        Instant::now() + Duration::from_millis(remaining.min(grant)),
                    )
                } else {
                    Outcome::Rejected
                };
                tls.sock.limit(IO_TIMEOUT);
                let response = serde_json::to_vec(&Response {
                    request_id: request.request_id,
                    outcome,
                })?;
                write_frame(&mut tls, &response, MAX_WIRE)?;
            }
            _ => anyhow::bail!("unsupported enclave operation"),
        }
        tls.conn.send_close_notify();
        tls.flush()?;
        Ok(())
    }
}

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
fn main() -> anyhow::Result<()> {
    guest::run()
}

#[cfg(not(all(target_os = "linux", target_arch = "x86_64")))]
fn main() -> anyhow::Result<()> {
    anyhow::bail!("the SNP guest requires x86-64 Linux")
}
