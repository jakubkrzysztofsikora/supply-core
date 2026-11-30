mod attestation;
mod client;
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
pub mod linux;
pub mod policy;
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
mod prepare;
pub mod wire;
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
pub mod worker;

use anyhow::{anyhow, ensure, Context, Result};
use rustls::{
    client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier},
    crypto::{ring::default_provider, verify_tls12_signature, verify_tls13_signature},
    pki_types::{CertificateDer, ServerName, UnixTime},
    ClientConfig, ClientConnection, DigitallySignedStruct, SignatureScheme, StreamOwned,
};
use std::{
    fs::OpenOptions,
    io::{self, Read, Write},
    net::TcpStream,
    path::Path,
    sync::Arc,
    time::{Duration, Instant},
};

pub use attestation::{digest, read_release, report_data, verify_report_policy};

pub const IO_TIMEOUT: Duration = Duration::from_secs(10);
pub const ACK: &[u8] = b"attested guest ready";
pub const MAX_CERTIFICATE: usize = 4096;

pub use client::EnclaveCommand;

pub(super) struct AttestedSession {
    tls: StreamOwned<ClientConnection, ProbeSocket>,
    binding: [u8; 64],
    release_sha256: String,
    release_bytes: Vec<u8>,
    signature: Vec<u8>,
    release_key: Vec<u8>,
}

pub(super) fn pin_connection(
    options: &client::Connection,
    expected_policy: &str,
) -> Result<AttestedSession> {
    use sha2::{Digest, Sha256};
    let started = Instant::now();
    let bytes = read_file(&options.release, 8192)?;
    let signature = read_file(&options.signature, 64)?;
    let release_key = read_file(&options.release_key, 32)?;
    let release =
        attestation::read_release(&bytes, &signature, &release_key, UnixTime::now().as_secs())?;
    ensure!(
        release.group_policy_sha256 == expected_policy,
        "signed release does not authorize the requested policy"
    );
    let vcek = read_file(&options.vcek, MAX_CERTIFICATE)?;
    let mut nonce = [0; 32];
    getrandom::fill(&mut nonce).map_err(|error| anyhow!("cannot generate nonce: {error}"))?;
    // A disposable guest may still be booting when the host accepts the TCP connection.
    let socket = ProbeSocket {
        deadline: Instant::now() + Duration::from_secs(70),
        socket: TcpStream::connect_timeout(&options.address, IO_TIMEOUT)?,
    };
    let connected = Instant::now();
    let (tls, binding) = verify_transport(
        socket,
        nonce,
        digest(&release.root_digest)?,
        digest(expected_policy)?,
        |report, binding| {
            attestation::verify(&release, report, &vcek, binding, UnixTime::now().as_secs())
        },
    )?;
    ensure!(
        UnixTime::now().as_secs() < release.expires_at,
        "release expired while attesting"
    );
    if options.timings {
        eprintln!(
            "{}",
            serde_json::json!({
                "connect_ms": connected.duration_since(started).as_millis(),
                "ready_and_attest_ms": connected.elapsed().as_millis()
            })
        );
    }
    Ok(AttestedSession {
        tls,
        binding,
        release_sha256: hex::encode(Sha256::digest(&bytes)),
        release_bytes: bytes,
        signature,
        release_key,
    })
}

type VerifiedTransport<T> = (StreamOwned<ClientConnection, T>, [u8; 64]);

fn verify_transport<T: Read + Write>(
    mut socket: T,
    nonce: [u8; 32],
    root: [u8; 32],
    policy: [u8; 32],
    verify: impl FnOnce(&[u8], [u8; 64]) -> Result<()>,
) -> Result<VerifiedTransport<T>> {
    socket.write_all(&nonce)?;
    let report = read_frame(&mut socket, 1184)?;
    let certificate = read_frame(&mut socket, MAX_CERTIFICATE)?;
    let binding = report_data(&nonce, &certificate)?;
    verify(&report, binding)?;
    let mut tls = connect_pinned(socket, certificate)?;
    check_identity(&mut tls, root, policy)?;
    Ok((tls, binding))
}

fn check_identity(transport: &mut impl Read, root: [u8; 32], policy: [u8; 32]) -> Result<()> {
    let mut identity = [0; 64];
    transport.read_exact(&mut identity)?;
    ensure!(
        identity[..32] == root,
        "attested guest root does not match the signed release"
    );
    ensure!(
        identity[32..] == policy,
        "attested guest policy does not match the signed release"
    );
    Ok(())
}

pub(super) struct ProbeSocket {
    deadline: Instant,
    socket: TcpStream,
}

impl ProbeSocket {
    pub(super) fn limit(&mut self, duration: Duration) {
        self.deadline = Instant::now() + duration;
    }

    fn remaining(&self) -> io::Result<Duration> {
        self.deadline
            .checked_duration_since(Instant::now())
            .filter(|duration| !duration.is_zero())
            .ok_or_else(|| {
                io::Error::new(io::ErrorKind::TimedOut, "enclave probe deadline exceeded")
            })
    }
}

impl Read for ProbeSocket {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        self.socket.set_read_timeout(Some(self.remaining()?))?;
        self.socket.read(buffer)
    }
}

impl Write for ProbeSocket {
    fn write(&mut self, buffer: &[u8]) -> io::Result<usize> {
        self.socket.set_write_timeout(Some(self.remaining()?))?;
        self.socket.write(buffer)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.socket.flush()
    }
}

pub fn read_file(path: &Path, maximum: usize) -> Result<Vec<u8>> {
    let mut options = OpenOptions::new();
    options.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.custom_flags(libc::O_NONBLOCK);
    }
    let file = options
        .open(path)
        .with_context(|| format!("open {}", path.display()))?;
    ensure!(
        file.metadata()?.is_file(),
        "expected regular file: {}",
        path.display()
    );
    let mut bytes = Vec::new();
    file.take(maximum as u64 + 1).read_to_end(&mut bytes)?;
    ensure!(
        bytes.len() <= maximum,
        "file exceeds size limit: {}",
        path.display()
    );
    Ok(bytes)
}

pub fn read_frame(stream: &mut impl Read, maximum: usize) -> io::Result<Vec<u8>> {
    let mut length = [0; 4];
    stream.read_exact(&mut length)?;
    let length = u32::from_be_bytes(length) as usize;
    if !(1..=maximum).contains(&length) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "invalid enclave frame length",
        ));
    }
    let mut frame = vec![0; length];
    stream.read_exact(&mut frame)?;
    Ok(frame)
}

pub fn write_frame(stream: &mut impl Write, frame: &[u8], maximum: usize) -> io::Result<()> {
    if !(1..=maximum).contains(&frame.len()) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "invalid enclave frame length",
        ));
    }
    let length = u32::try_from(frame.len())
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "enclave frame exceeds u32"))?;
    stream.write_all(&length.to_be_bytes())?;
    stream.write_all(frame)
}

fn connect_pinned<T: Read + Write>(
    mut socket: T,
    certificate: Vec<u8>,
) -> Result<StreamOwned<ClientConnection, T>> {
    let config = ClientConfig::builder_with_provider(Arc::new(default_provider()))
        .with_protocol_versions(&[&rustls::version::TLS13])?
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(PinnedCertificate(certificate)))
        .with_no_client_auth();
    let mut connection =
        ClientConnection::new(Arc::new(config), ServerName::try_from("enclave.invalid")?)?;
    while connection.is_handshaking() {
        connection.complete_io(&mut socket)?;
    }
    Ok(StreamOwned::new(connection, socket))
}

#[derive(Debug)]
struct PinnedCertificate(Vec<u8>);

impl ServerCertVerifier for PinnedCertificate {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> std::result::Result<ServerCertVerified, rustls::Error> {
        if end_entity.as_ref() != self.0 || !intermediates.is_empty() {
            return Err(rustls::Error::InvalidCertificate(
                rustls::CertificateError::ApplicationVerificationFailure,
            ));
        }
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        signature: &DigitallySignedStruct,
    ) -> std::result::Result<HandshakeSignatureValid, rustls::Error> {
        verify_tls12_signature(
            message,
            cert,
            signature,
            &default_provider().signature_verification_algorithms,
        )
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        signature: &DigitallySignedStruct,
    ) -> std::result::Result<HandshakeSignatureValid, rustls::Error> {
        verify_tls13_signature(
            message,
            cert,
            signature,
            &default_provider().signature_verification_algorithms,
        )
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        default_provider()
            .signature_verification_algorithms
            .supported_schemes()
    }
}

#[cfg(all(
    test,
    any(target_os = "macos", all(target_os = "linux", target_arch = "x86_64"))
))]
mod tests {
    use super::*;
    use rcgen::{generate_simple_self_signed, CertifiedKey};
    use rustls::{pki_types::PrivatePkcs8KeyDer, ServerConfig, ServerConnection};
    use std::{
        net::{Ipv4Addr, TcpListener},
        thread,
    };

    #[test]
    fn framing_rejects_invalid_lengths() -> Result<()> {
        let mut bytes = Vec::new();
        write_frame(&mut bytes, b"probe", 5)?;
        assert_eq!(read_frame(&mut bytes.as_slice(), 5)?, b"probe");
        assert!(read_frame(&mut bytes.as_slice(), 4).is_err());
        assert!(read_frame(&mut &[0; 4][..], 5).is_err());
        assert!(read_frame(&mut &bytes[..6], 5).is_err());
        Ok(())
    }

    #[test]
    fn pinned_tls_sends_probe_only_to_expected_certificate() -> Result<()> {
        for correct_pin in [true, false] {
            let CertifiedKey { cert, key_pair } =
                generate_simple_self_signed(vec!["enclave.invalid".into()])?;
            let guest_cert = cert.der().clone();
            let pinned_cert = if correct_pin {
                guest_cert.to_vec()
            } else {
                generate_simple_self_signed(vec!["enclave.invalid".into()])?
                    .cert
                    .der()
                    .to_vec()
            };
            assert_ne!(
                report_data(&[1; 32], &pinned_cert)?,
                report_data(&[2; 32], &pinned_cert)?
            );
            let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))?;
            let address = listener.local_addr()?;
            let server = thread::spawn(move || -> Result<bool> {
                let config = ServerConfig::builder_with_provider(Arc::new(default_provider()))
                    .with_protocol_versions(&[&rustls::version::TLS13])?
                    .with_no_client_auth()
                    .with_single_cert(
                        vec![guest_cert],
                        PrivatePkcs8KeyDer::from(key_pair.serialize_der()).into(),
                    )?;
                let (socket, _) = listener.accept()?;
                socket.set_read_timeout(Some(IO_TIMEOUT))?;
                socket.set_write_timeout(Some(IO_TIMEOUT))?;
                let mut stream = StreamOwned::new(ServerConnection::new(Arc::new(config))?, socket);
                let mut probe = vec![0; wire::PROBE.len()];
                Ok(stream.read_exact(&mut probe).is_ok() && probe == wire::PROBE)
            });
            let socket = TcpStream::connect(address)?;
            socket.set_read_timeout(Some(IO_TIMEOUT))?;
            socket.set_write_timeout(Some(IO_TIMEOUT))?;
            let tls = connect_pinned(socket, pinned_cert);
            assert_eq!(tls.is_ok(), correct_pin);
            if let Ok(mut tls) = tls {
                tls.write_all(wire::PROBE)?;
                tls.flush()?;
            }
            assert_eq!(
                server
                    .join()
                    .map_err(|_| anyhow!("test server panicked"))??,
                correct_pin
            );
        }
        Ok(())
    }
    #[test]
    fn client_transmits_no_operation_until_evidence_and_identity_are_verified() -> Result<()> {
        for (approved_report, root_ok, policy_ok) in [
            (false, true, true),
            (true, false, true),
            (true, true, false),
            (true, true, true),
        ] {
            let CertifiedKey { cert, key_pair } =
                generate_simple_self_signed(vec!["enclave.invalid".to_string()])?;
            let certificate = cert.der().clone();
            let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))?;
            let address = listener.local_addr()?;
            let server = thread::spawn(move || -> Result<bool> {
                let (mut socket, _) = listener.accept()?;
                socket.set_read_timeout(Some(IO_TIMEOUT))?;
                socket.set_write_timeout(Some(IO_TIMEOUT))?;
                let mut nonce = [0; 32];
                socket.read_exact(&mut nonce)?;
                assert_eq!(nonce, [42; 32]);
                write_frame(&mut socket, b"fixture report", 1184)?;
                write_frame(&mut socket, certificate.as_ref(), MAX_CERTIFICATE)?;
                if !approved_report {
                    return Ok(socket.read(&mut [0; 1])? != 0);
                }
                let config = ServerConfig::builder_with_provider(Arc::new(default_provider()))
                    .with_protocol_versions(&[&rustls::version::TLS13])?
                    .with_no_client_auth()
                    .with_single_cert(
                        vec![certificate],
                        PrivatePkcs8KeyDer::from(key_pair.serialize_der()).into(),
                    )?;
                let mut tls = StreamOwned::new(ServerConnection::new(Arc::new(config))?, socket);
                tls.write_all(&[if root_ok { 1 } else { 0 }; 32])?;
                tls.write_all(&[if policy_ok { 2 } else { 0 }; 32])?;
                tls.flush()?;
                let mut op = [0; 4];
                Ok(tls.read_exact(&mut op).is_ok() && &op == wire::JOB)
            });
            let socket = TcpStream::connect(address)?;
            socket.set_read_timeout(Some(IO_TIMEOUT))?;
            socket.set_write_timeout(Some(IO_TIMEOUT))?;
            let verified = verify_transport(socket, [42; 32], [1; 32], [2; 32], |report, _| {
                ensure!(
                    approved_report && report == b"fixture report",
                    "fixture denied evidence"
                );
                Ok(())
            });
            let approved = approved_report && root_ok && policy_ok;
            assert_eq!(verified.is_ok(), approved);
            if let Ok((mut tls, _)) = verified {
                tls.write_all(wire::JOB)?;
                tls.flush()?;
            }
            assert_eq!(
                server
                    .join()
                    .map_err(|_| anyhow!("fixture server panicked"))??,
                approved
            );
        }
        Ok(())
    }
}
