use anyhow::{anyhow, ensure, Context, Result};
use der::{asn1::ObjectIdentifier, Decode, Encode};
use ring::signature::{UnparsedPublicKey, ED25519};
use serde::{Deserialize, Serialize};
use sev::{
    certs::snp::{builtin::milan, Certificate as SnpCertificate, Verifiable},
    firmware::{guest::AttestationReport, host::TcbVersion},
    parser::ByteParser,
};
use sha2::{Digest, Sha256, Sha512};
use x509_cert::Certificate;

const RELEASE_DOMAIN: &[u8] = b"supply-core enclave release v1\0";
const REPORT_DOMAIN: &[u8] = b"supply-core enclave TLS v1\0";

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Release {
    pub version: u32,
    pub issued_at: u64,
    pub expires_at: u64,
    pub measurement: String,
    pub guest_policy: u64,
    pub minimum_tcb: MinimumTcb,
    pub vcek_sha256: String,
    pub qemu_sha256: String,
    pub kernel_sha256: String,
    pub initramfs_sha256: String,
    pub firmware_sha256: String,
    pub root_digest: String,
    pub group_policy_sha256: String,
}

#[derive(Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct MinimumTcb {
    pub bootloader: u8,
    pub tee: u8,
    pub snp: u8,
    pub microcode: u8,
}

impl MinimumTcb {
    fn accepts(&self, tcb: TcbVersion) -> bool {
        tcb.fmc.is_none()
            && tcb.bootloader >= self.bootloader
            && tcb.tee >= self.tee
            && tcb.snp >= self.snp
            && tcb.microcode >= self.microcode
    }
}

pub fn read_release(bytes: &[u8], signature: &[u8], key: &[u8], now: u64) -> Result<Release> {
    let message = [RELEASE_DOMAIN, bytes].concat();
    UnparsedPublicKey::new(&ED25519, key)
        .verify(&message, signature)
        .map_err(|_| anyhow!("invalid release signature"))?;
    let release: Release = serde_json::from_slice(bytes).context("invalid signed release")?;
    ensure!(release.version == 1, "unsupported release version");
    ensure!(
        release.issued_at <= now
            && now < release.expires_at
            && release.expires_at - release.issued_at <= 7 * 24 * 60 * 60,
        "release authorization is outside its validity window"
    );
    ensure!(
        release.guest_policy & ((1 << 18) | (1 << 19)) == 0,
        "release authorizes migration or debugging"
    );
    digest::<48>(&release.measurement)?;
    for value in [
        &release.vcek_sha256,
        &release.qemu_sha256,
        &release.kernel_sha256,
        &release.initramfs_sha256,
        &release.firmware_sha256,
        &release.root_digest,
        &release.group_policy_sha256,
    ] {
        digest::<32>(value)?;
    }
    Ok(release)
}

pub fn digest<const N: usize>(value: &str) -> Result<[u8; N]> {
    let mut decoded = [0; N];
    hex::decode_to_slice(value, &mut decoded).context("invalid release digest")?;
    Ok(decoded)
}

pub fn report_data(nonce: &[u8; 32], tls_certificate: &[u8]) -> Result<[u8; 64]> {
    let certificate = Certificate::from_der(tls_certificate)?;
    let spki = certificate
        .tbs_certificate
        .subject_public_key_info
        .to_der()?;
    let mut hash = Sha512::new();
    hash.update(REPORT_DOMAIN);
    hash.update(nonce);
    hash.update(Sha256::digest(spki));
    Ok(hash.finalize().into())
}

fn extension<'a>(certificate: &'a Certificate, oid: &str) -> Result<&'a [u8]> {
    let oid = ObjectIdentifier::new(oid)?;
    let mut matches = certificate
        .tbs_certificate
        .extensions
        .iter()
        .flatten()
        .filter(|extension| extension.extn_id == oid);
    let value = matches
        .next()
        .context("missing AMD certificate extension")?;
    ensure!(
        matches.next().is_none(),
        "duplicate AMD certificate extension"
    );
    Ok(value.extn_value.as_bytes())
}

pub fn verify_report_policy(
    release: &Release,
    raw_report: &[u8],
    expected_data: [u8; 64],
) -> Result<AttestationReport> {
    ensure!(raw_report.len() == 1184, "invalid SNP report length");
    ensure!(
        matches!(&raw_report[..4], [2 | 3, 0, 0, 0]),
        "unsupported SNP report version"
    );
    let report = AttestationReport::from_bytes(raw_report)?;
    // The verifier signs the parsed report representation. Require it to preserve the wire bytes.
    ensure!(
        report.to_bytes()?.as_slice() == raw_report,
        "noncanonical SNP report"
    );
    ensure!(
        report.vmpl == 0 && report.sig_algo == 1 && u32::from(report.key_info) & !1 == 0,
        "expected a VMPL 0 report signed by a VCEK"
    );
    ensure!(
        !report.policy.debug_allowed()
            && !report.policy.migrate_ma_allowed()
            && u64::from(report.policy) == release.guest_policy,
        "unexpected SNP guest policy"
    );
    ensure!(
        report.measurement == digest::<48>(&release.measurement)?,
        "unexpected SNP launch measurement"
    );
    ensure!(
        report.report_data == expected_data,
        "SNP nonce or TLS key mismatch"
    );
    ensure!(
        [
            report.current_tcb,
            report.reported_tcb,
            report.launch_tcb,
            report.committed_tcb
        ]
        .into_iter()
        .all(|tcb| release.minimum_tcb.accepts(tcb)),
        "SNP platform TCB is below the approved floor"
    );
    Ok(report)
}

pub fn verify(
    release: &Release,
    raw_report: &[u8],
    vcek: &[u8],
    expected_data: [u8; 64],
    now: u64,
) -> Result<()> {
    let report = verify_report_policy(release, raw_report, expected_data)?;
    ensure!(
        Sha256::digest(vcek)[..] == digest::<32>(&release.vcek_sha256)?,
        "VCEK is absent from the signed release"
    );
    let certificate = Certificate::from_der(vcek)?;
    let validity = certificate.tbs_certificate.validity;
    ensure!(
        validity.not_before.to_unix_duration().as_secs() <= now
            && now < validity.not_after.to_unix_duration().as_secs(),
        "VCEK certificate is outside its validity window"
    );
    let hwid = extension(&certificate, "1.3.6.1.4.1.3704.1.4")?;
    ensure!(
        report.chip_id.iter().any(|byte| *byte != 0) && hwid == report.chip_id,
        "VCEK hardware ID does not match the SNP report"
    );
    for (oid, component) in [
        ("1.3.6.1.4.1.3704.1.3.1", report.reported_tcb.bootloader),
        ("1.3.6.1.4.1.3704.1.3.2", report.reported_tcb.tee),
        ("1.3.6.1.4.1.3704.1.3.3", report.reported_tcb.snp),
        ("1.3.6.1.4.1.3704.1.3.8", report.reported_tcb.microcode),
    ] {
        ensure!(
            u8::from_der(extension(&certificate, oid)?)? == component,
            "VCEK TCB does not match the SNP report"
        );
    }
    let ark = milan::ark()?;
    let ask = milan::ask()?;
    let vcek = SnpCertificate::from_der(vcek)?;
    (&ark, &ask).verify().context("AMD ARK did not sign ASK")?;
    (&ask, &vcek)
        .verify()
        .context("AMD ASK did not sign VCEK")?;
    (&vcek, &report)
        .verify()
        .context("invalid SNP report signature")?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use ring::signature::{Ed25519KeyPair, KeyPair};
    use serde_json::json;

    const NOW: u64 = 1_700_000_000;

    fn release_bytes(issued_at: u64, expires_at: u64) -> Result<Vec<u8>> {
        Ok(serde_json::to_vec(&json!({
            "version": 1, "issued_at": issued_at, "expires_at": expires_at,
            "measurement": "12".repeat(48), "guest_policy": 0x30000,
            "minimum_tcb": {"bootloader":3,"tee":0,"snp":8,"microcode":115},
            "vcek_sha256": "34".repeat(32), "qemu_sha256": "34".repeat(32),
            "kernel_sha256": "34".repeat(32),
            "initramfs_sha256": "34".repeat(32), "firmware_sha256": "34".repeat(32),
            "root_digest": "34".repeat(32), "group_policy_sha256": "34".repeat(32)
        }))?)
    }

    #[test]
    fn signature_and_freshness_are_required() -> Result<()> {
        let key = Ed25519KeyPair::from_seed_unchecked(&[42; 32])
            .map_err(|_| anyhow!("could not load test key"))?;
        let bytes = release_bytes(NOW - 1, NOW + 1)?;
        let signature = key.sign(&[RELEASE_DOMAIN, &bytes].concat());
        let public_key = key.public_key().as_ref();
        read_release(&bytes, signature.as_ref(), public_key, NOW)?;
        assert!(read_release(&bytes, signature.as_ref(), public_key, NOW + 1).is_err());
        assert!(read_release(&bytes, signature.as_ref(), &[0; 32], NOW).is_err());
        let mut changed_bytes = bytes;
        changed_bytes.push(b' ');
        assert!(read_release(&changed_bytes, signature.as_ref(), public_key, NOW).is_err());
        Ok(())
    }

    #[test]
    fn amd_milan_vector_checks_report_and_policy() -> Result<()> {
        let bytes =
            hex::decode(include_str!("../../../tests/fixtures/snp/report_milan.hex").trim())?;
        let vcek = include_bytes!("../../../tests/fixtures/snp/vcek_milan.der");
        let report = AttestationReport::from_bytes(&bytes)?;
        let mut release: Release = serde_json::from_slice(&release_bytes(NOW - 1, NOW + 1)?)?;
        release.measurement = hex::encode(report.measurement);
        release.vcek_sha256 = hex::encode(Sha256::digest(vcek));
        verify(&release, &bytes, vcek, report.report_data, NOW)?;
        assert!(verify(&release, &bytes, vcek, [0; 64], NOW).is_err());
        assert!(verify(&release, &bytes, &vcek[1..], report.report_data, NOW).is_err());
        let mut changed = bytes.clone();
        changed[700] ^= 1;
        assert!(verify(&release, &changed, vcek, report.report_data, NOW).is_err());
        release.minimum_tcb.microcode += 1;
        assert!(verify(&release, &bytes, vcek, report.report_data, NOW).is_err());
        release.minimum_tcb.microcode -= 1;
        release.guest_policy ^= 1;
        assert!(verify(&release, &bytes, vcek, report.report_data, NOW).is_err());
        release.guest_policy ^= 1;
        release.measurement = "34".repeat(48);
        assert!(verify(&release, &bytes, vcek, report.report_data, NOW).is_err());
        Ok(())
    }
}
