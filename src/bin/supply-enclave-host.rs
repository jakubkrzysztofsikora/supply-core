#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
mod host {
    use std::{
        fs::{self, File, OpenOptions},
        io,
        net::{Shutdown, SocketAddr},
        os::unix::process::CommandExt,
        path::{Path, PathBuf},
        process::{Command, Stdio},
        thread,
        time::{Duration, Instant},
    };

    use anyhow::{ensure, Context, Result};
    use clap::Parser;
    use rustls::pki_types::UnixTime;
    use sha2::{Digest, Sha256};
    use socket2::Socket;
    use supply_core::application::enclave::{
        digest,
        linux::{connect_to_guest, tcp_listener, DeadlineSocket, Vm, KERNEL_COMMAND_LINE},
        read_file, read_release,
    };

    #[derive(Parser)]
    #[command(about = "Launch a single Supply Core SNP guest and relay its opaque connection")]
    struct Args {
        #[arg(long)]
        qemu: PathBuf,
        #[arg(long)]
        firmware: PathBuf,
        #[arg(long)]
        kernel: PathBuf,
        #[arg(long)]
        initramfs: PathBuf,
        #[arg(long)]
        root: PathBuf,
        #[arg(long)]
        release: PathBuf,
        #[arg(long)]
        signature: PathBuf,
        #[arg(long)]
        release_key: PathBuf,
        #[arg(long, default_value = "127.0.0.1:4050")]
        listen: SocketAddr,
        /// Use an explicit vsock CID instead of a random disposable CID.
        #[arg(long)]
        guest_cid: Option<u32>,
        #[arg(long)]
        timings: bool,
    }

    fn verify_file(path: &Path, expected: &str) -> Result<()> {
        let mut file = File::open(path).with_context(|| format!("open {}", path.display()))?;
        ensure!(file.metadata()?.is_file(), "expected regular boot artifact");
        let mut hash = Sha256::new();
        io::copy(&mut file, &mut hash)?;
        ensure!(
            hash.finalize()[..] == digest::<32>(expected)?,
            "boot artifact digest mismatch: {}",
            path.display()
        );
        Ok(())
    }

    fn relay(client: Socket, guest: Socket) -> Result<()> {
        client.set_nonblocking(false)?;
        let deadline = Instant::now() + Duration::from_secs(145);
        let mut client_input = DeadlineSocket::new(client.try_clone()?, deadline);
        let mut guest_output = DeadlineSocket::new(guest.try_clone()?, deadline);
        let mut guest_input = DeadlineSocket::new(guest, deadline);
        let mut client_output = DeadlineSocket::new(client, deadline);
        thread::scope(|scope| -> Result<()> {
            let upstream = scope.spawn(move || {
                let result = io::copy(&mut client_input, &mut guest_output);
                let _ = guest_output.socket.shutdown(Shutdown::Both);
                result
            });
            let downstream = io::copy(&mut guest_input, &mut client_output);
            let _ = client_output.socket.shutdown(Shutdown::Both);
            let _ = guest_input.socket.shutdown(Shutdown::Both);
            upstream
                .join()
                .map_err(|_| anyhow::anyhow!("relay thread failed"))??;
            downstream?;
            Ok(())
        })
    }

    pub fn run() -> Result<()> {
        let args = Args::parse();
        for device in ["/dev/kvm", "/dev/sev", "/dev/vhost-vsock"] {
            OpenOptions::new()
                .read(true)
                .write(true)
                .open(device)
                .with_context(|| format!("SNP host requires access to {device}"))?;
        }
        let release = read_release(
            &read_file(&args.release, 8192)?,
            &read_file(&args.signature, 64)?,
            &read_file(&args.release_key, 32)?,
            UnixTime::now().as_secs(),
        )?;
        verify_file(&args.firmware, &release.firmware_sha256)?;
        verify_file(&args.kernel, &release.kernel_sha256)?;
        verify_file(&args.initramfs, &release.initramfs_sha256)?;
        let qemu = fs::canonicalize(&args.qemu)?;
        verify_file(&qemu, &release.qemu_sha256)?;
        let root = fs::canonicalize(&args.root)?;
        ensure!(root.is_file(), "expected a regular verity disk image");
        let block = serde_json::json!({
            "driver": "raw", "node-name": "verified", "read-only": true,
            "file": { "driver": "file", "filename": root }
        });
        let listener = tcp_listener(args.listen)?;
        let cid = if let Some(cid) = args.guest_cid {
            ensure!((3..u32::MAX).contains(&cid), "guest CID is reserved");
            cid
        } else {
            let mut random = [0; 4];
            getrandom::fill(&mut random).map_err(|error| anyhow::anyhow!("guest CID: {error}"))?;
            3 + u32::from_le_bytes(random) % (u32::MAX - 3)
        };
        let mut command = Command::new(qemu);
        let parent = std::process::id() as libc::pid_t;
        // The child is killed if the launcher dies, including after the race between fork and exec.
        unsafe {
            command.pre_exec(move || {
                if libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGKILL) != 0 {
                    return Err(io::Error::last_os_error());
                }
                if libc::getppid() != parent {
                    return Err(io::Error::new(
                        io::ErrorKind::BrokenPipe,
                        "enclave launcher exited",
                    ));
                }
                Ok(())
            });
        }
        let launching = Instant::now();
        let mut vm = Vm(command
            .args([
                "-nodefaults",
                "-no-user-config",
                "-display",
                "none",
                "-monitor",
                "none",
                "-serial",
                "none",
                "-nic",
                "none",
                "-no-reboot",
                "-enable-kvm",
                "-cpu",
                "EPYC-v4",
                "-smp",
                "1",
                "-m",
                "1024M",
                "-machine",
                "q35,confidential-guest-support=snp,memory-backend=ram",
                "-object",
                "memory-backend-memfd,id=ram,size=1024M,share=true",
                "-object",
            ])
            .arg(format!(
                "sev-snp-guest,id=snp,cbitpos=51,reduced-phys-bits=1,kernel-hashes=on,policy={:#x}",
                release.guest_policy
            ))
            .args(["-device", &format!("vhost-vsock-pci,guest-cid={cid}")])
            .args([
                "-blockdev",
                &block.to_string(),
                "-device",
                "virtio-blk-pci,drive=verified",
            ])
            .arg("-bios")
            .arg(args.firmware)
            .arg("-kernel")
            .arg(args.kernel)
            .arg("-initrd")
            .arg(args.initramfs)
            .args(["-append", KERNEL_COMMAND_LINE])
            .stdin(Stdio::null())
            .spawn()
            .context("launch SNP QEMU")?);
        let deadline = Instant::now() + Duration::from_secs(60);
        let client = loop {
            vm.require_running(deadline)?;
            match listener.accept() {
                Ok((client, _)) => break client,
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                    thread::sleep(Duration::from_millis(50))
                }
                Err(error) => return Err(error.into()),
            }
        };
        let guest = loop {
            vm.require_running(deadline)?;
            match connect_to_guest(cid) {
                Ok(guest) => break guest,
                Err(error)
                    if matches!(
                        error.raw_os_error(),
                        Some(
                            libc::ECONNRESET | libc::ECONNREFUSED | libc::ENODEV | libc::ETIMEDOUT
                        )
                    ) =>
                {
                    thread::sleep(Duration::from_millis(50));
                }
                Err(error) if error.kind() == io::ErrorKind::TimedOut => continue,
                Err(error) => return Err(error.into()),
            }
        };
        if args.timings {
            eprintln!(
                "{}",
                serde_json::json!({"launch_to_vsock_ms": launching.elapsed().as_millis()})
            );
        }
        relay(client, guest)
    }
}

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
fn main() -> anyhow::Result<()> {
    host::run()
}

#[cfg(not(all(target_os = "linux", target_arch = "x86_64")))]
fn main() -> anyhow::Result<()> {
    anyhow::bail!("the SNP launcher requires x86-64 Linux")
}
