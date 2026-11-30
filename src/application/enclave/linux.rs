use std::{
    net::SocketAddr,
    process::{Child, ExitStatus},
    time::{Duration, Instant},
};

use anyhow::{bail, ensure, Result};
use socket2::{Domain, Protocol, SockAddr, Socket, Type};

pub const GUEST_PORT: u32 = 4050;
pub const KERNEL_COMMAND_LINE: &str = "rdinit=/init panic=-1";

pub fn vsock() -> std::io::Result<Socket> {
    Socket::new(Domain::VSOCK, Type::STREAM, None)
}

pub fn connect_to_guest(cid: u32) -> std::io::Result<Socket> {
    let socket = vsock()?;
    socket.connect_timeout(
        &SockAddr::vsock(cid, GUEST_PORT),
        Duration::from_millis(250),
    )?;
    Ok(socket)
}

pub fn tcp_listener(address: SocketAddr) -> std::io::Result<Socket> {
    let socket = Socket::new(
        Domain::for_address(address),
        Type::STREAM,
        Some(Protocol::TCP),
    )?;
    socket.bind(&address.into())?;
    socket.listen(1)?;
    socket.set_nonblocking(true)?;
    Ok(socket)
}

pub struct Vm(pub Child);

impl Vm {
    pub fn require_running(&mut self, until: Instant) -> Result<()> {
        ensure!(Instant::now() < until, "SNP guest deadline exceeded");
        if let Some(status) = self.0.try_wait()? {
            bail!("QEMU exited before the probe completed: {status}");
        }
        Ok(())
    }

    pub fn stop(&mut self) -> std::io::Result<ExitStatus> {
        if let Some(status) = self.0.try_wait()? {
            return Ok(status);
        }
        self.0.kill()?;
        self.0.wait()
    }
}

impl Drop for Vm {
    fn drop(&mut self) {
        let _ = self.stop();
    }
}

pub struct DeadlineSocket {
    pub socket: Socket,
    deadline: Instant,
}

impl DeadlineSocket {
    pub fn new(socket: Socket, deadline: Instant) -> Self {
        Self { socket, deadline }
    }

    pub fn limit(&mut self, duration: Duration) {
        self.deadline = Instant::now() + duration;
    }

    fn remaining(&self) -> std::io::Result<Duration> {
        self.deadline
            .checked_duration_since(Instant::now())
            .filter(|duration| !duration.is_zero())
            .ok_or_else(|| {
                std::io::Error::new(std::io::ErrorKind::TimedOut, "enclave socket deadline")
            })
    }
}

impl std::io::Read for DeadlineSocket {
    fn read(&mut self, bytes: &mut [u8]) -> std::io::Result<usize> {
        self.socket.set_read_timeout(Some(self.remaining()?))?;
        (&self.socket).read(bytes)
    }
}

impl std::io::Write for DeadlineSocket {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        self.socket.set_write_timeout(Some(self.remaining()?))?;
        (&self.socket).write(bytes)
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}
