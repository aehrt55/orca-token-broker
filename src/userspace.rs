//! Outbound only. Each TLS connection owns a single Tailscale nc process.
//! Do not expose a shared listener or fall back to host networking.
use super::*;
use std::{
    io::{self, Write},
    net::SocketAddr,
    os::unix::{io::OwnedFd, net::UnixStream},
    process::{Child, Stdio},
    time::Duration,
};

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Dialer {
    cli: PathBuf,
    socket: PathBuf,
    tag: String,
}
pub struct Stream {
    io: UnixStream,
    child: Child,
}
impl Dialer {
    fn command(&self) -> Result<Command> {
        ensure!(
            self.socket.is_absolute() && self.tag.starts_with("tag:") && self.tag.len() > 4,
            "invalid userspace configuration"
        );
        let mut c = official(&self.cli)?;
        c.env_clear()
            .env("PATH", "/usr/bin:/bin")
            .current_dir("/")
            .arg(format!(
                "--socket={}",
                self.socket.to_str().context("invalid socket name")?
            ))
            .stdin(Stdio::null())
            .stderr(Stdio::null());
        Ok(c)
    }
    fn check(&self) -> Result<()> {
        use wait_timeout::ChildExt;
        let mut child = self
            .command()?
            .args(["status", "--json"])
            .stdout(Stdio::piped())
            .spawn()?;
        let pipe = child.stdout.take().context("status output")?;
        let reader = std::thread::spawn(move || read_limit(pipe, 4 << 20));
        let status = child.wait_timeout(Duration::from_secs(4));
        if !matches!(status, Ok(Some(_))) {
            let _ = child.kill();
            let _ = child.wait();
            bail!("userspace identity unavailable");
        }
        ensure!(status?.unwrap().success(), "userspace status failed");
        let s: serde_json::Value = serde_json::from_slice(
            &reader
                .join()
                .map_err(|_| anyhow::anyhow!("status reader"))??,
        )?;
        let n = &s["Self"];
        ensure!(
            s["BackendState"] == "Running"
                && n["Online"] == true
                && n["Tags"] == serde_json::json!([self.tag])
                && n["ExitNodeOption"] == false
                && s["ExitNodeStatus"].is_null()
                && (n["PrimaryRoutes"].is_null() || n["PrimaryRoutes"] == serde_json::json!([])),
            "userspace identity rejected"
        );
        Ok(())
    }
    pub fn connect(&self, addr: SocketAddr, secs: u64) -> Result<Stream> {
        ensure!(
            tail(addr.ip()) && addr.port() >= 1024,
            "expected Tailnet broker"
        );
        self.check()?;
        let (io, end) = UnixStream::pair()?;
        io.set_read_timeout(Some(Duration::from_secs(secs)))?;
        io.set_write_timeout(Some(Duration::from_secs(30)))?;
        let child = self
            .command()?
            .arg("nc")
            .arg(addr.ip().to_string())
            .arg(addr.port().to_string())
            .stdin(OwnedFd::from(end.try_clone()?))
            .stdout(OwnedFd::from(end))
            .spawn()?;
        Ok(Stream { io, child })
    }
}
impl Read for Stream {
    fn read(&mut self, b: &mut [u8]) -> io::Result<usize> {
        self.io.read(b)
    }
}
impl Write for Stream {
    fn write(&mut self, b: &[u8]) -> io::Result<usize> {
        self.io.write(b)
    }
    fn flush(&mut self) -> io::Result<()> {
        self.io.flush()
    }
}
impl Drop for Stream {
    fn drop(&mut self) {
        let _ = self.io.shutdown(std::net::Shutdown::Both);
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}
