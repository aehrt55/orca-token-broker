//! Exactly one deployment credential on a private startup pipe, before threads or listeners.
use super::*;
use std::{
    io,
    os::{
        fd::{AsFd, AsRawFd},
        unix::fs::FileTypeExt,
    },
    time::{Duration, Instant},
};

const LIMIT: usize = 4096;
pub(crate) struct Credential(Zeroizing<Vec<u8>>);

impl Credential {
    pub(super) fn bytes(&self) -> &[u8] {
        &self.0[2..]
    }
}

/// The deployer sends a big-endian u16 length, the raw token and EOF.
/// No BufReader or String containing a second copy of the input.
fn receive(mut pipe: fs::File, timeout: Duration) -> Result<Credential> {
    ensure!(
        pipe.metadata()?.file_type().is_fifo(),
        "expected a startup pipe"
    );
    let deadline = Instant::now() + timeout;
    let mut frame = Zeroizing::new(vec![0u8; LIMIT + 3]);
    let mut used = 0;
    loop {
        let remaining = deadline.saturating_duration_since(Instant::now());
        ensure!(!remaining.is_zero(), "startup timeout");
        let mut event = libc::pollfd {
            fd: pipe.as_raw_fd(),
            events: libc::POLLIN,
            revents: 0,
        };
        // SAFETY: one valid pollfd with a live descriptor. There is only one reader.
        let ready = unsafe { libc::poll(&mut event, 1, remaining.as_millis() as i32) };
        ensure!(
            ready == 1 && event.revents & (libc::POLLIN | libc::POLLHUP) != 0,
            "startup pipe unavailable"
        );
        let n = pipe.read(&mut frame[used..])?;
        if n == 0 {
            break;
        }
        used += n;
        ensure!(used < frame.len(), "oversized frame");
    }
    ensure!(
        used > 2
            && usize::from(u16::from_be_bytes([frame[0], frame[1]])) == used - 2
            && frame[2..used].iter().all(u8::is_ascii_graphic),
        "invalid frame"
    );
    frame.truncate(used);
    Ok(Credential(frame))
}

pub(crate) fn startup() -> Result<Credential> {
    let input = io::stdin();
    let pipe = fs::File::from(input.as_fd().try_clone_to_owned()?);
    let null = fs::File::open("/dev/null")?;
    // SAFETY: broker startup owns stdin. Detach fd 0 before starting workers.
    ensure!(
        unsafe { libc::dup2(null.as_raw_fd(), libc::STDIN_FILENO) } == 0,
        "stdin detach failed"
    );
    receive(pipe, Duration::from_secs(5))
        .map_err(|_| anyhow::anyhow!("machine credential unavailable"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;
    fn test_frame(bytes: &[u8]) -> Result<Credential> {
        let (reader, mut writer) = io::pipe()?;
        writer.write_all(bytes)?;
        drop(writer);
        receive(
            fs::File::from(std::os::fd::OwnedFd::from(reader)),
            Duration::from_secs(1),
        )
    }
    #[test]
    fn bounded_exactly_one_frame() {
        assert_eq!(test_frame(b"\0\x03a!b").unwrap().bytes(), b"a!b");
        for bad in [
            b"".as_slice(),
            b"\0",
            b"\0\0",
            b"\0\x02a",
            b"\0\x01ab",
            b"\0\x01a\0\x01b",
            b"\0\x01\n",
            b"\0\x01 ",
            b"\0\x01\0",
            b"\0\x01\xff",
        ] {
            assert!(test_frame(bad).is_err());
        }
        assert!(receive(fs::File::open("/dev/null").unwrap(), Duration::from_secs(1)).is_err());
    }
    #[test]
    fn eof_required_within_deadline() {
        let (reader, mut writer) = io::pipe().unwrap();
        writer.write_all(b"\0\x01a").unwrap();
        assert!(
            receive(
                fs::File::from(std::os::fd::OwnedFd::from(reader)),
                Duration::from_millis(40)
            )
            .is_err()
        );
        drop(writer);
    }
}
