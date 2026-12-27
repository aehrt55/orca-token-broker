mod broker;
mod client;
mod git;
mod github;
mod lease;
mod policy;
mod signer;
mod userspace;
mod wire;

use anyhow::{Context, Result, bail, ensure};
use serde::{Deserialize, Serialize};
use std::{
    env, fs,
    io::Read,
    os::unix::{fs::MetadataExt, process::ExitStatusExt},
    path::{Path, PathBuf},
    process::{Command, ExitStatus},
};

const INPUT: usize = 32 << 20;
const OUTPUT: usize = 64 << 20;
const UNKNOWN: &str =
    "receipt unknown; inspect GitHub refs, PR or operation state before any retry";

fn read_limit(r: impl Read, limit: usize) -> Result<Vec<u8>> {
    let mut b = Vec::new();
    r.take(limit as u64 + 1).read_to_end(&mut b)?;
    ensure!(b.len() <= limit, "size limit exceeded");
    Ok(b)
}
fn exit_status(s: ExitStatus) -> i32 {
    s.code().unwrap_or_else(|| 128 + s.signal().unwrap_or(0))
}
fn official(p: &Path) -> Result<Command> {
    ensure!(p.is_absolute(), "official binary requires absolute path");
    let a = p.metadata()?;
    let b = env::current_exe()?.metadata()?;
    ensure!(
        a.is_file() && (a.dev(), a.ino()) != (b.dev(), b.ino()),
        "invalid or recursive executable"
    );
    Ok(Command::new(p))
}
fn tail(ip: std::net::IpAddr) -> bool {
    if cfg!(feature = "lab") {
        return ip.is_loopback();
    }
    matches!(ip,std::net::IpAddr::V4(x) if x.octets()[0]==100 && (64..128).contains(&x.octets()[1]))
}
// Check the opened inode. A credential refresher can atomically replace
// the pathname without a metadata/read race or following an unexpected link.
fn private_file(p: &Path) -> Result<fs::File> {
    use std::os::unix::fs::OpenOptionsExt;
    ensure!(p.is_absolute(), "absolute secret path required");
    let f = fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(p)?;
    let m = f.metadata()?;
    ensure!(
        m.is_file() && m.mode() & 0o077 == 0 && [0, unsafe { libc::geteuid() }].contains(&m.uid()),
        "unsafe secret file"
    );
    Ok(f)
}
fn config<T: serde::de::DeserializeOwned>() -> Result<T> {
    let p = PathBuf::from(env::var_os("GH_BROKER_CONFIG").context("missing GH_BROKER_CONFIG")?);
    ensure!(p.is_absolute(), "use absolute config path");
    let meta = fs::symlink_metadata(&p)?;
    ensure!(
        meta.is_file()
            && meta.mode() & 0o022 == 0
            && [0, unsafe { libc::geteuid() }].contains(&meta.uid()),
        "unsafe configuration"
    );
    serde_json::from_slice(&fs::read(p)?).context("invalid configuration")
}
fn run() -> Result<i32> {
    let mut it = env::args();
    let exe = it.next().unwrap();
    let name = Path::new(&exe)
        .file_name()
        .unwrap_or_default()
        .to_str()
        .unwrap_or_default();
    let mut args: Vec<_> = it.collect();
    if name == "git-remote-https" {
        return git::helper(args);
    }
    if matches!(name, "gh" | "git") {
        args.insert(0, name.into());
    }
    let mode = match args.first().map(String::as_str) {
        Some("forward") if args.len() == 1 => return client::forward(),
        Some("broker" | "client") => args.remove(0),
        Some("--help" | "-h") => {
            println!(
                "GH_BROKER_CONFIG=/absolute/config.json gh-broker broker  (requires deployment pipe on stdin)\nGH_BROKER_APP=alias gh-broker client git|gh ARGS...\nOmit mode with GH_BROKER_MODE=broker|client."
            );
            return Ok(0);
        }
        _ => env::var("GH_BROKER_MODE").context("select broker or client")?,
    };
    match mode.as_str() {
        "broker" if args.is_empty() => broker::serve(config()?),
        "client" if !args.is_empty() => client::run(args.remove(0), args),
        _ => bail!("expected broker or client git|gh ARGS..."),
    }
}
fn main() {
    match run() {
        Ok(c) => std::process::exit(c),
        Err(e) => {
            eprintln!("gh-broker: {e}");
            std::process::exit(77)
        }
    }
}

#[cfg(test)]
mod tests;
