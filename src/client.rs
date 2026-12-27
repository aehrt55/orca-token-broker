use super::*;
use rustls::{
    ClientConfig, ClientConnection, RootCertStore, StreamOwned,
    pki_types::{CertificateDer, pem::PemObject},
};
use std::{
    io::{self, Write},
    net::{SocketAddr, TcpStream},
    os::unix::{net::UnixStream, process::CommandExt},
    sync::Arc,
    time::Duration,
};
use wire::{Operation, Output, Reply, Request};

trait Transport: Read + Write {}
impl<T: Read + Write> Transport for T {}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Client {
    pub git: PathBuf,
    gh: PathBuf,
    pub scratch: PathBuf,
    mapping: String,
    socket: Option<PathBuf>,
    #[serde(default)]
    brokers: Vec<SocketAddr>,
    ca: Option<PathBuf>,
    userspace: Option<userspace::Dialer>,
}
impl Client {
    fn request(&self, operation: Operation) -> Result<Request> {
        let app = env::var("GH_BROKER_APP").context("worker must specify GH_BROKER_APP")?;
        ensure!(policy::atom(&app), "missing App");
        Ok(Request {
            app,
            mapping: self.mapping.clone(),
            operation,
        })
    }
    fn local(&self, path: &Path) -> Result<UnixStream> {
        let dir = fs::symlink_metadata(path.parent().context("socket")?)?;
        let meta = fs::symlink_metadata(path)?;
        let uid = unsafe { libc::geteuid() };
        ensure!(
            path.is_absolute()
                && dir.uid() == uid
                && dir.is_dir()
                && dir.mode() & 0o077 == 0
                && meta.uid() == uid
                && meta.mode() & 0o077 == 0,
            "unsafe socket"
        );
        let s = UnixStream::connect(path)?;
        s.set_read_timeout(Some(Duration::from_secs(360)))?;
        s.set_write_timeout(Some(Duration::from_secs(30)))?;
        Ok(s)
    }
    pub fn exchange(&self, op: Operation, data: &[u8]) -> Result<Output> {
        let req = self.request(op)?;
        if let Some(path) = &self.socket {
            ensure!(
                self.brokers.is_empty() && self.userspace.is_none(),
                "choose local socket or Tailnet"
            );
            return exchange(self.local(path)?, &req, data);
        }
        let mut roots = RootCertStore::empty();
        for cert in CertificateDer::pem_file_iter(self.ca.as_ref().context("missing broker CA")?)? {
            roots.add(cert?)?;
        }
        let tls = Arc::new(
            ClientConfig::builder_with_provider(wire::provider())
                .with_protocol_versions(&[&rustls::version::TLS13])?
                .with_root_certificates(roots)
                .with_no_client_auth(),
        );
        // Bind every group probe to the exact App and mapping of this operation.
        let probe = Request {
            app: req.app.clone(),
            mapping: req.mapping.clone(),
            operation: Operation::Probe,
        };
        for &addr in &self.brokers {
            ensure!(
                tail(addr.ip()) && addr.port() >= 1024,
                "expected Tailnet broker"
            );
            let connect = |secs| -> Result<_> {
                let connection = ClientConnection::new(tls.clone(), addr.ip().into())?;
                if let Some(dialer) = &self.userspace {
                    return Ok(StreamOwned::new(
                        connection,
                        Box::new(dialer.connect(addr, secs)?) as Box<dyn Transport>,
                    ));
                }
                let tcp = TcpStream::connect_timeout(&addr, Duration::from_secs(3))?;
                tcp.set_read_timeout(Some(Duration::from_secs(secs)))?;
                tcp.set_write_timeout(Some(Duration::from_secs(30)))?;
                Ok(StreamOwned::new(
                    connection,
                    Box::new(tcp) as Box<dyn Transport>,
                ))
            };
            if !connect(10)
                .and_then(|s| exchange(s, &probe, &[]))
                .is_ok_and(|r| r.0.role == "primary")
            {
                continue;
            }
            // New socket even after a successful probe. Never move on once
            // any part of the operation might have reached a broker.
            let Ok(stream) = connect(360) else {
                continue;
            };
            return exchange(stream, &req, data);
        }
        bail!("no healthy group primary for this App; operation not sent")
    }
}
fn exchange(mut s: impl Read + Write, req: &Request, data: &[u8]) -> Result<Output> {
    wire::send(&mut s, req, data, &[]).context(UNKNOWN)?;
    let (r, out, err) = wire::recv::<Reply>(&mut s, OUTPUT).context(UNKNOWN)?;
    ensure!(r.error.is_empty(), "{}", r.error);
    Ok(Output(r, out, err))
}
pub fn run(tool: String, mut args: Vec<String>) -> Result<i32> {
    let c: Client = config()?;
    if tool == "git" {
        return git::run(&c, args);
    }
    ensure!(tool == "gh", "expected git or gh");
    if args.is_empty()
        || args.len() == 1
            && matches!(
                args[0].as_str(),
                "version" | "--version" | "--help" | "-h" | "help"
            )
    {
        return Err(github::isolated(&c.gh)?.args(args).exec().into());
    }
    let origin = official(&c.git)?
        .args(["remote", "get-url", "origin"])
        .env_remove("GIT_EXEC_PATH")
        .output()
        .ok()
        .filter(|o| o.status.success())
        .map(|o| String::from_utf8_lossy(&o.stdout).trim().into())
        .unwrap_or_default();
    let mut op = Operation::Gh {
        args: std::mem::take(&mut args),
        origin,
    };
    let mut data = vec![];
    if let Some((i, path)) = policy::plan(&op)?.input {
        if path == "-" {
            data = read_limit(io::stdin().lock(), INPUT)?;
        } else {
            data = read_limit(fs::File::open(&path)?, INPUT)?;
            if let Operation::Gh { args, .. } = &mut op {
                args[i] = if args[i].starts_with("--")
                    && args[i].contains('=')
                    && matches!(
                        args[i].split_once('=').unwrap().0,
                        "--body-file" | "--input"
                    ) {
                    format!("{}=-", args[i].split_once('=').unwrap().0)
                } else {
                    "-".into()
                };
            }
        }
    }
    let Output(h, o, e) = c.exchange(op, &data)?;
    io::stdout().write_all(&o)?;
    io::stderr().write_all(&e)?;
    Ok(h.status)
}

// A trusted deployment controller has already bound this invocation to one task.
// Read one typed request only. Never interpret a worker path or command as a local
// executable here. The remote Broker still derives and enforces its own policy.
fn validate_frame(c: &Client, req: &Request, app: &str, commands: &str, body: &[u8]) -> Result<()> {
    ensure!(
        c.socket.is_none() && c.userspace.is_some() && !c.brokers.is_empty(),
        "forward requires a userspace deployment"
    );
    ensure!(
        policy::atom(app) && req.app == app && req.mapping == c.mapping,
        "task binding mismatch"
    );
    let plan = policy::plan(&req.operation)?;
    ensure!(
        commands.split(',').any(|name| name == plan.command),
        "task command denied"
    );
    if matches!(req.operation, Operation::Gh { .. }) {
        ensure!(
            plan.input.map_or(body.is_empty(), |(_, path)| path == "-"),
            "unexpected task input"
        );
    }
    Ok(())
}

pub fn forward() -> Result<i32> {
    let c: Client = config()?;
    let app = env::var("GH_BROKER_APP")?;
    let commands = env::var("GH_BROKER_COMMANDS")?;
    let mut input = io::stdin().lock();
    let (req, body, _) = wire::recv::<Request>(&mut input, INPUT)?;
    ensure!(input.read(&mut [0u8])? == 0, "multiple task requests");
    validate_frame(&c, &req, &app, &commands, &body)?;
    let Output(reply, out, err) = c.exchange(req.operation, &body)?;
    wire::send(io::stdout().lock(), &reply, &out, &err)?;
    Ok(0)
}

#[cfg(test)]
mod task_tests {
    use super::*;
    #[test]
    fn one_task_multiple_repos_explicit_commands() {
        let mut c: Client = serde_json::from_value(serde_json::json!({
            "git":"/usr/bin/git","gh":"/usr/bin/gh","mapping":"pinned","scratch":"/work",
            "userspace":{"cli":"/cli","socket":"/sock","tag":"tag:worker"},
            "brokers":["100.64.1.10:8743"],"ca":"/ca"
        }))
        .unwrap();
        let mut r = Request {
            app: "alpha".into(),
            mapping: "pinned".into(),
            operation: Operation::Gh {
                args: vec!["pr".into(), "list".into(), "-R".into(), "example/a".into()],
                origin: String::new(),
            },
        };
        let allowed = "gh.pr.list,git.read";
        assert!(validate_frame(&c, &r, "alpha", allowed, b"").is_ok());
        assert!(validate_frame(&c, &r, "beta", allowed, b"").is_err());
        assert!(validate_frame(&c, &r, "alpha", allowed, b"unexpected").is_err());
        assert!(validate_frame(&c, &r, "alpha", "gh.pr.list.extra", b"").is_err());
        r.operation = Operation::Git {
            repo: "example/b".into(),
            route: "git-upload-pack".into(),
            version: "version=2".into(),
            workflows: false,
        };
        assert!(validate_frame(&c, &r, "alpha", allowed, b"pack").is_ok());
        r.mapping = "changed".into();
        assert!(validate_frame(&c, &r, "alpha", allowed, b"pack").is_err());
        r.mapping = "pinned".into();
        c.socket = Some("/other".into());
        assert!(validate_frame(&c, &r, "alpha", allowed, b"pack").is_err());
    }
}
