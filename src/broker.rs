use super::*;
use github::Github;
use lease::{Authority, Lease};
use rustls::{
    ServerConfig, ServerConnection, StreamOwned,
    pki_types::{CertificateDer, PrivateKeyDer, pem::PemObject},
};
use std::process::Stdio;
use std::{
    collections::{BTreeMap, HashSet},
    io::Write,
    net::{SocketAddr, TcpListener},
    os::unix::{
        fs::{FileTypeExt, OpenOptionsExt, PermissionsExt},
        net::{UnixListener, UnixStream},
    },
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
    thread,
    time::Duration,
};
use wait_timeout::ChildExt;
use wire::{Operation, Output, Reply, Request};

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct App {
    pub alias: String,
    pub slug: String,
    pub client: String,
    pub id: u64,
    pub install: u64,
}
// A list (including []) never opts in to installation-wide discovery.
// Reject missing, null, wildcard, object and unknown modes at deserialization.
enum Repositories {
    List(Vec<String>),
    Installation,
}

impl<'de> Deserialize<'de> for Repositories {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> std::result::Result<Self, D::Error> {
        #[derive(Deserialize)]
        #[serde(untagged)]
        enum Input {
            List(Vec<String>),
            Mode(String),
        }
        match Input::deserialize(d)? {
            Input::List(names) => Ok(Self::List(names)),
            Input::Mode(mode) if mode == "installation" => Ok(Self::Installation),
            _ => Err(serde::de::Error::custom("unknown repository policy")),
        }
    }
}

impl Repositories {
    fn allows(&self, owner: &str, repo: &str) -> bool {
        match self {
            Self::List(names) => names.iter().any(|name| name == repo),
            // policy::plan has already canonicalized the full owner/name.
            // GitHub must still confirm membership before each mint.
            Self::Installation => repo
                .split_once('/')
                .is_some_and(|(org, _)| org.eq_ignore_ascii_case(owner)),
        }
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Settings {
    pub owner: String,
    pub owner_id: u64,
    pub signers: Vec<signer::Binding>,
    apps: PathBuf,
    mapping: String,
    repos: Repositories,
    commands: BTreeMap<String, bool>,
    #[serde(default)]
    local_commands: BTreeMap<String, bool>,
    #[serde(default)]
    verify: bool,
    pub gh: PathBuf,
    socket: PathBuf,
    listen: SocketAddr,
    cert: PathBuf,
    tls_key: PathBuf,
    tailscale: PathBuf,
    tag: String,
    lease: Authority,
    #[cfg(feature = "lab")]
    pub lab_http: SocketAddr,
    #[cfg(feature = "lab")]
    pub lab_keys: PathBuf,
}
fn profile_matches(
    enabled: &BTreeMap<String, bool>,
    local: &BTreeMap<String, bool>,
    names: &[String],
) -> bool {
    !names.is_empty()
        && names.len() == enabled.len()
        && names.len() == local.len()
        && names.iter().collect::<HashSet<_>>().len() == names.len()
        && names
            .iter()
            .all(|n| enabled.get(n) == Some(&true) && local.get(n) == Some(&false))
}
impl Settings {
    pub fn installation_scoped(&self) -> bool {
        matches!(self.repos, Repositories::Installation)
    }
}
pub struct State {
    pub settings: Settings,
    pub github: Github,
    pub apps: BTreeMap<String, App>,
    pub lease: Lease,
}
impl State {
    fn init(s: Settings) -> Result<Self> {
        ensure!(
            cfg!(any(target_os = "macos", feature = "lab")),
            "broker requires macOS"
        );
        ensure!(policy::atom(&s.owner) && s.owner_id > 0, "invalid account");
        ensure!(
            tail(s.listen.ip()) && s.listen.port() >= 1024 && s.tag.starts_with("tag:"),
            "invalid listener"
        );
        let credential = signer::startup()?;
        official(&s.gh)?;
        official(&s.tailscale)?;
        if let Repositories::List(names) = &s.repos {
            for r in names {
                ensure!(
                    policy::repo(r)? == *r && r.starts_with(&format!("{}/", s.owner)),
                    "invalid allowed repository"
                );
            }
        }
        let data = fs::read(&s.apps)?;
        let hash = ring::digest::digest(&ring::digest::SHA256, &data);
        let digest: String = hash.as_ref().iter().map(|b| format!("{b:02x}")).collect();
        ensure!(s.mapping == digest, "app mapping mismatch");
        let mut apps = BTreeMap::new();
        let (target, binding) = s.lease.load()?;
        let mut ids = HashSet::new();
        let mut installs = HashSet::new();
        let mut clients = HashSet::new();
        let mut slugs = HashSet::new();
        for a in serde_json::from_slice::<Vec<App>>(&data)? {
            ensure!(
                policy::atom(&a.alias)
                    && a.alias
                        .bytes()
                        .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
                    && policy::atom(&a.client)
                    && policy::atom(&a.slug)
                    && a.id > 0
                    && a.install > 0
                    && ids.insert(a.id)
                    && installs.insert(a.install)
                    && clients.insert(a.client.clone())
                    && slugs.insert(a.slug.clone()),
                "invalid or duplicate App"
            );
            ensure!(apps.insert(a.alias.clone(), a).is_none(), "duplicate alias");
        }
        ensure!(!apps.is_empty(), "at least one App is required");
        let lease = Lease::new(&s.lease, &target, &binding, apps.keys())?;
        Ok(Self {
            github: Github::new(&s, &apps, credential)?,
            settings: s,
            apps,
            lease,
        })
    }
    fn allowed(&self, peer: SocketAddr) -> Result<()> {
        ensure!(tail(peer.ip()), "not Tailnet");
        let mut child = official(&self.settings.tailscale)?
            .env("TAILSCALE_BE_CLI", "1")
            .args(["whois", "--json", &peer.to_string()])
            .stdin(Stdio::null())
            .stderr(Stdio::null())
            .stdout(Stdio::piped())
            .spawn()?;
        let stdout = child.stdout.take().context("whois")?;
        let reader = thread::spawn(move || read_limit(stdout, 1 << 20));
        let status = match child.wait_timeout(Duration::from_secs(3)) {
            Ok(Some(status)) => status,
            _ => {
                let _ = child.kill();
                let _ = child.wait();
                bail!("whois unavailable")
            }
        };
        let v: serde_json::Value = serde_json::from_slice(
            &reader
                .join()
                .map_err(|_| anyhow::anyhow!("whois unavailable"))??,
        )?;
        ensure!(
            status.success()
                && v["Node"]["Tags"]
                    .as_array()
                    .is_some_and(|tags| tags.iter().any(|t| t == &self.settings.tag)),
            "not admitted"
        );
        Ok(())
    }
    fn handle(&self, req: Request, body: Vec<u8>, remote: Option<SocketAddr>) -> Result<Output> {
        let s = &self.settings;
        ensure!(req.mapping == s.mapping, "wrong mapping");
        let app = self.apps.get(&req.app).context("unsupported App")?;
        let lease = &self.lease;
        if let Operation::Profile { verify, commands } = &req.operation {
            ensure!(
                remote.is_some()
                    && *verify == s.verify
                    && s.installation_scoped()
                    && profile_matches(&s.commands, &s.local_commands, commands),
                "unexpected profile"
            );
        }
        if matches!(req.operation, Operation::Probe | Operation::Profile { .. }) {
            ensure!(body.is_empty(), "bad probe");
            let role = if remote.is_none() {
                "local"
            } else if lease.confirm().is_ok() {
                "primary"
            } else {
                "standby"
            };
            return Ok(Output(
                Reply {
                    role: role.into(),
                    ..Reply::default()
                },
                vec![],
                vec![],
            ));
        }
        let p = policy::plan(&req.operation)?;
        ensure!(s.repos.allows(&s.owner, &p.repo), "repository denied");
        let local = remote
            .is_none()
            .then(|| s.local_commands.get(&p.command))
            .flatten();
        ensure!(
            local.or_else(|| s.commands.get(&p.command)) == Some(&true),
            "command denied"
        );
        match &req.operation {
            Operation::Gh { .. } => {
                ensure!(
                    p.input
                        .as_ref()
                        .map_or(body.is_empty(), |(_, name)| name == "-"),
                    "broker cannot read worker files"
                );
                ensure!(
                    !s.verify || !p.permissions.values().any(|&v| v == "write"),
                    "verification mode"
                );
            }
            Operation::Git { route, .. } => {
                ensure!(
                    !s.verify || route != "git-receive-pack",
                    "verification mode"
                );
                ensure!(
                    !route.starts_with("info/") || body.is_empty(),
                    "discovery body"
                );
            }
            _ => bail!("invalid operation"),
        }
        if remote.is_some() {
            lease.confirm()?;
        }
        self.github
            .execute(s, app, &p, &req.operation, body, || {
                if let Some(peer) = remote {
                    self.allowed(peer)?;
                    lease.confirm()?;
                }
                Ok(())
            })
            .context(UNKNOWN)
    }
    fn exchange(&self, mut conn: impl Read + Write, remote: Option<SocketAddr>) -> Result<()> {
        let (req, body, _) = wire::recv::<Request>(&mut conn, INPUT)?;
        let Output(h, o, e) = self.handle(req, body, remote).unwrap_or_else(|err| {
            // Never serialize library errors, child environments or upstream bodies.
            let reason = if err.is::<github::RevocationFailure>() {
                format!("revocation unconfirmed; {UNKNOWN}")
            } else if err.to_string() == UNKNOWN {
                format!("operation failed; {UNKNOWN}")
            } else {
                "App, operation, role or repository not authorized".into()
            };
            Output(
                Reply {
                    status: 77,
                    error: reason,
                    ..Reply::default()
                },
                vec![],
                vec![],
            )
        });
        wire::send(conn, &h, &o, &e)
    }
}
struct Permit(Arc<AtomicUsize>);
impl Drop for Permit {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::SeqCst);
    }
}

fn transient(error: &std::io::Error) -> bool {
    use std::io::ErrorKind::*;
    matches!(
        error.kind(),
        Interrupted
            | WouldBlock
            | ConnectionAborted
            | ConnectionReset
            | AddrNotAvailable
            | AddrInUse
            | TimedOut
    ) || matches!(
        error.raw_os_error(),
        Some(
            libc::ENFILE
                | libc::EMFILE
                | libc::ENOBUFS
                | libc::ENOMEM
                | libc::ENETDOWN
                | libc::EPROTO
        )
    )
}

fn bind<T>(mut open: impl FnMut() -> std::io::Result<T>) -> std::io::Result<T> {
    let mut delay = Duration::from_millis(50);
    loop {
        match open() {
            Err(e) if transient(&e) => {
                eprintln!("listener bind delayed ({:?})", e.kind());
                thread::sleep(delay);
                delay = (delay * 2).min(Duration::from_secs(5));
            }
            result => return result,
        }
    }
}
fn accept<T>(mut next: impl FnMut() -> std::io::Result<T>) -> T {
    loop {
        match next() {
            Ok(connection) => return connection,
            Err(e) => {
                eprintln!("listener accept failed ({:?})", e.kind());
                thread::sleep(Duration::from_millis(if transient(&e) { 50 } else { 1000 }));
            }
        }
    }
}

fn dispatch(count: &Arc<AtomicUsize>, f: impl FnOnce() -> Result<()> + Send + 'static) {
    if count
        .try_update(Ordering::SeqCst, Ordering::SeqCst, |n| {
            (n < 12).then_some(n + 1)
        })
        .is_err()
    {
        return;
    }
    let permit = Permit(count.clone());
    if thread::Builder::new()
        .spawn(move || {
            let _permit = permit;
            if f().is_err() {
                eprintln!("connection rejected or interrupted");
            }
        })
        .is_err()
    {
        eprintln!("connection worker unavailable");
    }
}
fn start(settings: Settings) -> Result<State> {
    // No core dumps, sockets private even during bind.
    unsafe {
        libc::umask(0o077);
        ensure!(
            libc::setrlimit(
                libc::RLIMIT_CORE,
                &libc::rlimit {
                    rlim_cur: 0,
                    rlim_max: 0
                }
            ) == 0,
            "core dumps"
        );
    }
    State::init(settings)
}

pub fn serve(settings: Settings) -> Result<i32> {
    let state = Arc::new(start(settings)?);
    let s = &state.settings;
    let tls = Arc::new(
        ServerConfig::builder_with_provider(wire::provider())
            .with_protocol_versions(&[&rustls::version::TLS13])?
            .with_no_client_auth()
            .with_single_cert(
                CertificateDer::pem_file_iter(&s.cert)?.collect::<std::result::Result<_, _>>()?,
                PrivateKeyDer::from_pem_reader(private_file(&s.tls_key)?)?,
            )?,
    );
    let dir = fs::symlink_metadata(s.socket.parent().context("socket path")?)?;
    ensure!(
        s.socket.is_absolute()
            && dir.is_dir()
            && dir.uid() == unsafe { libc::geteuid() }
            && dir.mode() & 0o077 == 0,
        "socket requires private directory"
    );
    // A killed service leaves a filesystem socket behind. Serialize restarts
    // and only unlink our own refused socket in the private run directory.
    let lock = fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(false)
        .custom_flags(libc::O_NOFOLLOW)
        .mode(0o600)
        .open(s.socket.with_added_extension("lock"))?;
    lock.try_lock().context("another local broker is running")?;
    if let Ok(meta) = fs::symlink_metadata(&s.socket) {
        ensure!(
            meta.file_type().is_socket()
                && meta.uid() == unsafe { libc::geteuid() }
                && UnixStream::connect(&s.socket)
                    .is_err_and(|e| e.kind() == std::io::ErrorKind::ConnectionRefused),
            "socket path already in use"
        );
        fs::remove_file(&s.socket)?;
    }
    let unix = bind(|| UnixListener::bind(&s.socket))?;
    fs::set_permissions(&s.socket, fs::Permissions::from_mode(0o600))?;
    let timeout = Some(Duration::from_secs(30));
    let local = state.clone();
    thread::spawn(move || {
        let limit = Arc::new(AtomicUsize::new(0));
        loop {
            let (conn, _) = accept(|| unix.accept());
            let state = local.clone();
            dispatch(&limit, move || {
                conn.set_read_timeout(timeout)?;
                conn.set_write_timeout(timeout)?;
                state.exchange(conn, None)
            });
        }
    });
    // Serve local work while waiting for the Tailnet interface. A node
    // without a listening TCP socket cannot acquire or renew a lease.
    let tcp = bind(|| TcpListener::bind(s.listen))?;
    {
        let state = state.clone();
        thread::spawn(move || Lease::monitor(state));
    }
    let limit = Arc::new(AtomicUsize::new(0));
    loop {
        let (conn, _) = accept(|| tcp.accept());
        let state = state.clone();
        let tls = tls.clone();
        dispatch(&limit, move || {
            let peer = conn.peer_addr()?;
            state.allowed(peer)?;
            conn.set_read_timeout(timeout)?;
            conn.set_write_timeout(timeout)?;
            let stream = StreamOwned::new(ServerConnection::new(tls)?, conn);
            state.exchange(stream, Some(peer))
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn profile_probe_requires_exact_remote_only_permissions() {
        let names = vec!["git.read".to_string(), "gh.api".to_string()];
        let yes = BTreeMap::from([(names[0].clone(), true), (names[1].clone(), true)]);
        let no = BTreeMap::from([(names[0].clone(), false), (names[1].clone(), false)]);
        assert!(profile_matches(&yes, &no, &names));
        assert!(!profile_matches(&yes, &yes, &names));
        assert!(!profile_matches(&yes, &no, &names[..1]));
        assert!(!profile_matches(
            &yes,
            &no,
            &[names[0].clone(), names[0].clone()]
        ));
    }
    #[test]
    fn repository_scope_is_explicit() {
        let parse = serde_json::from_str::<Repositories>;
        for bad in [
            "null",
            "42",
            "true",
            r#""*""#,
            r#""all""#,
            r#"{"installation":null}"#,
            r#""INSTALLATION""#,
        ] {
            assert!(parse(bad).is_err());
        }
        assert!(!parse("[]").unwrap().allows("demo", "demo/project"));
        let old = parse(r#"["demo/project"]"#).unwrap();
        assert!(old.allows("demo", "demo/project"));
        assert!(!old.allows("demo", "demo/second"));
        let installed = parse(r#""installation""#).unwrap();
        assert!(installed.allows("Demo", "demo/second"));
        assert!(!installed.allows("demo", "demo-other/project"));
    }
    #[test]
    fn listener_recovers() {
        let mut n = 0;
        let result = bind(|| {
            n += 1;
            if n == 1 {
                Err(std::io::ErrorKind::AddrNotAvailable.into())
            } else {
                Ok(3)
            }
        })
        .unwrap();
        assert_eq!(result, 3);
        assert!(bind::<()>(|| Err(std::io::ErrorKind::PermissionDenied.into())).is_err());
        let mut errors = [libc::EMFILE, libc::ECONNABORTED, libc::ECONNRESET].into_iter();
        assert_eq!(
            accept(|| errors
                .next()
                .map_or(Ok(7), |e| Err(std::io::Error::from_raw_os_error(e)))),
            7
        );
    }
    #[test]
    fn permit_returned_on_unwind() {
        let n = Arc::new(AtomicUsize::new(1));
        let _ = std::panic::catch_unwind(|| {
            let _permit = Permit(n.clone());
            panic!("test unwind")
        });
        assert_eq!(n.load(Ordering::SeqCst), 0);
    }
}
