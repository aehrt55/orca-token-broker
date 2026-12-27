use super::*;
use ring::{digest, signature::KeyPair};
use std::{
    io::Write,
    process::Stdio,
    sync::Mutex,
    time::{Duration, Instant},
};
use wait_timeout::ChildExt;

#[derive(Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Source {
    region: String,
    organization: String,
    project: String,
    pub(super) secret: String,
    pub(super) public_sha256: String,
    machine_account: String,
}

fn uuid(s: &str) -> bool {
    s.len() == 36
        && s.bytes().enumerate().all(|(i, c)| {
            if matches!(i, 8 | 13 | 18 | 23) {
                c == b'-'
            } else {
                c.is_ascii_hexdigit() && !c.is_ascii_uppercase()
            }
        })
}

impl Source {
    pub(super) fn domain(&self) -> (&str, &str, &str, &str) {
        (
            &self.region,
            &self.organization,
            &self.project,
            &self.machine_account,
        )
    }
}

pub(super) struct Signer {
    credential: Arc<Credential>,
    alias: String,
    #[cfg(feature = "lab")]
    fixture: PathBuf,
    source: Source,
    cache: Mutex<Option<Cache>>,
}

struct Cache {
    loaded: Instant,
    pair: Option<signature::RsaKeyPair>,
}

impl Signer {
    pub(super) fn new(
        source: Source,
        alias: String,
        _settings: &Settings,
        credential: Arc<Credential>,
    ) -> Result<Self> {
        ensure!(
            matches!(source.region.as_str(), "com" | "eu")
                && uuid(&source.organization)
                && uuid(&source.project)
                && uuid(&source.secret)
                && source.public_sha256.len() == 64
                && source
                    .public_sha256
                    .bytes()
                    .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
                && uuid(&source.machine_account),
            "invalid Bitwarden source"
        );
        Ok(Self {
            alias,
            #[cfg(feature = "lab")]
            fixture: _settings.lab_keys.clone(),
            credential,
            source,
            cache: Mutex::new(None),
        })
    }

    fn fetch(&self, credential: &[u8]) -> Result<signature::RsaKeyPair> {
        let src = &self.source;
        // No executable, module path, endpoint or options supplied by a caller.
        #[cfg(not(feature = "lab"))]
        let script = include_str!("bitwarden.py");
        #[cfg(feature = "lab")]
        let script = concat!(
            include_str!("../../tests/fake_sdk.py"),
            "\n",
            include_str!("bitwarden.py")
        );
        let mut cmd = Command::new("/usr/bin/python3");
        cmd.env_clear()
            .current_dir("/")
            .args([
                "-IBS",
                "-c",
                script,
                &src.region,
                &self.alias,
                &src.organization,
                &src.project,
                &src.secret,
            ])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null());
        #[cfg(feature = "lab")]
        cmd.arg(&self.fixture);
        let mut child = cmd.spawn()?;
        // At most 4096 bytes on a fresh private pipe. Close it before waiting for the SDK.
        if child
            .stdin
            .take()
            .is_none_or(|mut input| input.write_all(credential).is_err())
        {
            let _ = child.kill();
            let _ = child.wait();
            bail!("SDK input unavailable");
        }
        // The helper emits at most 4096 bytes (one pipe buffer), then exits.
        let timeout = Duration::from_secs(if cfg!(feature = "lab") { 2 } else { 8 });
        match child.wait_timeout(timeout) {
            Ok(Some(status)) => ensure!(status.success(), "SDK unavailable"),
            _ => {
                let _ = child.kill();
                let _ = child.wait();
                bail!("SDK timeout")
            }
        }
        let mut der = Zeroizing::new(Vec::with_capacity(4097));
        child
            .stdout
            .take()
            .context("SDK output")?
            .take(4097)
            .read_to_end(&mut der)?;
        ensure!(der.len() <= 4096, "oversized key");
        let pair = signature::RsaKeyPair::from_der(&der)
            .or_else(|_| signature::RsaKeyPair::from_pkcs8(&der))
            .map_err(|_| anyhow::anyhow!("invalid RSA key"))?;
        let pin = digest::digest(&digest::SHA256, pair.public_key().as_ref());
        let hex: String = pin.as_ref().iter().map(|b| format!("{b:02x}")).collect();
        ensure!(hex == src.public_sha256, "unexpected signing key");
        Ok(pair)
    }
}

impl AppSigner for Signer {
    fn sign(&self, message: &[u8]) -> Result<Vec<u8>> {
        // Cache per binding, including a short failure backoff. Never serve stale
        // on refresh error. Rotation requires a new process.
        let mut cache = self
            .cache
            .lock()
            .map_err(|_| anyhow::anyhow!("signer unavailable"))?;
        let ttl = Duration::from_secs(if cfg!(feature = "lab") { 2 } else { 60 });
        let backoff = Duration::from_secs(if cfg!(feature = "lab") { 1 } else { 5 });
        if cache
            .as_ref()
            .is_none_or(|c| c.loaded.elapsed() >= if c.pair.is_some() { ttl } else { backoff })
        {
            *cache = None;
            let pair = self.fetch(self.credential.bytes()).ok();
            *cache = Some(Cache {
                loaded: Instant::now(),
                pair,
            });
        }
        let pair = cache
            .as_ref()
            .and_then(|c| c.pair.as_ref())
            .context("signer unavailable")?;
        rsa_sign(pair, message)
    }
}
