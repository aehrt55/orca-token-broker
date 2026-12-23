use super::*;
use base64::{
    Engine,
    engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD as B64},
};
use broker::{App, Settings};
use policy::Plan;
use reqwest::blocking::{Client, Response};
use ring::{rand::SystemRandom, signature};
use serde_json::{Value, json};
use std::{io::Write, process::Stdio, thread, time::Duration};
use time::{OffsetDateTime, format_description::well_known::Rfc3339};
use wait_timeout::ChildExt;
use wire::{Operation, Output, Reply};
use zeroize::Zeroizing;
#[cfg(all(target_os = "macos", not(feature = "lab")))]
mod mac {
    use super::*;
    use std::ffi::{CString, c_char};
    unsafe extern "C" {
        fn broker_signature(group: *const c_char) -> i32;
        fn broker_read_key(
            group: *const c_char,
            service: *const c_char,
            account: *const c_char,
            out: *mut u8,
            capacity: usize,
        ) -> usize;
    }
    pub fn check(group: &str) -> Result<()> {
        let group = CString::new(group)?;
        // SAFETY: the bridge borrows the NUL-terminated string only for this call.
        ensure!(
            unsafe { broker_signature(group.as_ptr()) } == 1,
            "missing or unsafe Broker signature or entitlements"
        );
        Ok(())
    }
    pub(super) fn key(s: &Settings, a: &App) -> Result<Zeroizing<Vec<u8>>> {
        let group = CString::new(s.access_group.as_str())?;
        let service = CString::new(format!("{}.signing.v3", s.service_prefix))?;
        let account = CString::new(format!("{}.{}", a.slug, a.id))?;
        let mut der = Zeroizing::new(vec![0; 16384]);
        // SAFETY: input strings and the exclusively borrowed output buffer stay
        // alive across the synchronous call. The bridge checks the capacity.
        let size = unsafe {
            broker_read_key(
                group.as_ptr(),
                service.as_ptr(),
                account.as_ptr(),
                der.as_mut_ptr(),
                der.len(),
            )
        };
        ensure!(
            (1..=der.len()).contains(&size),
            "Keychain unavailable or unexpected attributes"
        );
        der.truncate(size);
        Ok(der)
    }
}
#[cfg(all(target_os = "macos", not(feature = "lab")))]
pub use mac::check as check_signature;
#[cfg(all(target_os = "macos", not(feature = "lab")))]
use mac::key;
#[cfg(feature = "lab")]
fn key(s: &Settings, a: &App) -> Result<Zeroizing<Vec<u8>>> {
    Ok(Zeroizing::new(fs::read(
        s.lab_keys.join(format!("{}.der", a.id)),
    )?))
}
#[cfg(all(not(target_os = "macos"), not(feature = "lab")))]
fn key(_: &Settings, _: &App) -> Result<Zeroizing<Vec<u8>>> {
    bail!("requires macOS Keychain")
}

pub fn sign(s: &Settings, a: &App) -> Result<Zeroizing<String>> {
    let der = key(s, a)?;
    let pair = signature::RsaKeyPair::from_der(&der)
        .map_err(|_| anyhow::anyhow!("RSA key unavailable"))?;
    let now = OffsetDateTime::now_utc().unix_timestamp();
    let claims = json!({"iss":a.client,"iat":now-60,"exp":now+240});
    let msg = format!(
        "{}.{}",
        B64.encode(br#"{"alg":"RS256","typ":"JWT"}"#),
        B64.encode(claims.to_string())
    );
    let mut sig = vec![0; pair.public().modulus_len()];
    pair.sign(
        &signature::RSA_PKCS1_SHA256,
        &SystemRandom::new(),
        msg.as_bytes(),
        &mut sig,
    )
    .map_err(|_| anyhow::anyhow!("signing failed"))?;
    Ok(Zeroizing::new(format!("{msg}.{}", B64.encode(sig))))
}
pub fn http() -> reqwest::blocking::ClientBuilder {
    Client::builder()
        .no_proxy()
        .redirect(reqwest::redirect::Policy::none())
        .retry(reqwest::retry::never())
        .user_agent("gh-broker/1")
        .connect_timeout(Duration::from_secs(5))
        .timeout(Duration::from_secs(30))
}
fn json_response(r: Response, status: u16) -> Result<Value> {
    ensure!(
        r.status() == status,
        "unexpected GitHub status {}",
        r.status()
    );
    Ok(serde_json::from_slice(&read_limit(r, 2 << 20)?)?)
}
#[derive(Debug)]
pub struct RevocationFailure;
impl std::fmt::Display for RevocationFailure {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("revocation unconfirmed")
    }
}
impl std::error::Error for RevocationFailure {}
pub struct Github {
    client: Client,
    api: String,
    git: String,
}
impl Github {
    pub fn new(_s: &Settings) -> Result<Self> {
        #[cfg(feature = "lab")]
        let (api, git) = {
            let addr = _s.lab_http;
            ensure!(addr.ip().is_loopback(), "lab requires loopback");
            (format!("http://{addr}"), format!("http://{addr}"))
        };
        #[cfg(not(feature = "lab"))]
        let (api, git) = ("https://api.github.com".into(), "https://github.com".into());
        Ok(Self {
            client: http().build()?,
            api,
            git,
        })
    }
    fn api(
        &self,
        m: reqwest::Method,
        path: &str,
        token: &str,
    ) -> reqwest::blocking::RequestBuilder {
        self.client
            .request(m, format!("{}{path}", self.api))
            .bearer_auth(token)
            .header("Accept", "application/vnd.github+json")
            .header("X-GitHub-Api-Version", "2022-11-28")
    }
    fn get(&self, path: &str, t: &str) -> Result<Value> {
        json_response(self.api(reqwest::Method::GET, path, t).send()?, 200)
    }
    pub fn authenticate(
        &self,
        s: &Settings,
        a: &App,
        timeout: Duration,
    ) -> Result<Zeroizing<String>> {
        let jwt = sign(s, a)?;
        let read = |path: &str| {
            json_response(
                self.api(reqwest::Method::GET, path, &jwt)
                    .timeout(timeout)
                    .send()?,
                200,
            )
        };
        let who = read("/app")?;
        ensure!(
            who["id"] == a.id && who["slug"] == a.slug && who["owner"]["id"] == s.owner_id,
            "app mismatch"
        );
        let i = read(&format!("/app/installations/{}", a.install))?;
        ensure!(
            i["id"] == a.install
                && i["app_id"] == a.id
                && i["account"]["id"] == s.owner_id
                && i["account"]["login"]
                    .as_str()
                    .is_some_and(|n| n.eq_ignore_ascii_case(&s.owner))
                && i.get("suspended_at") == Some(&Value::Null),
            "installation mismatch"
        );
        Ok(jwt)
    }
    fn scope(&self, s: &Settings, p: &Plan, g: &Value, t: &str) -> Result<()> {
        let mut exact = p.permissions.clone();
        exact.insert("metadata", "read");
        ensure!(
            g["permissions"] == json!(p.permissions) || g["permissions"] == json!(exact),
            "permissions mismatch"
        );
        let expiry = OffsetDateTime::parse(
            g["expires_at"].as_str().context("missing expiry")?,
            &Rfc3339,
        )?;
        ensure!(
            (1..=3660).contains(&(expiry - OffsetDateTime::now_utc()).whole_seconds()),
            "grant lifetime"
        );
        let check = |r: &Value| -> Result<()> {
            let rows = r.as_array().context("missing repositories")?;
            ensure!(
                rows.len() == 1
                    && rows[0]["owner"]["id"] == s.owner_id
                    && rows[0]["full_name"]
                        .as_str()
                        .is_some_and(|n| n.eq_ignore_ascii_case(&p.repo)),
                "wrong repository"
            );
            Ok(())
        };
        if let Some(r) = g.get("repositories") {
            check(r)?;
        }
        let scope = self.get("/installation/repositories", t)?;
        ensure!(scope["total_count"] == 1, "wrong grant count");
        check(&scope["repositories"])
    }
    fn revoke(&self, t: &str) -> Result<()> {
        // Only token cleanup is retried. A lost DELETE response may already
        // mean success, so require positive proof before another attempt.
        for n in 0..3 {
            if n != 0 {
                thread::sleep(Duration::from_millis(400));
            }
            let _ = self
                .api(reqwest::Method::DELETE, "/installation/token", t)
                .timeout(Duration::from_secs(3))
                .send();
            if self
                .api(reqwest::Method::GET, "/installation/repositories", t)
                .timeout(Duration::from_secs(3))
                .send()
                .is_ok_and(|r| r.status() == 401)
            {
                return Ok(());
            }
        }
        bail!("revocation unconfirmed")
    }
    pub fn execute(
        &self,
        s: &Settings,
        a: &App,
        p: &Plan,
        op: &Operation,
        data: Vec<u8>,
        fence: impl Fn() -> Result<()>,
    ) -> Result<Output> {
        let jwt = self.authenticate(s, a, Duration::from_secs(30))?;
        let name = p.repo.split_once('/').context("repo")?.1;
        let mut grant = json_response(
            self.api(
                reqwest::Method::POST,
                &format!("/app/installations/{}/access_tokens", a.install),
                &jwt,
            )
            .json(&json!({"repositories":[name],"permissions":p.permissions}))
            .send()?,
            201,
        )?;
        let Value::String(secret) = grant["token"].take() else {
            bail!("missing grant")
        };
        let token = Zeroizing::new(secret);
        let t = token.as_str();
        let result = (|| {
            ensure!(
                !t.is_empty()
                    && t.bytes()
                        .all(|c| c.is_ascii_alphanumeric() || b"_.-".contains(&c)),
                "bad grant"
            );
            self.scope(s, p, &grant, t)?;
            fence()?;
            let output = match op {
                Operation::Gh { args, .. } => gh(&s.gh, args, &p.repo, t, data)?,
                Operation::Git { route, version, .. } => {
                    self.pack(&p.repo, route, version, t, data)?
                }
                _ => bail!("invalid operation"),
            };
            for needle in [
                t.to_owned(),
                STANDARD.encode(format!("x-access-token:{t}")),
                STANDARD.encode(t),
            ] {
                for stream in [&output.1, &output.2] {
                    ensure!(
                        !stream.windows(needle.len()).any(|w| w == needle.as_bytes()),
                        "credential in response"
                    );
                }
            }
            Ok(output)
        })();
        if self.revoke(t).is_err() {
            eprintln!(
                "revocation UNCONFIRMED app={} repo={} {}",
                a.slug, p.repo, UNKNOWN
            );
            return Err(RevocationFailure.into());
        }
        eprintln!(
            "revoked=401 app={} repo={} command={}",
            a.slug, p.repo, p.command
        );
        result
    }
    fn pack(
        &self,
        repo: &str,
        route: &str,
        version: &str,
        t: &str,
        data: Vec<u8>,
    ) -> Result<Output> {
        let url = format!("{}/{repo}.git/{route}", self.git);
        let (mut r, mime) = if let Some(service) = route.strip_prefix("info/refs?service=") {
            ensure!(data.is_empty(), "unexpected discovery payload");
            (
                self.client.get(url),
                format!("application/x-{service}-advertisement"),
            )
        } else {
            (
                self.client
                    .post(url)
                    .header("Content-Type", format!("application/x-{route}-request"))
                    .body(data),
                format!("application/x-{route}-result"),
            )
        };
        if !version.is_empty() {
            r = r.header("Git-Protocol", version);
        }
        let reply = r
            .basic_auth("x-access-token", Some(t))
            .header("Accept", &mime)
            .timeout(Duration::from_secs(120))
            .send()?;
        ensure!(
            reply.status() == 200
                && reply
                    .headers()
                    .get("Content-Type")
                    .is_some_and(|x| x == mime.as_str()),
            "unexpected smart HTTP response"
        );
        Ok(Output(
            Reply {
                status: 200,
                mime,
                ..Reply::default()
            },
            read_limit(reply, OUTPUT)?,
            vec![],
        ))
    }
}

pub fn isolated(gh: &Path) -> Result<Command> {
    ensure!(
        !Path::new("/var/empty/gh-broker-blank").try_exists()?,
        "isolated gh config unavailable"
    );
    let mut c = official(gh)?;
    c.env_clear().current_dir("/").envs([
        ("HOME", "/var/empty"),
        ("CFFIXED_USER_HOME", "/var/empty"),
        ("PATH", "/usr/bin:/bin"),
        ("LANG", "en_US.UTF-8"),
        ("GH_HOST", "github.com"),
        ("GH_CONFIG_DIR", "/var/empty/gh-broker-blank"),
        ("GH_PROMPT_DISABLED", "1"),
        ("GH_BROWSER", "/usr/bin/false"),
        ("GH_EDITOR", "/usr/bin/false"),
        ("GH_NO_UPDATE_NOTIFIER", "1"),
        ("GH_NO_EXTENSION_UPDATE_NOTIFIER", "1"),
        ("GH_TELEMETRY", "false"),
        ("GIT_CONFIG_GLOBAL", "/dev/null"),
        ("GIT_CONFIG_NOSYSTEM", "1"),
        ("GIT_ALLOW_PROTOCOL", ""),
    ]);
    Ok(c)
}
fn gh(path: &Path, args: &[String], repo: &str, t: &str, data: Vec<u8>) -> Result<Output> {
    let mut child = isolated(path)?
        .args(args)
        .env("GH_TOKEN", t)
        .env("GH_REPO", repo)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()?;
    let mut stdin = child.stdin.take().unwrap();
    let stdout = child.stdout.take().unwrap();
    let stderr = child.stderr.take().unwrap();
    let input = thread::spawn(move || stdin.write_all(&data));
    let out = thread::spawn(move || read_limit(stdout, OUTPUT));
    let err = thread::spawn(move || read_limit(stderr, OUTPUT));
    let status = match child.wait_timeout(Duration::from_secs(180)) {
        Ok(Some(s)) => exit_status(s),
        _ => {
            let _ = child.kill();
            let _ = child.wait();
            bail!("gh interrupted")
        }
    };
    let _ = input.join();
    let stdout = out.join().map_err(|_| anyhow::anyhow!("stdout"))??;
    let stderr = err.join().map_err(|_| anyhow::anyhow!("stderr"))??;
    ensure!(stdout.len() + stderr.len() <= OUTPUT, "output limit");
    Ok(Output(
        Reply {
            status,
            ..Reply::default()
        },
        stdout,
        stderr,
    ))
}
