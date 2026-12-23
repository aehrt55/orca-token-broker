//! A pre-created Kubernetes Lease per alias. Only the Macs can get/update it.
//! Takeover uses elapsed time observing one resourceVersion, never a peer clock.
use super::*;
use broker::State;
use reqwest::blocking::Client;
use serde_json::{Value, json};
use std::{
    sync::{Arc, Mutex},
    thread,
    time::{Duration, Instant},
};
use time::{OffsetDateTime, format_description::well_known::Rfc3339};

const TTL: u64 = if cfg!(feature = "lab") { 4 } else { 20 };
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Authority {
    pub url: String,
    pub namespace: String,
    pub ca: PathBuf,
    pub token: PathBuf,
}
pub struct Lease {
    client: Client,
    url: String,
    token: PathBuf,
    holder: String,
    renewed: Mutex<Option<Instant>>,
}
impl Lease {
    pub fn new(c: &Authority, alias: &str) -> Result<Self> {
        let u = reqwest::Url::parse(&c.url)?;
        ensure!(
            u.path() == "/"
                && u.query().is_none()
                && u.fragment().is_none()
                && policy::atom(&c.namespace),
            "lease endpoint"
        );
        let mut builder = github::http().timeout(Duration::from_secs(3));
        if cfg!(feature = "lab") {
            ensure!(
                u.host_str() == Some("127.0.0.1"),
                "lab Lease requires loopback"
            );
        } else {
            ensure!(u.scheme() == "https", "TLS required");
            builder = builder
                .tls_built_in_root_certs(false)
                .add_root_certificate(reqwest::Certificate::from_pem(&fs::read(&c.ca)?)?);
        }
        Ok(Self {
            client: builder.build()?,
            url: format!(
                "{}apis/coordination.k8s.io/v1/namespaces/{}/leases/gh-broker-{alias}",
                u, c.namespace
            ),
            token: c.token.clone(),
            holder: wire::nonce()?,
            renewed: Mutex::new(None),
        })
    }
    fn call(&self, body: Option<Value>) -> Result<Value> {
        let r = if let Some(b) = body {
            self.client.put(&self.url).json(&b)
        } else {
            self.client.get(&self.url)
        };
        let token = zeroize::Zeroizing::new(fs::read_to_string(&self.token)?);
        let r = r.bearer_auth(token.trim()).send()?;
        ensure!(r.status() == 200, "lease unavailable");
        Ok(serde_json::from_slice(&read_limit(r, 1 << 20)?)?)
    }
    fn fresh(&self) -> bool {
        self.renewed
            .lock()
            .unwrap()
            .is_some_and(|t| t.elapsed() < Duration::from_secs(TTL / 2))
    }
    pub fn confirm(&self) -> Result<()> {
        ensure!(
            self.fresh()
                && self.call(None)?["spec"]["holderIdentity"] == self.holder
                && self.fresh(),
            "standby"
        );
        Ok(())
    }
    pub fn monitor(state: Arc<State>, alias: String) {
        let lease = &state.leases[&alias];
        let app = &state.apps[&alias];
        let mut last = (String::new(), Instant::now());
        let mut health: Option<Instant> = None;
        loop {
            let mut renew = || -> Result<bool> {
                let mut row = lease.call(None)?;
                let version = row["metadata"]["resourceVersion"]
                    .as_str()
                    .filter(|s| !s.is_empty())
                    .context("lease version")?;
                if version != last.0 {
                    last = (version.into(), Instant::now());
                }
                let owner = row["spec"]["holderIdentity"].as_str().unwrap_or_default();
                if !owner.is_empty() && owner != lease.holder {
                    ensure!(
                        row["spec"]["leaseDurationSeconds"] == TTL,
                        "lease TTL differs"
                    );
                    if last.1.elapsed() < Duration::from_secs(TTL) {
                        return Ok(false);
                    }
                }
                if health.is_none_or(|t| t.elapsed() >= Duration::from_secs(60)) {
                    state.github.authenticate(&state.settings, app)?;
                    health = Some(Instant::now());
                } else {
                    github::sign(&state.settings, app)?;
                }
                let start = Instant::now();
                // Kubernetes MicroTime requires six fractional digits.
                let now = OffsetDateTime::now_utc();
                let second = now.replace_nanosecond(0)?.format(&Rfc3339)?;
                let stamp = format!("{}.{:06}Z", second.trim_end_matches('Z'), now.microsecond());
                row["spec"] = json!({"holderIdentity":lease.holder,"leaseDurationSeconds":TTL,
                    "renewTime":stamp});
                let updated = lease.call(Some(row))?;
                ensure!(
                    updated["spec"]["holderIdentity"] == lease.holder,
                    "lost election"
                );
                *lease.renewed.lock().unwrap() = Some(start);
                Ok(true)
            };
            let previous = lease.fresh();
            if !renew().unwrap_or_else(|_| {
                eprintln!("app={alias} cross-machine lease or signing health unavailable");
                false
            }) {
                *lease.renewed.lock().unwrap() = None;
                health = None;
            }
            if previous != lease.fresh() {
                eprintln!(
                    "app={alias} role={}",
                    if lease.fresh() { "primary" } else { "standby" }
                );
            }
            thread::sleep(Duration::from_secs(TTL / 4));
        }
    }
}
