//! One pre-created Kubernetes Lease for the whole Broker. Only the Macs can get/update it.
//! Takeover uses elapsed time observing one resourceVersion, never a peer clock.
use super::*;
use base64::{Engine, engine::general_purpose::STANDARD};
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
    target: PathBuf,
    token: PathBuf,
    node: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Target {
    cluster: String,
    region: String,
    account: String,
    url: String,
    namespace: String,
    ca: String,
    lease_name: String,
}

impl Authority {
    pub fn load(&self) -> Result<(Target, String)> {
        let raw = read_limit(private_file(&self.target)?, 64 << 10)?;
        let target: Target = serde_json::from_slice(&raw)?;
        ensure!(
            target.lease_name == "broker-leader"
                && policy::atom(&target.cluster)
                && policy::atom(&target.region)
                && target.account.len() == 12
                && target.account.bytes().all(|v| v.is_ascii_digit())
                && policy::atom(&self.node)
                && self.node.len() <= 48,
            "invalid EKS deployment"
        );
        let mut digest = ring::digest::Context::new(&ring::digest::SHA256);
        digest.update(&raw);
        digest.update(&[0]);
        digest.update(self.node.as_bytes());
        let binding = digest
            .finish()
            .as_ref()
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect();
        Ok((target, binding))
    }
}
pub struct Lease {
    client: Client,
    url: String,
    token: PathBuf,
    holder: String,
    binding: String,
    renewed: Mutex<Option<Instant>>,
    healthy: Mutex<std::collections::BTreeMap<String, Option<Instant>>>,
}
impl Lease {
    pub fn new<'a>(
        local: &Authority,
        c: &Target,
        binding: &str,
        aliases: impl Iterator<Item = &'a String>,
    ) -> Result<Self> {
        let u = reqwest::Url::parse(&c.url)?;
        ensure!(
            u.path() == "/"
                && u.username().is_empty()
                && u.password().is_none()
                && u.host_str().is_some()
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
                .add_root_certificate(reqwest::Certificate::from_pem(&STANDARD.decode(&c.ca)?)?);
        }
        ensure!(
            local.token.is_absolute(),
            "absolute Lease token path required"
        );
        let node = &local.node;
        Ok(Self {
            client: builder.build()?,
            url: format!(
                "{}apis/coordination.k8s.io/v1/namespaces/{}/leases/{}",
                u, c.namespace, c.lease_name
            ),
            token: local.token.clone(),
            binding: binding.to_owned(),
            holder: format!("{node}-{}", wire::nonce()?),
            healthy: Mutex::new(aliases.map(|a| (a.clone(), None)).collect()),
            renewed: Mutex::new(None),
        })
    }
    fn call(&self, body: Option<Value>) -> Result<Value> {
        let r = if let Some(b) = body {
            self.client.put(&self.url).json(&b)
        } else {
            self.client.get(&self.url)
        };
        let mut token = zeroize::Zeroizing::new(String::new());
        private_file(&self.token)?
            .take(65602)
            .read_to_string(&mut token)?;
        let (binding, token) = token.split_once('\n').context("unbound Lease token")?;
        ensure!(binding == self.binding, "different Lease target or node");
        ensure!(
            !token.trim().is_empty() && token.len() <= 65536,
            "invalid Lease credential"
        );
        let r = r.bearer_auth(token.trim()).send()?;
        ensure!(r.status() == 200, "lease unavailable");
        Ok(serde_json::from_slice(&read_limit(r, 1 << 20)?)?)
    }
    fn ready(&self) -> bool {
        let limit = Duration::from_secs(if cfg!(feature = "lab") { 6 } else { 15 });
        let health = self.healthy.lock().unwrap();
        !health.is_empty()
            && health
                .values()
                .all(|stamp| stamp.is_some_and(|t| t.elapsed() < limit))
    }
    fn fresh(&self) -> bool {
        self.ready()
            && self
                .renewed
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
    // Never hold a lease mutex during signer or HTTP work. A stuck health
    // thread expires independently, and a failed check immediately fences us.
    fn health(state: Arc<State>, alias: String) {
        let lease = &state.lease;
        let app = &state.apps[&alias];
        let mut authenticated: Option<Instant> = None;
        let refresh = Duration::from_secs(if cfg!(feature = "lab") { 4 } else { 60 });
        loop {
            let start = Instant::now();
            let ok = if authenticated.is_none_or(|t| t.elapsed() >= refresh) {
                let result = state
                    .github
                    .authenticate(&state.settings, app, Duration::from_secs(3), None)
                    .is_ok();
                authenticated = result.then_some(start);
                result
            } else {
                state.github.sign(app).is_ok()
            };
            if !ok {
                authenticated = None;
                eprintln!("app={alias} signing health unavailable");
            }
            *lease.healthy.lock().unwrap().get_mut(&alias).unwrap() = ok.then_some(start);
            thread::sleep(Duration::from_secs(TTL / 4).saturating_sub(start.elapsed()));
        }
    }
    pub fn monitor(state: Arc<State>) {
        let lease = &state.lease;
        let mut last = (String::new(), Instant::now());
        // Check each signer independently. All must be fresh for the single
        // holder to renew or serve any remote request.
        for alias in state.apps.keys() {
            let check_state = state.clone();
            let check_alias = alias.clone();
            thread::spawn(move || Self::health(check_state, check_alias));
        }
        let mut previous = false;
        loop {
            let tick = Instant::now();
            let mut renew = || -> Result<bool> {
                if !lease.ready() {
                    return Ok(false);
                }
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
                if !lease.ready() {
                    return Ok(false);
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

            if !renew().unwrap_or_else(|_| {
                eprintln!("group cross-machine lease or signing health unavailable");
                false
            }) {
                *lease.renewed.lock().unwrap() = None;
            }
            let current = lease.fresh();
            if previous != current {
                eprintln!("group role={}", if current { "primary" } else { "standby" });
            }
            previous = current;
            thread::sleep(Duration::from_secs(TTL / 4).saturating_sub(tick.elapsed()));
        }
    }
}
