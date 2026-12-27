//! One size-bounded exchange per connection. No automatic retries after dispatch.
use super::*;
use serde::de::DeserializeOwned;
use std::io::Write;

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Request {
    pub app: String,
    pub mapping: String,
    pub operation: Operation,
}
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields, tag = "tool", rename_all = "lowercase")]
pub enum Operation {
    // A legacy per-App primary must never satisfy a group election probe.
    #[serde(rename = "group-probe")]
    Probe,
    // Deployment gate. Answer with the group role only on an exact policy match.
    #[serde(rename = "profile-probe")]
    Profile {
        verify: bool,
        commands: Vec<String>,
    },
    Gh {
        args: Vec<String>,
        origin: String,
    },
    Git {
        repo: String,
        route: String,
        version: String,
        #[serde(default)]
        workflows: bool,
    },
}
#[derive(Serialize, Deserialize, Default)]
#[serde(deny_unknown_fields)]
pub struct Reply {
    pub status: i32,
    pub role: String,
    pub mime: String,
    pub error: String,
}
pub struct Output(pub Reply, pub Vec<u8>, pub Vec<u8>);
pub fn send(mut w: impl Write, h: &impl Serialize, data: &[u8], stderr: &[u8]) -> Result<()> {
    let json = serde_json::to_vec(h)?;
    ensure!(
        json.len() <= 131072 && data.len() + stderr.len() <= OUTPUT,
        "frame too large"
    );
    for len in [json.len(), data.len(), stderr.len()] {
        w.write_all(&(len as u32).to_be_bytes())?;
    }
    w.write_all(&json)?;
    w.write_all(data)?;
    w.write_all(stderr)?;
    w.flush()?;
    Ok(())
}
pub fn recv<T: DeserializeOwned>(mut r: impl Read, limit: usize) -> Result<(T, Vec<u8>, Vec<u8>)> {
    let mut lens = [0; 3];
    for n in &mut lens {
        let mut a = [0; 4];
        r.read_exact(&mut a)?;
        *n = u32::from_be_bytes(a) as usize;
    }
    let [j, o, e] = lens;
    ensure!(
        j <= 131072 && o + e <= limit && (limit != INPUT || e == 0),
        "invalid frame"
    );
    let mut read = |n| -> Result<_> {
        let mut b = vec![0; n];
        r.read_exact(&mut b)?;
        Ok(b)
    };
    Ok((serde_json::from_slice(&read(j)?)?, read(o)?, read(e)?))
}
pub fn nonce() -> Result<String> {
    use ring::rand::SecureRandom;
    let mut b = [0; 24];
    ring::rand::SystemRandom::new()
        .fill(&mut b)
        .map_err(|_| anyhow::anyhow!("randomness unavailable"))?;
    Ok(b.iter().map(|x| format!("{x:02x}")).collect())
}

// Match reqwest's ring backend on Darwin and statically linked musl targets.
// Use TLS 1.3 only for the broker transport. This provider lacks hybrid PQ groups.
#[allow(deprecated)]
pub fn provider() -> std::sync::Arc<rustls::crypto::CryptoProvider> {
    std::sync::Arc::new(rustls::crypto::ring::default_provider())
}
