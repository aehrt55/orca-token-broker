//! Broker-only signing boundary. No key, command or provider selection on the wire.
use super::*;
use broker::{App, Settings};
use ring::{rand::SystemRandom, signature};
use std::collections::{BTreeMap, HashSet};
use zeroize::Zeroizing;
mod bitwarden;
mod machine;
pub(crate) use machine::{Credential, startup};
use std::sync::Arc;

pub trait AppSigner: Send + Sync {
    fn sign(&self, message: &[u8]) -> Result<Vec<u8>>;
}

#[cfg(feature = "lab")]
struct Fixture(PathBuf);

#[cfg(feature = "lab")]
impl AppSigner for Fixture {
    fn sign(&self, message: &[u8]) -> Result<Vec<u8>> {
        let der = Zeroizing::new(fs::read(&self.0)?);
        let pair = signature::RsaKeyPair::from_der(&der)
            .map_err(|_| anyhow::anyhow!("RSA key unavailable"))?;
        rsa_sign(&pair, message)
    }
}

fn rsa_sign(pair: &signature::RsaKeyPair, message: &[u8]) -> Result<Vec<u8>> {
    let mut sig = vec![0; pair.public().modulus_len()];
    pair.sign(
        &signature::RSA_PKCS1_SHA256,
        &SystemRandom::new(),
        message,
        &mut sig,
    )
    .map_err(|_| anyhow::anyhow!("signing failed"))?;
    Ok(sig)
}

#[derive(Deserialize)]
#[serde(tag = "provider", rename_all = "lowercase", deny_unknown_fields)]
pub enum Binding {
    #[cfg(feature = "lab")]
    Fixture { alias: String },
    Bitwarden {
        alias: String,
        source: bitwarden::Source,
    },
}

pub type Registry = BTreeMap<String, Box<dyn AppSigner>>;
pub fn registry(
    s: &Settings,
    apps: &BTreeMap<String, App>,
    credential: Credential,
) -> Result<Registry> {
    let mut result = Registry::new();
    let mut ids = HashSet::new();
    let mut pins = HashSet::new();
    let mut domain = None;
    let credential = Arc::new(credential);
    for binding in &s.signers {
        let alias = match binding {
            #[cfg(feature = "lab")]
            Binding::Fixture { alias } => alias,
            Binding::Bitwarden { alias, .. } => alias,
        };
        let _app = apps.get(alias).context("unknown signer alias")?;
        let signer: Box<dyn AppSigner> = match binding {
            #[cfg(feature = "lab")]
            Binding::Fixture { .. } => {
                Box::new(Fixture(s.lab_keys.join(format!("{}.der", _app.id))))
            }
            Binding::Bitwarden { source, .. } => {
                ensure!(
                    *domain.get_or_insert(source.domain()) == source.domain(),
                    "mixed machine credential scope"
                );
                ensure!(
                    ids.insert(&source.secret) && pins.insert(&source.public_sha256),
                    "duplicate signer source"
                );
                Box::new(bitwarden::Signer::new(
                    source.clone(),
                    alias.clone(),
                    s,
                    Arc::clone(&credential),
                )?)
            }
        };
        ensure!(
            result.insert(alias.clone(), signer).is_none(),
            "duplicate signer alias"
        );
    }
    ensure!(
        result.len() == apps.len(),
        "incomplete signer configuration"
    );
    Ok(result)
}
