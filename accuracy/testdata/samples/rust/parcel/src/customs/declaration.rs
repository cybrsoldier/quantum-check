use openssl::ec::{EcGroup, EcKey};
use openssl::error::ErrorStack;
use openssl::hash::MessageDigest;
use openssl::nid::Nid;
use openssl::pkey::{PKey, Private};
use openssl::rsa::Rsa;
use openssl::sign::Signer;
use openssl::symm::{decrypt, Cipher};
use serde::Deserialize;

/// One block of customs.toml. Every country asks for something else.
#[derive(Deserialize)]
pub struct Office {
    pub country: String,
    pub digest: String,
}

#[derive(Debug, thiserror::Error)]
pub enum CustomsError {
    #[error("{0}: digest in customs.toml is not known")]
    Digest(String),
    #[error(transparent)]
    Library(#[from] ErrorStack),
}

pub fn load_key(pem: &[u8]) -> Result<PKey<Private>, CustomsError> {
    let rsa = Rsa::private_key_from_pem(pem)?;
    Ok(PKey::from_rsa(rsa)?)
}

pub fn sign(office: &Office, key: &PKey<Private>, xml: &[u8]) -> Result<Vec<u8>, CustomsError> {
    let digest = MessageDigest::from_name(&office.digest)
        .ok_or_else(|| CustomsError::Digest(office.country.clone()))?;
    let mut signer = Signer::new(digest, key)?;
    signer.update(xml)?;
    Ok(signer.sign_to_vec()?)
}

/// For the new customs portal, which opens in spring.
pub fn new_portal_key() -> Result<PKey<Private>, CustomsError> {
    let group = EcGroup::from_curve_name(Nid::BRAINPOOL_P256R1)?;
    Ok(PKey::from_ec_key(EcKey::generate(&group)?)?)
}

/// Tariff lists still arrive the way they did in 2003.
pub fn read_tariffs(file: &[u8], key: &[u8], iv: &[u8]) -> Result<Vec<String>, CustomsError> {
    let plain = decrypt(Cipher::des_ede3_cbc(), key, Some(iv), file)?;
    let text = String::from_utf8_lossy(&plain);
    Ok(text
        .lines()
        .filter(|line| !line.starts_with('#'))
        .map(str::to_owned)
        .collect())
}
