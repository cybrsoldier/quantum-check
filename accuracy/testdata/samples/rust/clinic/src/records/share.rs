//! Sends a patient record to another clinic of the group.

use aes_gcm::aead::{Aead, AeadCore, KeyInit, OsRng, Payload};
use aes_gcm::Aes256Gcm;
use hkdf::Hkdf;
use p256::{ecdh::EphemeralSecret, EncodedPoint, PublicKey};
use sha2::Sha256;

#[derive(Debug)]
pub enum ShareError {
    BadPartner,
    Failed,
}

pub struct Parcel {
    pub point: Vec<u8>,
    pub nonce: Vec<u8>,
    pub body: Vec<u8>,
}

pub fn send(record: &[u8], patient: &str, partner: &[u8]) -> Result<Parcel, ShareError> {
    let partner = PublicKey::from_sec1_bytes(partner).map_err(|_| ShareError::BadPartner)?;
    let secret = EphemeralSecret::random(&mut OsRng);
    let point = EncodedPoint::from(secret.public_key());
    let shared = secret.diffie_hellman(&partner);

    let mut key = [0u8; 32];
    Hkdf::<Sha256>::new(Some(point.as_bytes()), shared.raw_secret_bytes())
        .expand(b"clinic record v1", &mut key)
        .map_err(|_| ShareError::Failed)?;

    let sealer = Aes256Gcm::new(&key.into());
    let nonce = Aes256Gcm::generate_nonce(&mut OsRng);
    let payload = Payload {
        msg: record,
        aad: patient.as_bytes(),
    };
    let body = sealer
        .encrypt(&nonce, payload)
        .map_err(|_| ShareError::Failed)?;

    Ok(Parcel {
        point: point.as_bytes().to_vec(),
        nonce: nonce.to_vec(),
        body,
    })
}
