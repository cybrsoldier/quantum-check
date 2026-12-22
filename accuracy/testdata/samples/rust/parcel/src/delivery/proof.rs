use ed25519_dalek::{Signer, SigningKey};
use hmac::{Hmac, Mac};
use rsa::pkcs1v15;
use rsa::pkcs8::DecodePublicKey;
use rsa::signature::Verifier;
use rsa::RsaPublicKey;
use sha2::Sha512;

type NoticeMac = Hmac<Sha512>;

/// What the receiver draws with a finger on the screen of the driver.
pub struct Signature {
    pub strokes: Vec<Vec<(u16, u16)>>,
    pub width: u16,
}

pub struct Proof {
    pub parcel: String,
    pub drawing: Signature,
    pub taken_at: u64,
}

impl Proof {
    fn to_bytes(&self) -> Vec<u8> {
        let mut out = self.parcel.as_bytes().to_vec();
        out.extend_from_slice(&self.taken_at.to_be_bytes());
        for (x, y) in self.drawing.strokes.iter().flatten() {
            out.extend_from_slice(&x.to_be_bytes());
            out.extend_from_slice(&y.to_be_bytes());
        }
        out
    }
}

/// Runs on the handheld once the parcel has been handed over.
pub fn seal(proof: &Proof, device_seed: &[u8; 32]) -> [u8; 64] {
    let device = SigningKey::from_bytes(device_seed);
    device.sign(&proof.to_bytes()).to_bytes()
}

/// Adds the header value that the web shop expects with a delivery notice.
pub fn notice_header(body: &[u8], shop_key: &[u8]) -> Vec<u8> {
    let mut mac = NoticeMac::new_from_slice(shop_key).expect("any length is fine");
    mac.update(body);
    mac.finalize().into_bytes().to_vec()
}

/// Pick-up orders come from the postal service.
pub fn check_pickup(order: &[u8], seal: &[u8], postal_pem: &str) -> bool {
    let Ok(public) = RsaPublicKey::from_public_key_pem(postal_pem) else {
        return false;
    };
    let Ok(seal) = pkcs1v15::Signature::try_from(seal) else {
        return false;
    };
    pkcs1v15::VerifyingKey::<sha2::Sha256>::new(public)
        .verify(order, &seal)
        .is_ok()
}
