use rcgen::{KeyPair, PKCS_ED25519, PKCS_ECDSA_P384_SHA384};
use openssl::hash::MessageDigest;
use openssl::nid::Nid;
use openssl::pkey::PKey;
fn a(alg: &'static rcgen::SignatureAlgorithm) {
    let a = KeyPair::generate_for(alg);
    let b = KeyPair::generate(&PKCS_ED25519);
    let c = KeyPair::generate(&PKCS_ECDSA_P384_SHA384);
    let d = KeyPair::generate();
    let e = KeyPair::generate(alg);
    let f = KeyPair::generate_for(&PKCS_ED25519);
    let g = MessageDigest::from_nid(Nid::SHA256);
    let h = MessageDigest::from_nid(n);
    let i = PKey::from_rsa(rsa);
    let j = blake3::Hasher::new_keyed(&k);
    let k = blake3::Hasher::new_derive_key("c");
    let l = blake3::Hasher::new();
    let m = secp256k1::generate_keypair(&mut rng);
}
