//! Keys for shipping manifests in Google Cloud KMS.

use google_cloud_kms_v1::client::KeyManagementService;
use google_cloud_kms_v1::model::crypto_key::CryptoKeyPurpose;
use google_cloud_kms_v1::model::crypto_key_version::CryptoKeyVersionAlgorithm;
use google_cloud_kms_v1::model::{CryptoKey, CryptoKeyVersionTemplate, Digest};
use sha2::{Digest as _, Sha256};

const MANIFEST_ALGORITHM: CryptoKeyVersionAlgorithm = CryptoKeyVersionAlgorithm::EcSignSecp256K1Sha256;

fn is_long_term(algorithm: &CryptoKeyVersionAlgorithm) -> bool {
    matches!(
        algorithm,
        CryptoKeyVersionAlgorithm::PqSignMlDsa65 | CryptoKeyVersionAlgorithm::PqSignSlhDsaSha2128S
    )
}

async fn create_key(
    client: &KeyManagementService,
    ring: &str,
    id: &str,
    purpose: CryptoKeyPurpose,
    algorithm: CryptoKeyVersionAlgorithm,
) -> anyhow::Result<CryptoKey> {
    if purpose == CryptoKeyPurpose::AsymmetricSign && !is_long_term(&algorithm) {
        tracing::info!(id, "signatures of this key are checked within a year");
    }
    let template = CryptoKeyVersionTemplate::new().set_algorithm(algorithm);
    let key = CryptoKey::new().set_purpose(purpose).set_version_template(template);
    let request = client.create_crypto_key().set_parent(ring).set_crypto_key_id(id);
    Ok(request.set_crypto_key(key).send().await?)
}

pub async fn install(ring: &str) -> anyhow::Result<()> {
    let client = KeyManagementService::builder().build().await?;
    create_key(
        &client,
        ring,
        "manifests",
        CryptoKeyPurpose::AsymmetricSign,
        MANIFEST_ALGORITHM,
    )
    .await?;
    create_key(
        &client,
        ring,
        "customs-upload",
        CryptoKeyPurpose::AsymmetricDecrypt,
        CryptoKeyVersionAlgorithm::RsaDecryptOaep4096Sha256,
    )
    .await?;
    Ok(())
}

pub async fn sign_manifest(client: &KeyManagementService, version: &str, manifest: &[u8]) -> anyhow::Result<Vec<u8>> {
    let hash = Sha256::digest(manifest);
    let digest = Digest::new().set_sha256(hash.to_vec());
    let response = client
        .asymmetric_sign()
        .set_name(version)
        .set_digest(digest)
        .send()
        .await?;
    Ok(response.signature.to_vec())
}

pub async fn open_upload(client: &KeyManagementService, version: &str, upload: Vec<u8>) -> anyhow::Result<Vec<u8>> {
    let response = client
        .asymmetric_decrypt()
        .set_name(version)
        .set_ciphertext(upload)
        .send()
        .await?;
    Ok(response.plaintext.to_vec())
}

pub async fn retire(client: &KeyManagementService, version: &str) -> anyhow::Result<()> {
    let key = client.get_crypto_key_version().set_name(version).send().await?;
    tracing::warn!(name = %key.name, "version will be destroyed");
    client.destroy_crypto_key_version().set_name(version).send().await?;
    Ok(())
}
