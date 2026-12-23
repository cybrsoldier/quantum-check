//! Shared secrets with carriers and long lived seals, both in AWS KMS.

use aws_sdk_kms::primitives::Blob;
use aws_sdk_kms::types::{DataKeySpec, KeyAgreementAlgorithmSpec, KeySpec, KeyUsageType, SigningAlgorithmSpec, Tag};
use aws_sdk_kms::Client;
use hkdf::Hkdf;
use sha2::Sha256;

pub struct CarrierExchange {
    kms: Client,
    exchange_key: String,
}

impl CarrierExchange {
    pub async fn connect(exchange_key: impl Into<String>) -> Self {
        let config = aws_config::load_from_env().await;
        Self {
            kms: Client::new(&config),
            exchange_key: exchange_key.into(),
        }
    }

    pub async fn create_exchange_key(&self) -> anyhow::Result<String> {
        let created = self
            .kms
            .create_key()
            .description("carrier exchange")
            .key_usage(KeyUsageType::KeyAgreement)
            .key_spec(KeySpec::EccNistP256)
            .send()
            .await?;
        let id = created
            .key_metadata()
            .map(|m| m.key_id().to_owned())
            .unwrap_or_default();
        let tag = Tag::builder().tag_key("team").tag_value("carriers").build()?;
        self.kms.tag_resource().key_id(&id).tags(tag).send().await?;
        Ok(id)
    }

    pub async fn create_seal_key(&self, for_audits: bool) -> anyhow::Result<()> {
        let spec = if for_audits { KeySpec::MlDsa87 } else { KeySpec::MlDsa44 };
        let request = self.kms.create_key().key_spec(spec).key_usage(KeyUsageType::SignVerify);
        request.send().await?;
        Ok(())
    }

    pub async fn carrier_key(&self, carrier: &str, public_key: &[u8]) -> anyhow::Result<[u8; 32]> {
        let shared = self
            .kms
            .derive_shared_secret()
            .key_id(&self.exchange_key)
            .key_agreement_algorithm(KeyAgreementAlgorithmSpec::Ecdh)
            .public_key(Blob::new(public_key))
            .send()
            .await?;
        let secret = shared.shared_secret().map(|s| s.as_ref()).unwrap_or_default();

        let mut key = [0u8; 32];
        Hkdf::<Sha256>::new(None, secret)
            .expand(carrier.as_bytes(), &mut key)
            .map_err(|e| anyhow::anyhow!("{e}"))?;
        Ok(key)
    }

    pub async fn seal(&self, key_id: &str, manifest: &[u8]) -> anyhow::Result<Vec<u8>> {
        let signed = self
            .kms
            .sign()
            .key_id(key_id)
            .message(Blob::new(manifest))
            .signing_algorithm(SigningAlgorithmSpec::MlDsaShake256)
            .send()
            .await?;
        Ok(signed.signature().map(|s| s.as_ref().to_vec()).unwrap_or_default())
    }

    pub async fn file_key(&self, storage_key: &str) -> anyhow::Result<(Vec<u8>, Vec<u8>)> {
        let data = self
            .kms
            .generate_data_key()
            .key_id(storage_key)
            .key_spec(DataKeySpec::Aes128)
            .send()
            .await?;
        let plain = data.plaintext().map(|b| b.as_ref().to_vec()).unwrap_or_default();
        let wrapped = data.ciphertext_blob().map(|b| b.as_ref().to_vec()).unwrap_or_default();
        Ok((plain, wrapped))
    }
}
