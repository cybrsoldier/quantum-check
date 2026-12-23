//! Keys of the vehicle fleet in Azure Key Vault.

use std::sync::Arc;

use azure_identity::DeveloperToolsCredential;
use azure_security_keyvault_keys::models::{
    CreateKeyParameters, CurveName, EncryptionAlgorithm, KeyOperationParameters, KeyType, SignParameters,
    SignatureAlgorithm, VerifyParameters,
};
use azure_security_keyvault_keys::{KeyClient, ResourceExt};
use futures::TryStreamExt;
use sha2::{Digest, Sha384};

pub struct FleetVault {
    keys: Arc<KeyClient>,
}

impl FleetVault {
    pub fn open(vault_url: &str) -> azure_core::Result<Self> {
        let credential = DeveloperToolsCredential::new(None)?;
        let keys = Arc::new(KeyClient::new(vault_url, credential, None)?);
        Ok(Self { keys })
    }

    pub async fn create_keys(&self) -> azure_core::Result<()> {
        let telemetry = CreateKeyParameters {
            kty: Some(KeyType::Rsa),
            key_size: Some(3072),
            ..Default::default()
        };
        self.keys.create_key("telemetry", telemetry.try_into()?, None).await?;

        let mut commands = CreateKeyParameters::default();
        commands.kty = Some(KeyType::EcHsm);
        commands.curve = Some(CurveName::P384);
        self.keys
            .create_key("remote-commands", commands.try_into()?, None)
            .await?;
        Ok(())
    }

    pub async fn wrap_telemetry_key(&self, content_key: &[u8]) -> azure_core::Result<Option<Vec<u8>>> {
        let parameters = KeyOperationParameters {
            algorithm: Some(EncryptionAlgorithm::RsaOaep256),
            value: Some(content_key.to_vec()),
            ..Default::default()
        };
        let wrapped = self
            .keys
            .wrap_key("telemetry", parameters.try_into()?, None)
            .await?
            .into_model()?;
        Ok(wrapped.result)
    }

    pub async fn sign_command(&self, command: &[u8]) -> azure_core::Result<Option<Vec<u8>>> {
        let body = SignParameters {
            algorithm: Some(SignatureAlgorithm::Es384),
            value: Some(Sha384::digest(command).to_vec()),
        };
        Ok(self
            .keys
            .sign("remote-commands", body.try_into()?, None)
            .await?
            .into_model()?
            .result)
    }

    pub async fn check_command(&self, version: &str, digest: Vec<u8>, signature: Vec<u8>) -> azure_core::Result<bool> {
        let body = VerifyParameters {
            algorithm: Some(SignatureAlgorithm::Es384),
            digest: Some(digest),
            signature: Some(signature),
        };
        let answer = self
            .keys
            .verify("remote-commands", version, body.try_into()?, None)
            .await?;
        Ok(answer.into_model()?.value.unwrap_or(false))
    }

    pub async fn key_names(&self) -> azure_core::Result<Vec<String>> {
        let mut names = Vec::new();
        let mut pager = self.keys.list_key_properties(None)?;
        while let Some(key) = pager.try_next().await? {
            names.push(key.resource_id()?.name);
        }
        Ok(names)
    }
}
