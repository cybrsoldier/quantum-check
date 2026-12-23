use aws_sdk_kms::types::KeySpec;
async fn f(rsa: bool) {
    let spec = if rsa { KeySpec::Rsa2048 } else { KeySpec::EccNistP256 };
    client.create_key().key_spec(spec).send().await;
}
