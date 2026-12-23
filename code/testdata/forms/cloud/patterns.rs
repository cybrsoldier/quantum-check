use aws_sdk_kms::Client;
struct CreateKeyRequest { a: u8 }
impl CreateKeyRequest { fn new() -> CreateKeyRequest { x } }
fn f(m: KeyMetadata) { match m { KeyMetadata { key_spec: KeySpec::Rsa2048, .. } => 1, Other { key_spec: KeySpec::Rsa3072 } => 2, _ => 3 } }
fn spec(k: Kind) -> KeySpec { match k { Kind::A => KeySpec::Rsa4096, Kind::B => KeySpec::EccNistP256 } }
fn g() { client.create_key().key_spec(spec(k)).send(); }
