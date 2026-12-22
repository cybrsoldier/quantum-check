use std::fs;
use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

use jsonwebtoken::{decode, encode, Algorithm, DecodingKey, EncodingKey, Header, Validation};
use serde::{Deserialize, Serialize};

const AUDIENCE: &str = "https://shop.example.com";
const LIFETIME_SECS: u64 = 15 * 60;
const SESSION_ALG: Algorithm = Algorithm::ES256;

#[derive(Debug, Serialize, Deserialize)]
pub struct Session {
    pub sub: String,
    pub aud: String,
    pub exp: u64,
    pub basket: Option<String>,
}

pub struct Sessions {
    encoding: EncodingKey,
    decoding: DecodingKey,
}

impl Sessions {
    pub fn load(dir: &Path) -> anyhow::Result<Self> {
        let private = fs::read(dir.join("session.pem"))?;
        let public = fs::read(dir.join("session.pub.pem"))?;
        Ok(Self {
            encoding: EncodingKey::from_ec_pem(&private)?,
            decoding: DecodingKey::from_ec_pem(&public)?,
        })
    }

    pub fn start(&self, customer: &str, basket: Option<String>) -> anyhow::Result<String> {
        let now = SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs();
        let session = Session {
            sub: customer.to_owned(),
            aud: AUDIENCE.to_owned(),
            exp: now + LIFETIME_SECS,
            basket,
        };
        let header = Header::new(SESSION_ALG);
        Ok(encode(&header, &session, &self.encoding)?)
    }

    pub fn check(&self, value: &str) -> anyhow::Result<Session> {
        let mut rules = Validation::new(SESSION_ALG);
        rules.set_audience(&[AUDIENCE]);
        rules.leeway = 30;
        let data = decode::<Session>(value, &self.decoding, &rules)?;
        Ok(data.claims)
    }
}
