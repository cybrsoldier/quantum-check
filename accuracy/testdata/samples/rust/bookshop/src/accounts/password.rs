use argon2::password_hash::{rand_core::OsRng, PasswordHash, SaltString};
use argon2::{Argon2, PasswordHasher, PasswordVerifier};
use pbkdf2::pbkdf2_hmac;
use sha2::Sha256;
use subtle::ConstantTimeEq;

const OLD_ROUNDS: u32 = 150_000;

#[derive(Debug, thiserror::Error)]
pub enum LoginError {
    #[error("wrong email or password")]
    Mismatch,
    #[error("stored value cannot be read: {0}")]
    Stored(String),
}

/// A row of the `customers` table.
pub enum Stored {
    /// Accounts from before the move to the new shop.
    Old {
        salt: Vec<u8>,
        value: [u8; 32],
    },
    Current(String),
}

pub fn store(password: &str) -> Result<Stored, LoginError> {
    let salt = SaltString::generate(&mut OsRng);
    let argon2 = Argon2::default();
    match argon2.hash_password(password.as_bytes(), &salt) {
        Ok(value) => Ok(Stored::Current(value.to_string())),
        Err(e) => Err(LoginError::Stored(e.to_string())),
    }
}

/// Returns the new row when the stored one should be replaced.
pub fn login(password: &str, stored: &Stored) -> Result<Option<Stored>, LoginError> {
    match stored {
        Stored::Old { salt, value } => {
            let mut out = [0u8; 32];
            pbkdf2_hmac::<Sha256>(password.as_bytes(), salt, OLD_ROUNDS, &mut out);
            if !bool::from(out.ct_eq(value)) {
                return Err(LoginError::Mismatch);
            }
            store(password).map(Some)
        }
        Stored::Current(text) => {
            let parsed = PasswordHash::new(text).map_err(|e| LoginError::Stored(e.to_string()))?;
            Argon2::default()
                .verify_password(password.as_bytes(), &parsed)
                .map_err(|_| LoginError::Mismatch)?;
            Ok(None)
        }
    }
}
