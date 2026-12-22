use ring::{digest, hmac, signature};

const TILE: i32 = 64;

/// Picks the bucket for a position on the map.
fn tile_hash(x: i32, y: i32) -> usize {
    ((x / TILE) * 31 + (y / TILE)).unsigned_abs() as usize % 256
}

#[derive(Debug)]
pub enum LevelError {
    NotOurs,
    Damaged,
}

pub struct Level {
    pub name: String,
    pub data: Vec<u8>,
    monsters: Vec<Vec<u32>>,
}

impl Level {
    /// Opens a level that was downloaded from the shop in the game. The index
    /// has 32 bytes for the level, followed by its name.
    pub fn open(
        data: Vec<u8>,
        index: &[u8],
        seal: &[u8],
        studio: &[u8],
    ) -> Result<Self, LevelError> {
        signature::UnparsedPublicKey::new(&signature::ECDSA_P256_SHA256_ASN1, studio)
            .verify(index, seal)
            .map_err(|_| LevelError::NotOurs)?;

        let (want, name) = index.split_at_checked(32).ok_or(LevelError::Damaged)?;
        if digest::digest(&digest::SHA256, &data).as_ref() != want {
            return Err(LevelError::Damaged);
        }
        Ok(Self {
            name: String::from_utf8_lossy(name).into_owned(),
            data,
            monsters: vec![Vec::new(); 256],
        })
    }

    pub fn place(&mut self, monster: u32, x: i32, y: i32) {
        self.monsters[tile_hash(x, y)].push(monster);
    }
}

/// High scores are only taken from a game that knows the season value.
pub fn score_tag(season: &[u8], player: &str, score: u64) -> Vec<u8> {
    let key = hmac::Key::new(hmac::HMAC_SHA256, season);
    let line = format!("{player}:{score}");
    hmac::sign(&key, line.as_bytes()).as_ref().to_vec()
}
