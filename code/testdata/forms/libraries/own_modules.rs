use crate::crypto::des;
use crate::crypto::rc4;
use super::ciphers::blowfish::Blowfish;
fn a() {
    let a = des::Des::new(k);
    let b = rc4::Rc4::new(k);
    let c = Blowfish::new(k);
}
