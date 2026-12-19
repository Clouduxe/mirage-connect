//! This server's tunnel key. It is made here, stored only in the state directory, and never sent anywhere: the
//! backend only ever sees the public half.

use std::fmt;

use boringtun::x25519::{PublicKey, StaticSecret};

use crate::config::{decode_key, encode_key};

pub struct PrivateKey([u8; 32]);

impl PrivateKey {
    pub fn generate() -> std::io::Result<Self> {
        let mut k = [0u8; 32];
        getrandom::fill(&mut k).map_err(|e| std::io::Error::other(e.to_string()))?;
        // The same clamping `wg genkey` applies, so the stored key is a canonical WireGuard key.
        k[0] &= 248;
        k[31] &= 127;
        k[31] |= 64;
        Ok(Self(k))
    }

    pub fn from_base64(s: &str) -> Option<Self> {
        decode_key(s.trim()).map(Self)
    }

    pub fn to_base64(&self) -> String {
        encode_key(&self.0)
    }

    pub fn bytes(&self) -> &[u8; 32] {
        &self.0
    }

    pub fn secret(&self) -> StaticSecret {
        StaticSecret::from(self.0)
    }

    pub fn public(&self) -> [u8; 32] {
        PublicKey::from(&self.secret()).to_bytes()
    }

    pub fn public_base64(&self) -> String {
        encode_key(&self.public())
    }
}

impl Drop for PrivateKey {
    fn drop(&mut self) {
        for b in self.0.iter_mut() {
            // SAFETY: a plain write to memory this value owns; volatile so it is not optimised away.
            unsafe { std::ptr::write_volatile(b, 0) }
        }
    }
}

impl fmt::Debug for PrivateKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("PrivateKey(..)")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn generated_keys_are_clamped_and_distinct() {
        let a = PrivateKey::generate().unwrap();
        let b = PrivateKey::generate().unwrap();
        assert_ne!(a.bytes(), b.bytes());
        assert_eq!(a.bytes()[0] & 7, 0);
        assert_eq!(a.bytes()[31] & 0xc0, 0x40);
        assert_eq!(PrivateKey::from_base64(&a.to_base64()).unwrap().bytes(), a.bytes());
    }

    #[test]
    fn public_key_matches_wireguard() {
        // RFC 7748 section 6.1 test vector (Alice).
        let sk = PrivateKey::from_base64("dwdtCnMYpX08FsFyUbJmRd9ML4frwJkqsXf7pR25LCo=").unwrap();
        assert_eq!(sk.public_base64(), "hSDwCYkwp1R0i33ctD73Wg2/Og0mOBr066SpjqqbTmo=");
    }

    #[test]
    fn debug_never_prints_the_key() {
        let k = PrivateKey::generate().unwrap();
        assert_eq!(format!("{k:?}"), "PrivateKey(..)");
    }
}
