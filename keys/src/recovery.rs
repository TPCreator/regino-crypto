//! Key from a recovery phrase (12 or 24 words) used to wrap the master key.
//!
//! Words <-> bytes conversion is done by `@regino/crypto` (`wordsToSecret`); this module receives
//! the secret itself – 16 bytes (12 words, 128 bits) or 32 bytes (24 words, 256 bits).
//! HKDF-SHA256 turns it into a 256-bit key. The length is part of the context, so 12- and 24-word
//! phrases cannot be confused; the app name separates keys of different apps.
//! [`secret_to_words_sk`] writes a secret back as Slovak words, the same as `secretToWords` in TypeScript.
//! The same computation exists in TypeScript (`recoveryKey`) – a fixed-vector test guards that they match.

use hkdf::Hkdf;
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use crate::{Error, Key};

/// HKDF context, e.g. `demo recovery-key v1 k128`.
fn info(app: &str, secret_len: usize) -> Result<String, Error> {
    let ok_app = (2..=32).contains(&app.len())
        && app.as_bytes()[0].is_ascii_lowercase()
        && app.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit());
    if !ok_app {
        return Err(Error::Format);
    }
    match secret_len {
        16 | 32 => Ok(format!("{app} recovery-key v1 k{}", secret_len * 8)),
        _ => Err(Error::Format),
    }
}

/// Recovery phrase secret -> key for wrapping (`wrap::wrap_key`).
pub fn recovery_key(secret: &[u8], app: &str) -> Result<Key, Error> {
    let info = info(app, secret.len())?;
    Key::fill(|out| Hkdf::<Sha256>::new(None, secret).expand(info.as_bytes(), out).map_err(|_| Error::Format))
}

/// The 2048 Slovak words, one per line – the same list as `ts/src/wordlist-sk.ts` (both sides check one digest,
/// `testvectors/regino/wordlist-sk.json`).
const WORDLIST_SK: &str = include_str!("wordlist-sk.txt");

/// 16 or 32 bytes -> 12 or 24 Slovak words separated by spaces: the secret and the first `length / 4` bits of its
/// SHA-256, 11 bits per word.
pub fn secret_to_words_sk(secret: &[u8]) -> Result<Zeroizing<String>, Error> {
    if !matches!(secret.len(), 16 | 32) {
        return Err(Error::Format);
    }
    let list: Vec<&str> = WORDLIST_SK.lines().collect();
    let mut bytes = Zeroizing::new(Vec::with_capacity(secret.len() + 1));
    bytes.extend_from_slice(secret);
    bytes.push(Sha256::digest(secret)[0]);
    let count = secret.len() * 3 / 4;
    // room for the longest words, so the text is never moved and left behind unwiped
    let mut out = Zeroizing::new(String::with_capacity(count * 32));
    for i in 0..count {
        let index = (i * 11..i * 11 + 11).fold(0usize, |n, bit| n << 1 | usize::from(bytes[bit / 8] >> (7 - bit % 8) & 1));
        if i > 0 {
            out.push(' ');
        }
        out.push_str(list[index]);
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hex(k: &Key) -> String {
        k.as_bytes().iter().map(|b| format!("{b:02x}")).collect()
    }

    #[test]
    fn fixed_vectors_match_typescript() {
        let s16: Vec<u8> = (0..16).collect();
        let s32: Vec<u8> = (0..32).collect();
        assert_eq!(hex(&recovery_key(&s16, "demo").unwrap()), VEC_12);
        assert_eq!(hex(&recovery_key(&s32, "demo").unwrap()), VEC_24);
    }

    #[test]
    fn length_and_app_change_key() {
        let s32: Vec<u8> = (0..32).collect();
        let a = recovery_key(&s32, "demo").unwrap();
        assert!(a != recovery_key(&s32[..16], "demo").unwrap());
        assert!(a != recovery_key(&s32, "other").unwrap());
    }

    #[test]
    fn rejects_bad_length_and_name() {
        assert_eq!(recovery_key(&[0u8; 20], "demo").unwrap_err(), Error::Format);
        for bad in ["", "D", "Demo", "1abc", "de-mo"] {
            assert_eq!(recovery_key(&[0u8; 16], bad).unwrap_err(), Error::Format, "{bad}");
        }
    }

    const VEC_12: &str = "4d5711cad6ba1e73e9417e9b796bce4e2f3e81b4208a436da51eaef046d55b59";
    const VEC_24: &str = "5bb59f517c2278f3c4e392fc31514a57fa04e678ec5edc0d41975d08ae4ac700";

    #[test]
    fn slovak_words_match_typescript() {
        let v: serde_json::Value = serde_json::from_str(include_str!("../../testvectors/regino/wordlist-sk.json")).unwrap();
        // by lines: a checkout on Windows may end them with CRLF, the words are the same
        let words: String = WORDLIST_SK.lines().map(|w| format!("{w}\n")).collect();
        let digest: String = Sha256::digest(words.as_bytes()).iter().map(|b| format!("{b:02x}")).collect();
        assert_eq!(digest, v["sha256"].as_str().unwrap());
        assert_eq!(WORDLIST_SK.lines().count(), 2048);
        assert!(WORDLIST_SK.lines().all(|w| w.len() < 32));
        let doc: serde_json::Value = serde_json::from_str(include_str!("../../testvectors/regino/recovery-en-0.14.0.json")).unwrap();
        for c in doc["codes"].as_array().unwrap() {
            let h = c["secret"].as_str().unwrap();
            let secret: Vec<u8> = (0..h.len()).step_by(2).map(|i| u8::from_str_radix(&h[i..i + 2], 16).unwrap()).collect();
            assert_eq!(secret_to_words_sk(&secret).unwrap().as_str(), c["sk"].as_str().unwrap());
        }
        assert_eq!(secret_to_words_sk(&[0; 10]).unwrap_err(), Error::Format);
    }
}
