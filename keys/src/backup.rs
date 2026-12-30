//! Backup protected by a recovery phrase (12 or 24 words) – the same format as `ts/src/backup.ts`, versions 1 and 2,
//! shared vectors in `testvectors/regino/backup-words.json`.
//!
//! - Key = HKDF-SHA256(secret, random 16-byte salt, info `<app> backup v1` for 24 words, `<app> backup v1 k128` for 12).
//! - AES-256-GCM with a random 96-bit nonce; AAD `<app>-backup|<version>|<createdAt>` and in version 2 also
//!   `|base64(SHA-256(sorted chunk names joined by newline))`.
//! - Version 2 = the payload refers to chunks next to the backup ([`crate::backup_chunks`]); without chunks version 1.
//!
//! This module works with the fields; the JSON file (base64 of `salt`, `nonce`, `ciphertext`) is written by the app.
//! Backups with a 16-character backup code (versions 3 and 4) are not handled here, see [`crate::backup_code`].

use aes_gcm::aead::{Aead, KeyInit, Payload};
use aes_gcm::Aes256Gcm;
use hkdf::Hkdf;
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use crate::backup_chunks::{valid_app, valid_name};
use crate::{Error, Key};

/// Fields of a backup file (`EncryptedBackup` in TypeScript).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Backup {
    /// 1, or 2 with chunks
    pub version: u32,
    pub created_at: String,
    pub salt: [u8; 16],
    pub nonce: [u8; 12],
    pub ciphertext: Vec<u8>,
    /// version 2: sorted unique chunk names, listed in plain text; version 1: empty
    pub chunks: Vec<String>,
}

/// `format` of the file: `<app>-backup`.
pub fn format_of(app: &str) -> Result<String, Error> {
    if !valid_app(app) {
        return Err(Error::Format);
    }
    Ok(format!("{app}-backup"))
}

fn backup_key(secret: &[u8], salt: &[u8; 16], app: &str) -> Result<Key, Error> {
    let info = match secret.len() {
        32 => format!("{app} backup v1"),
        16 => format!("{app} backup v1 k128"),
        _ => return Err(Error::Format),
    };
    Key::fill(|out| Hkdf::<Sha256>::new(Some(salt), secret).expand(info.as_bytes(), out).map_err(|_| Error::Format))
}

/// Standard base64 of a SHA-256 digest (the crate has no base64 dependency; the input is public).
fn b64_digest(d: &[u8]) -> String {
    const A: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(44);
    for c in d.chunks(3) {
        let n = (u32::from(c[0]) << 16) | (u32::from(*c.get(1).unwrap_or(&0)) << 8) | u32::from(*c.get(2).unwrap_or(&0));
        for i in 0..4 {
            out.push(if i <= c.len() { A[(n >> (18 - 6 * i) & 63) as usize] as char } else { '=' });
        }
    }
    out
}

fn aad(app: &str, version: u32, created_at: &str, chunks: &[String]) -> Result<Vec<u8>, Error> {
    let head = format!("{}|{version}|{created_at}", format_of(app)?);
    Ok(match version {
        1 => head,
        _ => format!("{head}|{}", b64_digest(&Sha256::digest(chunks.join("\n").as_bytes()))),
    }
    .into_bytes())
}

/// Encrypts a payload (UTF-8 JSON). `secret` = 16 B (12 words) or 32 B (24 words); `chunks` = names of the chunks the
/// payload refers to, in any order.
pub fn seal(secret: &[u8], app: &str, created_at: &str, payload: &[u8], chunks: &[String]) -> Result<Backup, Error> {
    let (mut salt, mut nonce) = ([0u8; 16], [0u8; 12]);
    getrandom::fill(&mut salt).map_err(|e| Error::Random(e.to_string()))?;
    getrandom::fill(&mut nonce).map_err(|e| Error::Random(e.to_string()))?;
    seal_with(secret, app, created_at, payload, chunks, salt, nonce)
}

fn seal_with(secret: &[u8], app: &str, created_at: &str, payload: &[u8], chunks: &[String], salt: [u8; 16], nonce: [u8; 12]) -> Result<Backup, Error> {
    let mut list = chunks.to_vec();
    list.sort_unstable();
    list.dedup();
    if !list.iter().all(|c| valid_name(c)) {
        return Err(Error::Format);
    }
    let version = if list.is_empty() { 1 } else { 2 };
    let aad = aad(app, version, created_at, &list)?;
    let key = backup_key(secret, &salt, app)?;
    let ciphertext = Aes256Gcm::new(key.as_bytes().into()).encrypt(&nonce.into(), Payload { msg: payload, aad: &aad }).map_err(|_| Error::Decrypt)?;
    Ok(Backup { version, created_at: created_at.to_string(), salt, nonce, ciphertext, chunks: list })
}

/// Opens a backup of version 1 or 2 and returns its payload. Any other version, a list of chunks that is not the
/// canonical one (sorted, unique) or a secret of another length = [`Error::Format`]; a wrong secret, damage or
/// a changed header = [`Error::Decrypt`].
pub fn open(secret: &[u8], app: &str, b: &Backup) -> Result<Zeroizing<Vec<u8>>, Error> {
    let canonical = b.chunks.windows(2).all(|w| w[0] < w[1]) && b.chunks.iter().all(|c| valid_name(c));
    if !matches!((b.version, b.chunks.is_empty()), (1, true) | (2, _)) || !canonical {
        return Err(Error::Format);
    }
    let aad = aad(app, b.version, &b.created_at, &b.chunks)?;
    let key = backup_key(secret, &b.salt, app)?;
    Aes256Gcm::new(key.as_bytes().into())
        .decrypt(&b.nonce.into(), Payload { msg: &b.ciphertext, aad: &aad })
        .map(Zeroizing::new)
        .map_err(|_| Error::Decrypt)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::Value;

    fn unhex(h: &str) -> Vec<u8> {
        (0..h.len()).step_by(2).map(|i| u8::from_str_radix(&h[i..i + 2], 16).unwrap()).collect()
    }

    fn doc() -> Value {
        serde_json::from_str(include_str!("../../testvectors/regino/backup-words.json")).unwrap()
    }

    fn names(v: &Value) -> Vec<String> {
        v.as_array().unwrap().iter().map(|x| x.as_str().unwrap().to_string()).collect()
    }

    /// The same secret, salt, nonce and payload give the same bytes as TypeScript, and they open.
    #[test]
    fn vectors_made_by_typescript() {
        let d = doc();
        let cases = d["backups"].as_array().unwrap();
        assert_eq!(cases.len(), 4);
        for c in cases {
            let s = |k: &str| c[k].as_str().unwrap();
            let (app, secret, payload) = (s("app"), unhex(s("secret")), s("payload"));
            let b = seal_with(&secret, app, s("createdAt"), payload.as_bytes(), &names(&c["chunks"]), unhex(s("salt")).try_into().unwrap(), unhex(s("nonce")).try_into().unwrap()).unwrap();
            assert_eq!(b.version, c["version"].as_u64().unwrap() as u32);
            assert_eq!(b.ciphertext, unhex(s("ciphertext")));
            assert_eq!(b.chunks, names(&c["sorted"]));
            assert_eq!(open(&secret, app, &b).unwrap().as_slice(), payload.as_bytes());
        }
    }

    #[test]
    fn fresh_salt_and_nonce() {
        let a = seal(&[7; 16], "demo", "2026-12-30T10:00:00Z", b"{}", &[]).unwrap();
        let b = seal(&[7; 16], "demo", "2026-12-30T10:00:00Z", b"{}", &[]).unwrap();
        assert!(a.salt != b.salt && a.nonce != b.nonce && a.ciphertext != b.ciphertext);
        assert_eq!(open(&[7; 16], "demo", &a).unwrap().as_slice(), b"{}");
    }

    #[test]
    fn any_change_is_detected() {
        let (n1, n2) = ("a".repeat(64), "b".repeat(64));
        let good = seal(&[7; 32], "demo", "2026-12-30", b"{\"a\":1}", &[n2.clone(), n1.clone(), n2.clone()]).unwrap();
        assert_eq!((good.version, good.chunks.clone()), (2, vec![n1.clone(), n2.clone()]));
        let bad = |f: &dyn Fn(&mut Backup)| {
            let mut b = good.clone();
            f(&mut b);
            open(&[7; 32], "demo", &b).unwrap_err()
        };
        assert_eq!(bad(&|b| b.created_at = "2026-12-31".into()), Error::Decrypt);
        assert_eq!(bad(&|b| b.salt[0] ^= 1), Error::Decrypt);
        assert_eq!(bad(&|b| b.nonce[0] ^= 1), Error::Decrypt);
        assert_eq!(bad(&|b| b.ciphertext[0] ^= 1), Error::Decrypt);
        assert_eq!(bad(&|b| b.ciphertext.truncate(3)), Error::Decrypt);
        assert_eq!(bad(&|b| drop(b.chunks.pop())), Error::Decrypt);
        assert_eq!(bad(&|b| b.chunks.reverse()), Error::Format);
        assert_eq!(bad(&|b| b.chunks[0] = "../x".into()), Error::Format);
        assert_eq!(bad(&|b| b.version = 1), Error::Format);
        assert_eq!(bad(&|b| b.version = 3), Error::Format);
        assert_eq!(open(&[8; 32], "demo", &good).unwrap_err(), Error::Decrypt);
        assert_eq!(open(&[7; 32], "other", &good).unwrap_err(), Error::Decrypt);
        assert_eq!(open(&[7; 10], "demo", &good).unwrap_err(), Error::Format);
    }

    #[test]
    fn refuses_bad_input() {
        assert_eq!(seal(&[7; 20], "demo", "x", b"{}", &[]).unwrap_err(), Error::Format);
        assert_eq!(seal(&[7; 16], "Demo", "x", b"{}", &[]).unwrap_err(), Error::Format);
        assert_eq!(seal(&[7; 16], "demo", "x", b"{}", &["zz".into()]).unwrap_err(), Error::Format);
    }
}
