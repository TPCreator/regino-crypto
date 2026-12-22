//! Chunk folder of backups (large files, `regino_keys::backup_chunks`, `ts/src/backupChunks.ts`):
//! one file `<name>.rgb` per chunk, shared by all backups in the directory.
//!
//! Order that survives a power cut at any moment:
//! 1. every chunk is written as `<name>.rgb.tmp`, `fsync`, renamed, the folder `fsync`-ed ([`put_chunk`]);
//!    a chunk that already exists intact is skipped (same name = same content), so an interrupted backup
//!    resumes where it stopped ([`put_chunk_verified`] opens the existing file to tell);
//! 2. the backup itself (the manifest, `backups::write_backup`) is written **last** and lists its chunks
//!    in plain text (`chunks`, bound in its AAD);
//! 3. [`gc_chunks`] deletes chunks no backup lists and leftover `.tmp` files – only those older than
//!    `min_age` (the app uses one day), so chunks of a backup being written right now are never touched.

use crate::backups::{list_backups, BackupError};
use serde::de::{Deserialize, Deserializer, IgnoredAny, MapAccess, SeqAccess, Visitor};
use std::collections::HashSet;
use std::fs;
use std::io::{BufReader, Read, Write};
use std::marker::PhantomData;
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime};

pub const CHUNK_EXT: &str = "rgb";

fn valid_name(name: &str) -> bool {
    name.len() == 64 && name.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

fn chunk_path(chunk_dir: &Path, name: &str) -> Result<PathBuf, BackupError> {
    if !valid_name(name) {
        return Err(BackupError::BadName(name.to_string()));
    }
    Ok(chunk_dir.join(format!("{name}.{CHUNK_EXT}")))
}

/// Whether the chunk is already in the folder (an earlier backup, or before an interruption).
pub fn has_chunk(chunk_dir: &Path, name: &str) -> Result<bool, BackupError> {
    Ok(chunk_path(chunk_dir, name)?.is_file())
}

/// Writes a sealed chunk durably; returns `false` when exactly these bytes were already there (nothing written).
///
/// An existing file of another size (truncated, empty – 0.13.4) or with other bytes of the same size
/// (a flipped bit, a sync glitch – 0.15.1) is written again, so a damaged chunk is not referenced by every
/// later backup. For copying a chunk (the same bytes) this is exact. A chunk sealed again from the same
/// content has a new nonce, so its bytes differ from an intact file – use [`put_chunk_verified`] with a
/// check that opens the existing file, to keep an intact one instead of rewriting it.
pub fn put_chunk(chunk_dir: &Path, name: &str, blob: &[u8]) -> Result<bool, BackupError> {
    let target = chunk_path(chunk_dir, name)?;
    let same = fs::metadata(&target).is_ok_and(|m| m.is_file() && m.len() == blob.len() as u64) && fs::read(&target).is_ok_and(|old| old == blob);
    if same {
        return Ok(false);
    }
    write_chunk(chunk_dir, name, &target, blob)
}

/// [`put_chunk`] that keeps an existing file when `intact(existing bytes)` says so (e.g.
/// `|b| keys.open(name, b).is_ok()` with `regino_keys::backup_chunks::BackupChunkKeys`, which also checks
/// the name against the content) and writes `blob` otherwise. Returns `false` when it kept the file.
pub fn put_chunk_verified(chunk_dir: &Path, name: &str, blob: &[u8], intact: impl FnOnce(&[u8]) -> bool) -> Result<bool, BackupError> {
    let target = chunk_path(chunk_dir, name)?;
    if target.is_file() && fs::read(&target).is_ok_and(|old| intact(&old)) {
        return Ok(false);
    }
    write_chunk(chunk_dir, name, &target, blob)
}

fn write_chunk(chunk_dir: &Path, name: &str, target: &Path, blob: &[u8]) -> Result<bool, BackupError> {
    fs::create_dir_all(chunk_dir)?;
    let tmp = chunk_dir.join(format!("{name}.{CHUNK_EXT}.tmp"));
    {
        let mut f = fs::File::create(&tmp)?;
        f.write_all(blob)?;
        f.sync_all()?;
    }
    fs::rename(&tmp, target)?;
    #[cfg(unix)]
    fs::File::open(chunk_dir)?.sync_all()?;
    Ok(true)
}

pub fn read_chunk(chunk_dir: &Path, name: &str) -> Result<Vec<u8>, BackupError> {
    Ok(fs::read(chunk_path(chunk_dir, name)?)?)
}

/// The top-level `chunks` list of a backup file, read as a stream (since 0.23.0): everything else in the file is
/// skipped without being built in memory, so neither a deeply nested nor a large planted file in the backup
/// folder can exhaust the stack or the memory. No list (an older backup) is an empty set.
fn chunk_list(read: impl Read) -> serde_json::Result<HashSet<String>> {
    serde_json::from_reader::<_, Field<Top>>(BufReader::new(read)).map(|f| f.0)
}

/// What a JSON value on one level of [`chunk_list`] contributes; every other kind of value is skipped.
trait Level {
    /// Key whose value is read in an object (`None`: objects are skipped).
    const KEY: Option<&'static str> = None;
    /// Items of an array and strings are read.
    const LIST: bool = false;
    const TEXT: bool = false;
    type Next: Level;
}
struct Top;
struct List;
struct Name;
impl Level for Top {
    const KEY: Option<&'static str> = Some("chunks");
    type Next = List;
}
impl Level for List {
    const LIST: bool = true;
    type Next = Name;
}
impl Level for Name {
    const TEXT: bool = true;
    type Next = Name;
}

struct Field<L>(HashSet<String>, PhantomData<L>);

impl<'de, L: Level> Deserialize<'de> for Field<L> {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        d.deserialize_any(FieldVisitor(PhantomData::<L>)).map(|set| Field(set, PhantomData))
    }
}

struct FieldVisitor<L>(PhantomData<L>);

impl<'de, L: Level> Visitor<'de> for FieldVisitor<L> {
    type Value = HashSet<String>;
    fn expecting(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
        f.write_str("JSON")
    }
    fn visit_unit<E>(self) -> Result<Self::Value, E> {
        Ok(HashSet::new())
    }
    fn visit_bool<E>(self, _: bool) -> Result<Self::Value, E> {
        Ok(HashSet::new())
    }
    fn visit_i64<E>(self, _: i64) -> Result<Self::Value, E> {
        Ok(HashSet::new())
    }
    fn visit_u64<E>(self, _: u64) -> Result<Self::Value, E> {
        Ok(HashSet::new())
    }
    fn visit_f64<E>(self, _: f64) -> Result<Self::Value, E> {
        Ok(HashSet::new())
    }
    fn visit_str<E>(self, s: &str) -> Result<Self::Value, E> {
        Ok(if L::TEXT { HashSet::from([s.to_string()]) } else { HashSet::new() })
    }
    fn visit_seq<A: SeqAccess<'de>>(self, mut a: A) -> Result<Self::Value, A::Error> {
        let mut set = HashSet::new();
        if L::LIST {
            while let Some(f) = a.next_element::<Field<L::Next>>()? {
                set.extend(f.0);
            }
        } else {
            while a.next_element::<IgnoredAny>()?.is_some() {}
        }
        Ok(set)
    }
    fn visit_map<A: MapAccess<'de>>(self, mut a: A) -> Result<Self::Value, A::Error> {
        let mut set = HashSet::new();
        while let Some(k) = a.next_key::<String>()? {
            if Some(k.as_str()) == L::KEY {
                set = a.next_value::<Field<L::Next>>()?.0;
            } else {
                a.next_value::<IgnoredAny>()?;
            }
        }
        Ok(set)
    }
}

/// Names listed by the backups in `backup_dir` (plain `chunks` field of version-2 backups).
/// A backup that cannot be read keeps everything: the caller gets an error and deletes nothing.
pub fn referenced_chunks(backup_dir: &Path, prefix: &str, ext: &str) -> Result<HashSet<String>, BackupError> {
    let mut set = HashSet::new();
    let listed = list_backups(backup_dir, prefix, ext)?;
    for p in &listed {
        set.extend(chunk_list(fs::File::open(p)?).map_err(|e| BackupError::Io(e.into()))?);
    }
    // Copies the user made by hand in the same folder (`… - Copy.<ext>`, `… (1).<ext>`) do not match the strict
    // name pattern, but their chunks must stay too (0.13.4). A copy that can be read but is not a JSON backup is
    // not ours and is skipped; a copy that cannot be read (locked by an antivirus or a sync client, no access)
    // stops the collection like an unreadable backup (since 0.16.0) – otherwise its chunks would be deleted.
    if !backup_dir.exists() {
        return Ok(set);
    }
    let suffix = format!(".{ext}");
    for e in fs::read_dir(backup_dir)? {
        let e = e?;
        let p = e.path();
        if listed.contains(&p) || !p.is_file() || !e.file_name().to_str().is_some_and(|n| n.ends_with(&suffix)) {
            continue;
        }
        if let Some(names) = hand_copy(fs::File::open(&p))? {
            set.extend(names);
        }
    }
    Ok(set)
}

/// A hand-made copy of a backup: its chunk list, `None` when it is gone (deleted meanwhile) or not JSON, an error
/// when it exists but cannot be read (also when reading fails half-way).
fn hand_copy(open: std::io::Result<impl Read>) -> Result<Option<HashSet<String>>, BackupError> {
    match open {
        Ok(r) => match chunk_list(r) {
            Err(e) if e.is_io() => Err(BackupError::Io(e.into())),
            list => Ok(list.ok()),
        },
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(BackupError::Io(e)),
    }
}

/// Deletes chunks that no backup lists and stale temporary files, older than `min_age`; returns how many.
/// Call after writing a backup (old ones were pruned) and after `discard_backups_before`.
pub fn gc_chunks(chunk_dir: &Path, backup_dir: &Path, prefix: &str, ext: &str, min_age: Duration) -> Result<usize, BackupError> {
    let referenced = referenced_chunks(backup_dir, prefix, ext)?;
    let Ok(entries) = fs::read_dir(chunk_dir) else { return Ok(0) };
    let now = SystemTime::now();
    let mut n = 0;
    for e in entries.flatten() {
        let file = e.file_name();
        let Some(f) = file.to_str() else { continue };
        let old = e.metadata().and_then(|m| m.modified()).ok().and_then(|t| now.duration_since(t).ok()).is_none_or(|age| age >= min_age);
        if !old {
            continue;
        }
        let stale_tmp = f.ends_with(&format!(".{CHUNK_EXT}.tmp"));
        let unreferenced = f.strip_suffix(&format!(".{CHUNK_EXT}")).is_some_and(|name| valid_name(name) && !referenced.contains(name));
        if stale_tmp || unreferenced {
            fs::remove_file(e.path())?;
            n += 1;
        }
    }
    Ok(n)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::backups::{discard_backups_before, write_backup};

    fn name(i: u8) -> String {
        format!("{i:02x}").repeat(32)
    }

    fn manifest(chunks: &[String]) -> Vec<u8> {
        serde_json::json!({ "format": "demo-backup", "version": 2, "chunks": chunks }).to_string().into_bytes()
    }

    #[test]
    fn shared_chunks_resume_and_gc() {
        let root = tempfile::tempdir().unwrap();
        let (dir, kd) = (root.path(), root.path().join("kusky"));
        // first backup: chunks 1 and 2
        assert!(put_chunk(&kd, &name(1), b"one").unwrap());
        assert!(put_chunk(&kd, &name(2), b"two").unwrap());
        write_backup(dir, "demo-", "demo", "demo-2026-10-01.demo", &manifest(&[name(1), name(2)]), 30).unwrap();
        // second backup reuses chunk 1, adds 3 – only the new one is written
        assert!(!put_chunk(&kd, &name(1), b"one").unwrap());
        assert!(put_chunk(&kd, &name(3), b"three").unwrap());
        write_backup(dir, "demo-", "demo", "demo-2026-10-02.demo", &manifest(&[name(1), name(3)]), 30).unwrap();
        assert_eq!(fs::read_dir(&kd).unwrap().count(), 3);
        // interrupted third backup: a chunk and a half-written temp file, no manifest
        put_chunk(&kd, &name(4), b"four").unwrap();
        fs::write(kd.join(format!("{}.rgb.tmp", name(5))), b"half").unwrap();
        // fresh files are protected (a backup may be running)
        assert_eq!(gc_chunks(&kd, dir, "demo-", "demo", Duration::from_secs(86_400)).unwrap(), 0);
        assert_eq!(gc_chunks(&kd, dir, "demo-", "demo", Duration::ZERO).unwrap(), 2);
        assert!(has_chunk(&kd, &name(1)).unwrap() && has_chunk(&kd, &name(2)).unwrap() && !has_chunk(&kd, &name(4)).unwrap());
        // deleting the older backup frees chunk 2 only
        discard_backups_before(dir, "demo-", "demo", "demo-2026-10-02.demo").unwrap();
        assert_eq!(gc_chunks(&kd, dir, "demo-", "demo", Duration::ZERO).unwrap(), 1);
        assert_eq!(read_chunk(&kd, &name(1)).unwrap(), b"one");
        assert!(read_chunk(&kd, &name(2)).is_err());
        assert!(put_chunk(&kd, "../../x", b"x").is_err());
    }

    /// 0.13.4: a copy of a backup made by hand in the backup folder keeps its chunks, although its name does not
    /// match the pattern; a file with the extension that is not a backup is skipped and blocks nothing.
    #[test]
    fn hand_made_copies_keep_their_chunks() {
        let root = tempfile::tempdir().unwrap();
        let (dir, kd) = (root.path(), root.path().join("kusky"));
        put_chunk(&kd, &name(1), b"one").unwrap();
        put_chunk(&kd, &name(2), b"two").unwrap();
        put_chunk(&kd, &name(3), b"three").unwrap();
        write_backup(dir, "demo-", "demo", "demo-2026-10-02.demo", &manifest(&[name(1)]), 30).unwrap();
        fs::write(dir.join("demo-2026-09-01 - Copy.demo"), manifest(&[name(2)])).unwrap();
        fs::write(dir.join("demo-2026-09-01 (1).demo"), manifest(&[name(2)])).unwrap();
        fs::write(dir.join("notes (old).demo"), b"not a backup").unwrap();
        assert_eq!(gc_chunks(&kd, dir, "demo-", "demo", Duration::ZERO).unwrap(), 1);
        assert!(has_chunk(&kd, &name(1)).unwrap() && has_chunk(&kd, &name(2)).unwrap() && !has_chunk(&kd, &name(3)).unwrap());
        // once the copies are gone, their chunk goes too
        fs::remove_file(dir.join("demo-2026-09-01 - Copy.demo")).unwrap();
        fs::remove_file(dir.join("demo-2026-09-01 (1).demo")).unwrap();
        assert_eq!(gc_chunks(&kd, dir, "demo-", "demo", Duration::ZERO).unwrap(), 1);
        assert!(!has_chunk(&kd, &name(2)).unwrap());
    }

    /// 0.13.4: a truncated or empty chunk file is written again; one of the right size is left alone.
    #[test]
    fn damaged_chunk_is_rewritten() {
        let root = tempfile::tempdir().unwrap();
        let kd = root.path().join("kusky");
        assert!(put_chunk(&kd, &name(1), b"sealed chunk").unwrap());
        assert!(!put_chunk(&kd, &name(1), b"sealed chunk").unwrap());
        fs::write(kd.join(format!("{}.rgb", name(1))), b"").unwrap();
        assert!(put_chunk(&kd, &name(1), b"sealed chunk").unwrap());
        assert_eq!(read_chunk(&kd, &name(1)).unwrap(), b"sealed chunk");
        fs::write(kd.join(format!("{}.rgb", name(1))), b"seal").unwrap();
        assert!(put_chunk(&kd, &name(1), b"sealed chunk").unwrap());
        assert_eq!(read_chunk(&kd, &name(1)).unwrap(), b"sealed chunk");
        assert!(!put_chunk(&kd, &name(1), b"sealed chunk").unwrap());
    }

    /// 0.15.1 (audit N4): a damaged chunk of the right size is written again; an intact one is left alone.
    #[test]
    fn damaged_chunk_of_the_same_size_is_rewritten() {
        let root = tempfile::tempdir().unwrap();
        let kd = root.path().join("kusky");
        let path = kd.join(format!("{}.rgb", name(1)));
        assert!(put_chunk(&kd, &name(1), b"sealed chunk").unwrap());
        fs::write(&path, b"sealed chunX").unwrap();
        assert!(put_chunk(&kd, &name(1), b"sealed chunk").unwrap());
        assert_eq!(read_chunk(&kd, &name(1)).unwrap(), b"sealed chunk");
        assert!(!put_chunk(&kd, &name(1), b"sealed chunk").unwrap());
        // with a check of the existing file (e.g. opening it with the chunk keys): kept when intact, even
        // when the new blob differs (a fresh nonce), written again when the check fails
        assert!(!put_chunk_verified(&kd, &name(1), b"sealed again", |old| old == b"sealed chunk").unwrap());
        assert_eq!(read_chunk(&kd, &name(1)).unwrap(), b"sealed chunk");
        fs::write(&path, b"sealed chunX").unwrap();
        assert!(put_chunk_verified(&kd, &name(1), b"sealed again", |old| old == b"sealed chunk").unwrap());
        assert_eq!(read_chunk(&kd, &name(1)).unwrap(), b"sealed again");
        assert!(put_chunk_verified(&kd, &name(2), b"new", |_| true).unwrap());
    }

    /// 0.16.0 (review 2026-11-18, F-04): a hand-made copy that exists but cannot be read stops the collection,
    /// so its chunks are not deleted; one that is gone or not JSON is skipped.
    #[test]
    fn unreadable_hand_copy_stops_gc() {
        use std::io::{Error as IoError, ErrorKind};
        assert!(matches!(hand_copy(Err::<&[u8], _>(IoError::from(ErrorKind::PermissionDenied))), Err(BackupError::Io(_))));
        assert!(matches!(hand_copy(Err::<&[u8], _>(IoError::other("sharing violation"))), Err(BackupError::Io(_))));
        assert!(hand_copy(Err::<&[u8], _>(IoError::from(ErrorKind::NotFound))).unwrap().is_none());
        assert!(hand_copy(Ok(b"not json".as_slice())).unwrap().is_none());
        assert_eq!(hand_copy(Ok(manifest(&[name(2)]).as_slice())).unwrap().unwrap(), HashSet::from([name(2)]));
        // opened, but reading fails half-way
        struct Broken;
        impl Read for Broken {
            fn read(&mut self, _: &mut [u8]) -> std::io::Result<usize> {
                Err(IoError::other("connection lost"))
            }
        }
        assert!(matches!(hand_copy(Ok(b"{".as_slice().chain(Broken))), Err(BackupError::Io(_))));
        // a real unreadable file (Unix permissions; a root user can read it anyway, then the check is skipped)
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let root = tempfile::tempdir().unwrap();
            let (dir, kd) = (root.path(), root.path().join("kusky"));
            put_chunk(&kd, &name(1), b"one").unwrap();
            put_chunk(&kd, &name(2), b"two").unwrap();
            write_backup(dir, "demo-", "demo", "demo-2026-10-02.demo", &manifest(&[name(1)]), 30).unwrap();
            let copy = dir.join("demo-2026-09-01 (1).demo");
            fs::write(&copy, manifest(&[name(2)])).unwrap();
            fs::set_permissions(&copy, fs::Permissions::from_mode(0o000)).unwrap();
            if fs::read(&copy).is_err() {
                assert!(gc_chunks(&kd, dir, "demo-", "demo", Duration::ZERO).is_err());
                assert!(has_chunk(&kd, &name(2)).unwrap());
            }
            fs::set_permissions(&copy, fs::Permissions::from_mode(0o644)).unwrap();
            assert_eq!(gc_chunks(&kd, dir, "demo-", "demo", Duration::ZERO).unwrap(), 0);
        }
    }

    #[test]
    fn unreadable_backup_deletes_nothing() {
        let root = tempfile::tempdir().unwrap();
        let kd = root.path().join("kusky");
        put_chunk(&kd, &name(1), b"one").unwrap();
        fs::write(root.path().join("demo-2026-10-01.demo"), b"{broken").unwrap();
        assert!(gc_chunks(&kd, root.path(), "demo-", "demo", Duration::ZERO).is_err());
        assert!(has_chunk(&kd, &name(1)).unwrap());
        assert_eq!(gc_chunks(&root.path().join("none"), root.path().join("x").as_path(), "demo-", "demo", Duration::ZERO).unwrap(), 0);
    }

    /// 0.23.0: files in the backup folder may come from anywhere (a shared cloud folder). Only the top-level
    /// `chunks` list is read and everything else is skipped without building it, so a deeply nested or a large
    /// planted file neither exhausts the stack nor the memory; a damaged list still stops the collection.
    #[test]
    fn planted_files_do_not_break_the_collection() {
        let root = tempfile::tempdir().unwrap();
        let (dir, kd) = (root.path(), root.path().join("kusky"));
        put_chunk(&kd, &name(1), b"one").unwrap();
        put_chunk(&kd, &name(2), b"two").unwrap();
        let deep = format!(r#"{{"x":{}{},"chunks":["{}",7,null]}}"#, "[".repeat(900_000), "]".repeat(900_000), name(1));
        fs::write(dir.join("demo-2026-10-02.demo"), &deep).unwrap();
        fs::write(dir.join("demo (1).demo"), &deep).unwrap();
        assert_eq!(referenced_chunks(dir, "demo-", "demo").unwrap(), HashSet::from([name(1)]));
        assert_eq!(gc_chunks(&kd, dir, "demo-", "demo", Duration::ZERO).unwrap(), 1);
        assert!(has_chunk(&kd, &name(1)).unwrap() && !has_chunk(&kd, &name(2)).unwrap());
        // what counted as "no list" before still does; text after the JSON is still an error
        for (text, n) in [(r#"{"chunks":"x"}"#, 0), (r#"{"chunks":{"a":["b"]}}"#, 0), ("[1]", 0), ("null", 0), (r#"{"chunks":["a"],"chunks":["b"]}"#, 1)] {
            assert_eq!(chunk_list(text.as_bytes()).unwrap().len(), n, "{text}");
        }
        assert!(chunk_list(br#"{"chunks":["a"]} x"#.as_slice()).is_err());
        assert!(chunk_list(br#"{"chunks":["a""#.as_slice()).is_err());
    }
}
