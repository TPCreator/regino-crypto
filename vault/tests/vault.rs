use regino_vault::{Error, Key, Vault};
use serde_json::{json, Value};

fn tmp() -> (tempfile::TempDir, std::path::PathBuf) {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("demo.db");
    (dir, path)
}

/// Second review of 0.12.1: `WrongKey` only for SQLITE_NOTADB (wrong key or not an encrypted
/// database). A file that cannot be read at all – here held under an exclusive lock by another
/// connection, as another process would – is `Error::Sql`, whatever key is tried, because it says
/// nothing about the key (`keystore::finish_rekey` relies on this).
#[test]
fn unreadable_file_is_not_reported_as_a_wrong_key() {
    let (dir, path) = tmp();
    let key = Key::generate().unwrap();
    Vault::open(&path, &key).unwrap().exec("CREATE TABLE t (x INTEGER)").unwrap();
    {
        let holder = rusqlite::Connection::open(&path).unwrap();
        holder
            .execute_batch(&format!(
                "PRAGMA key = \"x'{}'\"; PRAGMA locking_mode = EXCLUSIVE; BEGIN IMMEDIATE; INSERT INTO t VALUES (1);",
                key.to_hex().as_str()
            ))
            .unwrap();
        // waits for the busy timeout (5 s) and then reports the lock, not a wrong key
        assert!(matches!(Vault::open(&path, &Key::generate().unwrap()), Err(Error::Sql(_))));
        drop(holder);
    }
    assert!(Vault::open(&path, &key).is_ok());
    // a file that is not an encrypted database (readable, but not ours) is still `WrongKey`
    let plain = dir.path().join("plain.db");
    std::fs::write(&plain, b"this is not a database, just some text that is longer than a page header").unwrap();
    assert!(matches!(Vault::open(&plain, &key), Err(Error::WrongKey)));
}

#[test]
fn writes_and_reads_back_after_reopen() {
    let (_d, path) = tmp();
    let key = Key::generate().unwrap();
    {
        let v = Vault::open(&path, &key).unwrap();
        v.exec("CREATE TABLE t (id INTEGER PRIMARY KEY, name TEXT, amount INTEGER, rate REAL)")
            .unwrap();
        let n = v
            .run(
                "INSERT INTO t (name, amount, rate) VALUES (?, ?, ?), (?, ?, ?)",
                &[
                    json!("Billa"),
                    json!(-2340),
                    json!(1.5),
                    json!(null),
                    json!(true),
                    json!(0.25),
                ],
            )
            .unwrap();
        assert_eq!(n, 2);
    }
    let v = Vault::open(&path, &Key::from_hex(&key.to_hex()).unwrap()).unwrap();
    let rows = v
        .all("SELECT name, amount, rate FROM t ORDER BY id", &[])
        .unwrap();
    assert_eq!(
        Value::Array(rows.into_iter().map(Value::Object).collect()),
        json!([
            { "name": "Billa", "amount": -2340, "rate": 1.5 },
            { "name": null, "amount": 1, "rate": 0.25 }
        ])
    );
    let filtered = v
        .all(
            "SELECT count(*) AS n FROM t WHERE name = ?",
            &[json!("Billa")],
        )
        .unwrap();
    assert_eq!(filtered[0]["n"], json!(1));
}

#[test]
fn wrong_key_does_not_open_and_overwrites_nothing() {
    let (_d, path) = tmp();
    let key = Key::generate().unwrap();
    {
        let v = Vault::open(&path, &key).unwrap();
        v.exec("CREATE TABLE t (x TEXT); INSERT INTO t VALUES ('secret')")
            .unwrap();
    }
    let wrong = Key::generate().unwrap();
    assert!(matches!(Vault::open(&path, &wrong), Err(Error::WrongKey)));
    // the correct key still works
    let v = Vault::open(&path, &key).unwrap();
    assert_eq!(
        v.all("SELECT x FROM t", &[]).unwrap()[0]["x"],
        json!("secret")
    );
}

#[test]
fn file_is_encrypted() {
    let (_d, path) = tmp();
    let key = Key::generate().unwrap();
    {
        let v = Vault::open(&path, &key).unwrap();
        v.exec("PRAGMA journal_mode = DELETE; CREATE TABLE t (x TEXT); INSERT INTO t VALUES ('IBAN SK3112000000198742637541')")
            .unwrap();
    }
    let bytes = std::fs::read(&path).unwrap();
    assert!(
        !bytes.windows(4).any(|w| w == b"IBAN"),
        "text is readable in the file"
    );
    assert!(
        !bytes.starts_with(b"SQLite format 3"),
        "SQLite header is readable"
    );
}

#[test]
fn rekey_reencrypts_file() {
    let (_d, path) = tmp();
    let old = Key::generate().unwrap();
    let new = Key::generate().unwrap();
    {
        let v = Vault::open(&path, &old).unwrap();
        v.exec(
            "PRAGMA journal_mode = DELETE; CREATE TABLE t (x INTEGER); INSERT INTO t VALUES (42)",
        )
        .unwrap();
        v.rekey(&new).unwrap();
    }
    assert!(matches!(Vault::open(&path, &old), Err(Error::WrongKey)));
    let v = Vault::open(&path, &new).unwrap();
    assert_eq!(v.all("SELECT x FROM t", &[]).unwrap()[0]["x"], json!(42));
}

#[test]
fn transaction_and_foreign_keys() {
    let (_d, path) = tmp();
    let v = Vault::open(&path, &Key::generate().unwrap()).unwrap();
    v.exec("CREATE TABLE a (id TEXT PRIMARY KEY); CREATE TABLE b (a_id TEXT REFERENCES a(id))")
        .unwrap();
    assert!(
        v.run("INSERT INTO b VALUES (?)", &[json!("no")]).is_err(),
        "foreign keys are disabled"
    );
    v.exec("BEGIN IMMEDIATE").unwrap();
    v.run("INSERT INTO a VALUES (?)", &[json!("x")]).unwrap();
    v.exec("ROLLBACK").unwrap();
    assert_eq!(
        v.all("SELECT count(*) AS n FROM a", &[]).unwrap()[0]["n"],
        json!(0)
    );
}

fn open_tmp() -> (tempfile::TempDir, Vault) {
    let (d, path) = tmp();
    (d, Vault::open(&path, &Key::generate().unwrap()).unwrap())
}

#[test]
fn array_and_object_params_are_rejected() {
    let (_d, v) = open_tmp();
    assert!(matches!(
        v.run("SELECT ?", &[json!([1, 2])]),
        Err(Error::BadValue(_))
    ));
    assert!(matches!(
        v.run("SELECT ?", &[json!({"a": 1})]),
        Err(Error::BadValue(_))
    ));
}

#[test]
fn blob_results_are_rejected() {
    let (_d, v) = open_tmp();
    assert!(matches!(
        v.all("SELECT x'00' AS b", &[]),
        Err(Error::BadValue(_))
    ));
}

#[test]
fn invalid_hex_keys_are_rejected() {
    assert!(matches!(Key::from_hex("abc"), Err(Error::BadKey)));
    assert!(matches!(
        Key::from_hex(&"zz".repeat(32)),
        Err(Error::BadKey)
    ));
    let k = Key::generate().unwrap();
    assert_eq!(
        Key::from_hex(&k.to_hex()).unwrap().to_hex().as_str(),
        k.to_hex().as_str()
    );
}

#[test]
fn sql_syntax_error_is_an_error() {
    let (_d, v) = open_tmp();
    assert!(matches!(v.exec("SELEC error"), Err(Error::Sql(_))));
}

#[test]
fn profile_id_must_not_be_a_path() {
    use regino_vault::valid_profile_id;
    assert!(valid_profile_id("p-01abc"));
    assert!(valid_profile_id("cottage"));
    assert!(!valid_profile_id(""));
    assert!(!valid_profile_id("../x"));
    assert!(!valid_profile_id("a/b"));
    assert!(!valid_profile_id("Big"));
    assert!(!valid_profile_id(&"a".repeat(33)));
}

#[test]
fn json_functions_for_change_log() {
    // Change-log triggers (migration 005) need json_object and json_extract.
    let (_d, path) = tmp();
    let v = Vault::open(&path, &Key::generate().unwrap()).unwrap();
    let rows = v
        .all(
            "SELECT json_object('a', 1, 'b', 'x') AS o, json_extract('\"m1\"', '$') AS e",
            &[],
        )
        .unwrap();
    assert_eq!(rows[0]["o"], serde_json::json!("{\"a\":1,\"b\":\"x\"}"));
    assert_eq!(rows[0]["e"], serde_json::json!("m1"));
}

#[test]
fn concurrent_open_with_right_and_wrong_key() {
    let (_d, path) = tmp();
    let key = Key::generate().unwrap();
    Vault::open(&path, &key).unwrap().exec("CREATE TABLE t (x INTEGER)").unwrap();
    let hex = key.to_hex().as_str().to_string();
    let threads: Vec<_> = (0..8)
        .map(|i| {
            let (path, hex) = (path.clone(), hex.clone());
            std::thread::spawn(move || {
                for _ in 0..5 {
                    if i % 2 == 0 {
                        assert!(Vault::open(&path, &Key::from_hex(&hex).unwrap()).is_ok());
                    } else {
                        let wrong = Key::generate().unwrap();
                        assert!(matches!(Vault::open(&path, &wrong), Err(Error::WrongKey)));
                    }
                }
            })
        })
        .collect();
    for t in threads {
        t.join().unwrap();
    }
}

/// Question 7: in WAL mode (the default of `Vault::open`) the WAL file holds encrypted pages too.
#[test]
fn wal_file_is_encrypted() {
    let (_d, path) = tmp();
    let key = Key::generate().unwrap();
    let v = Vault::open(&path, &key).unwrap();
    v.exec("CREATE TABLE t (x TEXT)").unwrap();
    for _ in 0..50 {
        v.run("INSERT INTO t VALUES (?)", &[json!("MARKER-PLAINTEXT-1234567890")]).unwrap();
    }
    // the connection is still open, so the pages sit in the -wal file (no checkpoint yet)
    let wal = path.with_file_name("demo.db-wal");
    let wal_bytes = std::fs::read(&wal).unwrap();
    assert!(!wal_bytes.is_empty(), "expected a WAL file");
    for f in [std::fs::read(&path).unwrap(), wal_bytes] {
        assert!(!f.windows(6).any(|w| w == b"MARKER"), "plaintext readable");
    }
}

/// Question 7: `rekey` while the database is in WAL mode with uncheckpointed data.
#[test]
fn rekey_in_wal_mode() {
    let (_d, path) = tmp();
    let old = Key::generate().unwrap();
    let new = Key::generate().unwrap();
    {
        let v = Vault::open(&path, &old).unwrap();
        v.exec("CREATE TABLE t (x INTEGER); INSERT INTO t VALUES (7)").unwrap();
        v.rekey(&new).unwrap();
        v.exec("INSERT INTO t VALUES (8)").unwrap();
    }
    assert!(matches!(Vault::open(&path, &old), Err(Error::WrongKey)));
    let v = Vault::open(&path, &new).unwrap();
    assert_eq!(v.all("SELECT count(*) AS n FROM t", &[]).unwrap()[0]["n"], json!(2));
}

/// Reading ±Inf (or NaN) fails like writing it – it is never turned into null.
#[test]
fn non_finite_reals_are_rejected_on_read() {
    let (_d, v) = open_tmp();
    assert!(matches!(v.all("SELECT 1e999 AS x", &[]), Err(Error::BadValue(_))));
    assert!(matches!(v.all("SELECT -1e999 AS x", &[]), Err(Error::BadValue(_))));
    assert_eq!(v.all("SELECT 1.5 AS x", &[]).unwrap()[0]["x"], json!(1.5));
}

/// 0.16.0 (review 2026-11-18, F-08): text that is not valid UTF-8 is an error on read, never silently changed.
#[test]
fn invalid_utf8_text_is_rejected_on_read() {
    let (_d, v) = open_tmp();
    assert!(matches!(v.all("SELECT CAST(x'ff61' AS TEXT) AS x", &[]), Err(Error::BadValue(_))));
    assert_eq!(v.all("SELECT CAST(x'c3a161' AS TEXT) AS x", &[]).unwrap()[0]["x"], json!("áa"));
}

/// Finding 4 of the 2026-10-22 review: `secure_delete` is a per-connection setting, so `open` must
/// turn it on every time – read back on a fresh file and after a reopen.
#[test]
fn secure_delete_is_on_after_open() {
    let (_d, path) = tmp();
    let key = Key::generate().unwrap();
    {
        let v = Vault::open(&path, &key).unwrap();
        assert_eq!(v.all("PRAGMA secure_delete", &[]).unwrap()[0]["secure_delete"], json!(1));
    }
    let v = Vault::open(&path, &key).unwrap();
    assert_eq!(v.all("PRAGMA secure_delete", &[]).unwrap()[0]["secure_delete"], json!(1));
    assert_eq!(v.all("PRAGMA journal_mode", &[]).unwrap()[0]["journal_mode"], json!("wal"));
}

/// `compact` after deleting rows: the WAL is truncated to zero bytes, the file shrinks (free pages
/// are gone), the data that stayed is intact and the files hold no readable text (they never do –
/// they are encrypted; what `compact` adds is checked on a plaintext file below).
#[test]
fn compact_truncates_wal_and_shrinks_the_file() {
    let (_d, path) = tmp();
    let key = Key::generate().unwrap();
    let wal = path.with_file_name("demo.db-wal");
    let v = Vault::open(&path, &key).unwrap();
    v.exec("CREATE TABLE t (id INTEGER PRIMARY KEY, x TEXT)").unwrap();
    v.run("INSERT INTO t VALUES (?, ?)", &[json!(0), json!("KEEP-ROW")]).unwrap();
    for i in 1..400 {
        v.run("INSERT INTO t VALUES (?, ?)", &[json!(i), json!("MARKER-PLAINTEXT-1234567890")]).unwrap();
    }
    v.compact().unwrap(); // everything into the file
    let full = std::fs::metadata(&path).unwrap().len();
    v.run("DELETE FROM t WHERE id > ?", &[json!(0)]).unwrap();
    assert!(std::fs::metadata(&wal).unwrap().len() > 0, "the delete should sit in the WAL");
    v.compact().unwrap();
    assert_eq!(std::fs::metadata(&wal).unwrap().len(), 0, "WAL not truncated");
    let compacted = std::fs::metadata(&path).unwrap().len();
    assert!(compacted < full, "file did not shrink: {compacted} >= {full}");
    assert_eq!(v.all("SELECT x FROM t", &[]).unwrap()[0]["x"], json!("KEEP-ROW"));
    for f in [std::fs::read(&path).unwrap(), std::fs::read(&wal).unwrap()] {
        assert!(!f.windows(6).any(|w| w == b"MARKER"), "plaintext readable");
    }
    // a second compact on an already compact file is fine
    v.compact().unwrap();
    assert_eq!(std::fs::metadata(&wal).unwrap().len(), 0);
}

/// What `secure_delete` + `compact` do at page level, shown on a **plaintext** SQLite file (the
/// vault's own files are encrypted, so a byte search could not tell remains from ciphertext).
/// The same pragmas and the same steps as `Vault::open` / `Vault::compact`: after one row is deleted
/// and the WAL is checkpointed, its text is gone from the file and from the WAL. The control run with
/// `secure_delete = OFF` leaves the text in the file after the same steps – that is what the setting
/// fixes; `VACUUM` on top removes free pages and old page versions.
#[test]
fn secure_delete_leaves_no_deleted_text_in_a_plaintext_file() {
    fn remains_after_delete(secure_delete: &str, vacuum: bool) -> (bool, bool) {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("plain.db");
        let wal = dir.path().join("plain.db-wal");
        let conn = rusqlite::Connection::open(&path).unwrap();
        conn.execute_batch(&format!(
            "PRAGMA foreign_keys = ON; PRAGMA journal_mode = WAL; PRAGMA secure_delete = {secure_delete};
             CREATE TABLE t (id INTEGER PRIMARY KEY, x TEXT);
             INSERT INTO t VALUES (1, 'KEEP-ROW');
             INSERT INTO t VALUES (2, 'MARKER-PLAINTEXT-1234567890');
             PRAGMA wal_checkpoint(TRUNCATE);
             DELETE FROM t WHERE id = 2;
             PRAGMA wal_checkpoint(TRUNCATE);"
        ))
        .unwrap();
        if vacuum {
            conn.execute_batch("VACUUM; PRAGMA wal_checkpoint(TRUNCATE);").unwrap();
        }
        let has = |p: &std::path::Path| std::fs::read(p).unwrap().windows(6).any(|w| w == b"MARKER");
        (has(&path), has(&wal))
    }
    assert_eq!(remains_after_delete("OFF", false), (true, false), "control: without secure_delete the text stays");
    assert_eq!(remains_after_delete("ON", false), (false, false), "secure_delete alone");
    assert_eq!(remains_after_delete("ON", true), (false, false), "secure_delete + compact steps");
}

/// 0.16.1 (Dôverník quality check 2026-11-20, B1): SQL from the app's window must not write a file
/// outside the vault – no `ATTACH` (an attached database with an empty key is plaintext) and no
/// `VACUUM INTO`, through `exec`, `run` and `all`. `compact` (plain `VACUUM`) still works and the
/// limit is back afterwards.
#[test]
fn attach_and_vacuum_into_are_refused() {
    let (dir, v) = open_tmp();
    v.exec("CREATE TABLE t (x TEXT); INSERT INTO t VALUES ('tajne');").unwrap();
    let out = dir.path().join("plain.db");
    let q = out.to_string_lossy().replace('\'', "''");
    let attach = format!("ATTACH DATABASE '{q}' AS x KEY ''");
    let vacuum_into = format!("VACUUM INTO '{q}'");
    for sql in [attach.as_str(), vacuum_into.as_str()] {
        assert!(v.exec(sql).is_err(), "exec: {sql}");
        assert!(v.run(sql, &[]).is_err(), "run: {sql}");
        assert!(v.all(sql, &[]).is_err(), "all: {sql}");
        assert!(!out.exists(), "a file was written by: {sql}");
    }
    v.compact().unwrap();
    assert!(v.exec(&attach).is_err(), "ATTACH allowed again after compact");
    assert!(v.exec(&vacuum_into).is_err(), "VACUUM INTO allowed again after compact");
    assert!(!out.exists());
    assert_eq!(v.all("SELECT x FROM t", &[]).unwrap()[0]["x"], json!("tajne"));
}

/// Audit validation 2026-11-25 (0.17.0): SQL through `exec`/`run`/`all` comes from the app's window and may
/// not change the key or the cipher settings, nor turn `secure_delete` off. Before 0.17.0 `PRAGMA hexrekey`
/// re-encrypted the file under a key of the caller's choice (the stored key no longer opened it).
#[test]
fn key_and_cipher_pragmas_are_refused_through_app_sql() {
    let (dir, path) = tmp();
    let key = Key::generate().unwrap();
    let v = Vault::open(&path, &key).unwrap();
    v.exec("CREATE TABLE t (x TEXT); INSERT INTO t VALUES ('tajne');").unwrap();
    let forbidden = [
        "PRAGMA rekey = 'attacker'",
        "PRAGMA REKEY = 'attacker'",
        "PRAGMA main.rekey = 'attacker'",
        "PRAGMA hexrekey = '00'",
        "PRAGMA textrekey = 'x'",
        "PRAGMA key = 'x'",
        "PRAGMA hexkey = '00'",
        "PRAGMA textkey = 'x'",
        "PRAGMA cipher = 'aes-128-cbc'",
        "PRAGMA kdf_iter = 1",
        "PRAGMA fast_kdf_iter = 1",
        "PRAGMA rekey_cipher = 'aes-128-cbc'",
        "PRAGMA cipher_plaintext_header_size = 32",
        "PRAGMA cipher_memory_security = OFF",
        "PRAGMA Cipher_Compatibility = 3",
        "PRAGMA cipher_version = 1",
        "PRAGMA cipher_settings",
        "PRAGMA sqlcipher_export = 'x'",
        "PRAGMA secure_delete = OFF",
        "PRAGMA secure_delete = 0",
        "PRAGMA main.secure_delete = FAST",
    ];
    for sql in forbidden {
        assert!(v.exec(sql).is_err(), "exec: {sql}");
        assert!(v.run(sql, &[]).is_err(), "run: {sql}");
        assert!(v.all(sql, &[]).is_err(), "all: {sql}");
        // also inside a batch: nothing after the refused statement runs
        assert!(v.exec(&format!("INSERT INTO t VALUES ('a'); {sql}; INSERT INTO t VALUES ('b');")).is_err());
    }
    // still on, still the same key
    assert_eq!(v.all("PRAGMA secure_delete", &[]).unwrap()[0]["secure_delete"], json!(1));
    // what the apps use stays allowed (Dôverník and Gazda: migrations, checks, About screen)
    for sql in [
        "PRAGMA foreign_keys = OFF",
        "PRAGMA foreign_keys = ON",
        "PRAGMA defer_foreign_keys = ON",
        "PRAGMA user_version = 7",
        "PRAGMA foreign_key_check",
        "PRAGMA table_info(t)",
        "PRAGMA wal_checkpoint(FULL)",
        "SELECT page_count * page_size AS n FROM pragma_page_count(), pragma_page_size()",
        "PRAGMA cipher_version",
        "PRAGMA cipher_provider",
    ] {
        v.all(sql, &[]).unwrap_or_else(|e| panic!("{sql}: {e}"));
    }
    assert_eq!(v.all("PRAGMA user_version", &[]).unwrap()[0]["user_version"], json!(7));
    // the app's own rekey still works, and afterwards the guard is back
    let new = Key::generate().unwrap();
    v.rekey(&new).unwrap();
    assert!(v.exec("PRAGMA rekey = 'attacker'").is_err());
    v.compact().unwrap();
    drop(v);
    assert!(matches!(Vault::open(&path, &key), Err(Error::WrongKey)));
    let v = Vault::open(&path, &new).unwrap();
    assert_eq!(v.all("SELECT x FROM t", &[]).unwrap()[0]["x"], json!("tajne"));
    drop(v);
    let _ = dir;
}

/// 0.23.0: `PRAGMA temp_store = FILE` with `temp_store_directory` would make SQLite write temporary tables and
/// sorts as an UNENCRYPTED file into a folder chosen by the caller. Temporary data stays in memory.
#[test]
fn temp_files_cannot_be_turned_on_through_app_sql() {
    let (dir, v) = open_tmp();
    v.exec("CREATE TABLE t (x TEXT); INSERT INTO t VALUES ('tajne');").unwrap();
    assert_eq!(v.all("PRAGMA temp_store", &[]).unwrap()[0]["temp_store"], json!(2), "temp_store is MEMORY after open");
    let q = dir.path().to_string_lossy().replace('\'', "''");
    let forbidden = [
        "PRAGMA temp_store = FILE".to_string(),
        "PRAGMA temp_store = DEFAULT".into(),
        "PRAGMA Temp_Store(1)".into(),
        "PRAGMA main.temp_store = 1".into(),
        "SELECT * FROM pragma_temp_store('1')".into(),
        format!("PRAGMA temp_store_directory = '{q}'"),
        format!("PRAGMA TEMP_STORE_DIRECTORY('{q}')"),
        format!("PRAGMA data_store_directory = '{q}'"),
    ];
    for sql in &forbidden {
        assert!(v.exec(sql).is_err(), "exec: {sql}");
        assert!(v.run(sql, &[]).is_err(), "run: {sql}");
        assert!(v.all(sql, &[]).is_err(), "all: {sql}");
    }
    assert_eq!(v.all("PRAGMA temp_store", &[]).unwrap()[0]["temp_store"], json!(2));
    // temporary tables themselves keep working (in memory), also after `compact`
    v.exec("CREATE TEMP TABLE c AS SELECT x FROM t").unwrap();
    assert_eq!(v.all("SELECT x FROM c", &[]).unwrap()[0]["x"], json!("tajne"));
    v.compact().unwrap();
    assert_eq!(v.all("PRAGMA temp_store", &[]).unwrap()[0]["temp_store"], json!(2));
}
