# Key file – changing a password and changing the master key

`ts/src/keyfile.ts`, `regino_keys::keyfile`. The file holds one random **master key** wrapped several times (password,
recovery phrase, shares, device keys). Any one of them opens it.

## What a change of the password or the phrase does – and does not do
`withPassword`, `withRecovery`, `withNewRecovery`, `withKey` and `withoutKey` return a file with one wrap replaced or
removed. **The master key stays the same**, so:

- the old password or phrase does not open the *new* file;
- an **older copy** of the file (a backup, a synchronised folder, a lost disk) still opens with the old password or phrase,
  and the master key in it also opens data written after the change.

That is enough for a routine change (a forgotten phrase, a new sheet). It is **not** enough when somebody else may know the
password, the phrase, a device key, or the master key itself.

## Changing the master key (after something became known)
`rotateKeyFile(old, password, { keys?, secret?, kdf? })` (since 0.23.0) makes a new master key and a new file. The app then
has to re-encrypt what the old key protects. Order that loses nothing when interrupted at any moment:

1. Open the old file and keep the old master key in memory. Make a backup of the data.
2. `rotateKeyFile` → store the new file **next to** the old one as *pending* (e.g. `keyfile.next.json`). Do not replace the
   old file yet. Show the new recovery words and let the user check them.
3. Re-encrypt: keys and records wrapped by the old master key are opened with it and wrapped with the new one, written as new
   copies (or in one transaction). For a SQLCipher database whose key comes from the keystore use `keystore::rekey` /
   `keystore::finish_rekey`, which already work this way.
4. Open the new copies with the **new** master key read back from the pending file. Only when everything opens, make the
   pending file the current one (rename) and remove the old copies.
5. At start: if a pending file exists, the change was interrupted – continue from step 3 with both files; never delete
   either of them before step 4 has passed.
6. Set up the methods listed in `dropped` again (device unlock, shares), make a new backup, and delete the backups and key
   file copies made before the change where possible. Wipe both master keys from memory (`fill(0)`).

Copies of the data made **before** the change stay readable to whoever has the old key: rotation protects what is written
from now on, it does not take back what has leaked.
