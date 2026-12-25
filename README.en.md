# sqlite-encrypt

> Encrypt SQLite databases safely, verifying every row (powered by SQLCipher 4)

[日本語](README.md) | [Manual (Japanese)](https://monou-jp.github.io/SqliteEncrypt/)

sqlite-encrypt turns an existing SQLite database into a [SQLCipher](https://www.zetetic.net/sqlcipher/) 4 encrypted database, so a lost USB backup or a leaked file cannot be read without the key. All cryptography is delegated to SQLCipher; this tool handles everything around it:

- **Verified conversion** — the encrypted copy is reopened with the given key and every table, row, value and value type is compared to the original before the file is swapped in. `user_version`, `application_id`, WAL mode and `auto_vacuum` are carried over.
- **Fail safe** — the original is only replaced at the very end, kept as `app.<timestamp>.plain.db`, and restored if anything (including a concurrent write) goes wrong. Permissions and ownership are preserved.
- **Key management** — `key` creates a random 256-bit raw key in an owner-only file; `rekey` changes keys. Keys are never accepted on the command line.
- **Encrypted backups** — `backup` works while the app is running, verifies the copy opens, and can rotate old copies (`--keep N`).
- **Leftover finder** — `check` reports unencrypted SQLite files (also inside `.gz` and `.zip`) left next to the DB or in backup folders (`--scan DIR -r`).
- **Drop-in connection** — `sqlite_encrypt.connect()` / `peewee_db()` refuse unencrypted databases and report wrong keys clearly.

## Install

Python 3.10+.

```sh
python -m pip install git+https://github.com/monou-jp/SqliteEncrypt
```

Or copy the single file `sqlite_encrypt.py` and `pip install sqlcipher3`.

## Quick start

```sh
sqlite-encrypt key ../app.key                                   # create a key (store a copy elsewhere!)
sqlite-encrypt encrypt app.db --key-file ../app.key             # encrypt in place (original kept aside)
sqlite-encrypt info app.db --key-file ../app.key                # show status, settings and row counts
sqlite-encrypt check app.db --key-file ../app.key --scan bak -r # find unencrypted leftovers
sqlite-encrypt backup app.db --key-file ../app.key --to bak --keep 14
sqlite-encrypt rekey app.db --key-file ../app.key --new-key-file ../new.key
sqlite-encrypt decrypt app.db --key-file ../app.key
```

Keys can be passed with `--key-file`, `--key-env NAME`, or typed at a hidden prompt.
Exit codes: `0` success, `1` problems found by `check`, `2` error (the original DB is untouched).

```python
import sqlite_encrypt

con = sqlite_encrypt.connect("data/app.db", key_file="/etc/app/app.key")
db = sqlite_encrypt.peewee_db("data/app.db", key_env="APP_DB_KEY")
```

## Limits

Protects against lost backups, leaked DB files and stolen machines (when the key is stored elsewhere). It does not protect against an attacker who can read both the key and the DB, or who controls the running application. **If you lose the key, the data cannot be recovered.** See [SECURITY.md](SECURITY.md).

## License

[BSD 3-Clause](LICENSE). SQLite is a registered trademark of Hipp, Wyrick & Company, Inc.; SQLCipher is a trademark of Zetetic LLC. This project is not affiliated with either.
