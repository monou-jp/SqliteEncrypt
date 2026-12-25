#!/usr/bin/env python3
"""sqlite-encrypt - SQLite の DB を、データを確かめながら安全に暗号化するツール（暗号は SQLCipher に任せます）

  python3 sqlite_encrypt.py key     ../app.key                         鍵を作る
  python3 sqlite_encrypt.py encrypt app.db --key-file ../app.key       暗号化する
  python3 sqlite_encrypt.py check   app.db --key-file ../app.key       開けるか、暗号化していない写しが残っていないか調べる
  python3 sqlite_encrypt.py backup  app.db --key-file ../app.key --to 控え   暗号化したまま控えを取る
  python3 sqlite_encrypt.py rekey   app.db --key-file ../app.key --new-key-file ../new.key   鍵を変える
  python3 sqlite_encrypt.py decrypt app.db --key-file ../app.key       暗号化していない DB に戻す
  python3 sqlite_encrypt.py info    app.db --key-file ../app.key       暗号化の状態と、表ごとの行の数を見る

システムからは、import して使えます（鍵の間違いや、暗号化されていない DB を見つけて止まります）。

  import sqlite_encrypt
  con = sqlite_encrypt.connect('app.db', key_file='../app.key')          # sqlite3 と同じ使い方
  db  = sqlite_encrypt.peewee_db('app.db', key_file='../app.key')        # Peewee

必要なもの: Python 3.9 以上、sqlcipher3（pip install sqlcipher3）

BSD 3-Clause License  Copyright (c) 2026 門王 https://monou.jp
https://monou-jp.github.io/SqliteEncrypt/
"""
import argparse
import datetime as dt
import getpass
import gzip
import io
import os
import re
import secrets
import shutil
import sys
import zipfile
from pathlib import Path

__version__ = "1.1.0"
PLAIN = b"SQLite format 3\0"
SHORT = 16                                                  # これより短い鍵は使わせない
KEY_MAX = 4096                                              # 鍵のファイルとして読む大きさの上限

__all__ = ["Fail", "WrongKey", "connect", "peewee_db", "get_key", "state", "is_encrypted", "main"]


class Fail(Exception):
    """利用者に伝えて止めるエラー"""


class WrongKey(Fail):
    """鍵が違う、または暗号化の形式が違う"""


def driver():
    try:
        from sqlcipher3 import dbapi2
    except ImportError:
        raise Fail("sqlcipher3 が入っていません。次で入れてください: %s -m pip install sqlcipher3" % (sys.executable or "python3"))
    return dbapi2


# ---------------------------------------------------------------- 鍵
def check_key(key, what="鍵"):
    if not key:
        raise Fail("%sが空です" % what)
    if "\0" in key or "\n" in key or "\r" in key:
        raise Fail("%sに改行などの使えない文字があります。鍵は1行で書いてください" % what)
    return key


def read_key_file(path):
    try:
        with open(str(path), "rb") as f:
            raw = f.read(KEY_MAX + 1)
    except OSError as e:
        raise Fail("鍵のファイルを読めません: %s（%s）" % (path, e.strerror))
    if len(raw) > KEY_MAX:
        raise Fail("鍵のファイルが大きすぎます。鍵だけを1行で書いたファイルを指定してください: %s" % path)
    if raw.startswith(PLAIN):
        raise Fail("鍵のファイルに、DB が指定されています: %s" % path)
    try:
        s = raw.decode("utf-8-sig")
    except UnicodeDecodeError:
        raise Fail("鍵のファイルは UTF-8 の文字で書いてください: %s" % path)
    return check_key(re.sub(r"\r?\n\Z", "", s), "鍵のファイル")


def get_key(key=None, key_file=None, key_env=None):
    """鍵を、値・ファイル・環境変数のどれか1つから得る"""
    if sum(x is not None for x in (key, key_file, key_env)) != 1:
        raise Fail("鍵は、key・key_file・key_env のどれか1つで指定してください")
    if key_file is not None:
        return read_key_file(key_file)
    if key_env is not None:
        if key_env not in os.environ:
            raise Fail("環境変数 %s がありません" % key_env)
        return check_key(os.environ[key_env], "環境変数 %s " % key_env)
    return check_key(key)


# ---------------------------------------------------------------- 開く
def state(path):
    """plain（暗号化なし）/ sealed（暗号化済みのはず）/ empty / none"""
    try:
        with open(str(path), "rb") as f:
            h = f.read(16)
    except FileNotFoundError:
        return "none"
    except OSError as e:
        raise Fail("開けません: %s（%s）" % (path, e.strerror))
    return "empty" if not h else "plain" if h == PLAIN else "sealed"


def is_encrypted(path):
    """暗号化されていれば True、暗号化されていない SQLite の DB なら False。ファイルがなければ Fail"""
    st = state(path)
    if st in ("none", "empty"):
        raise Fail("DB がありません: %s" % path)
    return st == "sealed"


def open_raw(path, key, mode="rw", timeout=10):
    """key が None なら、暗号化していない DB として開く"""
    s = driver()
    con = s.connect(Path(path).resolve().as_uri() + "?mode=" + mode, uri=True, timeout=timeout, isolation_level=None)
    try:
        con.execute("PRAGMA cipher_log_level = NONE")        # 失敗の理由は、こちらの言葉で伝える
        con.execute("PRAGMA temp_store = MEMORY")            # 並べ替えなどの作業用の一時ファイルに、中身を書き出さない
        if key is not None:
            con.execute("PRAGMA key = '%s'" % key.replace("'", "''"))
        con.execute("SELECT count(*) FROM sqlite_master").fetchone()
        return con
    except s.DatabaseError as e:
        con.close()
        if "not a database" in str(e) and key is not None:
            raise WrongKey("開けません。鍵が違うか、DB が壊れているか、SQLCipher 4 以外の形式です: %s" % path)
        raise Fail("DB を開けません: %s（%s）" % (path, e))


def connect(path, key=None, key_file=None, key_env=None, create=False, **kw):
    """暗号化した DB を開く。暗号化されていない DB や、鍵の間違いは例外にする。

    create=True なら、なければ暗号化した新しい DB を作る。kw は sqlcipher3 の connect にそのまま渡す。
    """
    k = get_key(key, key_file, key_env)
    st = state(path)
    if st == "plain":
        raise Fail("暗号化されていない DB です。sqlite_encrypt.py encrypt で暗号化してください: %s" % path)
    if st in ("none", "empty") and not create:
        raise Fail("DB がありません: %s" % path)
    s = driver()
    con = s.connect(str(path), **kw)
    try:
        con.execute("PRAGMA cipher_log_level = NONE")
        con.execute("PRAGMA key = '%s'" % k.replace("'", "''"))
        con.execute("SELECT count(*) FROM sqlite_master").fetchone()
        if st in ("none", "empty"):                          # 空のまま残さず、暗号化した DB として書き込んでおく
            con.execute("PRAGMA user_version = 0")
    except s.DatabaseError as e:
        con.close()
        if "not a database" in str(e):
            raise WrongKey("開けません。鍵が違うか、DB が壊れています: %s" % path)
        raise
    return con


def peewee_db(path, key=None, key_file=None, key_env=None, create=False, **kw):
    """Peewee の SqlCipherDatabase を返す。開く前に、鍵と暗号化の状態を確かめる"""
    from playhouse.sqlcipher_ext import SqlCipherDatabase
    k = get_key(key, key_file, key_env)
    connect(path, key=k, create=create).close()
    return SqlCipherDatabase(str(path), passphrase=k, **kw)


# ---------------------------------------------------------------- 写しを作って、確かめる
def q(name):
    return '"%s"' % name.replace('"', '""')


class Text(bytes):
    """文字の値。BLOB と区別して比べる"""
    __slots__ = ()


def compare(a, b):
    """2つの DB の構造と全部の行を比べ、(表の数, 行の数) を返す。違えば Fail"""
    sql = "SELECT type, name, tbl_name, sql FROM sqlite_master ORDER BY type, name"
    x, y = a.execute(sql).fetchall(), b.execute(sql).fetchall()
    if x != y:
        raise Fail("写した DB の構造が、元の DB と合いません")
    tables = [(n, s) for t, n, _, s in x if t == "table"]
    total = n_tables = 0
    for c in (a, b):
        c.text_factory = Text
    try:
        for name, s in tables:
            if re.match(r"\s*CREATE\s+VIRTUAL", s or "", re.I):
                continue                                     # 中身は、その下にある普通の表で比べる
            cols = {r[1].decode("utf-8", "replace").lower() for r in a.execute("PRAGMA table_xinfo(%s)" % q(name))}
            rid = next((r for r in ("rowid", "_rowid_", "oid") if r not in cols), None)
            query = "SELECT %%s* FROM %s NOT INDEXED" % q(name)
            try:
                r1 = a.execute(query % (rid + ", " if rid else ""))
            except driver().OperationalError:                # WITHOUT ROWID の表
                rid = None
                r1 = a.execute(query % "")
            r2 = b.execute(query % (rid + ", " if rid else ""))
            while True:
                p, r = r1.fetchmany(1000), r2.fetchmany(1000)
                if p != r or any(type(i) is not type(j) for m, n in zip(p, r) for i, j in zip(m, n)):
                    raise Fail("写した DB のデータが、元の DB と合いません（表: %s）" % name)
                if not p:
                    break
                total += len(p)
            n_tables += 1
    finally:
        for c in (a, b):
            c.text_factory = str
    return n_tables, total


def healthy(con, sealed):
    bad = con.execute("PRAGMA cipher_integrity_check").fetchall() if sealed else []
    r = [x[0] for x in con.execute("PRAGMA integrity_check").fetchall()]
    if bad or r != ["ok"]:
        raise Fail("DB の検査で問題が見つかりました: %s" % str((bad or r)[0])[:200])


def show(path):
    """画面に出す名前。近くのものは今のフォルダからの相対で示す（画面を人に見せたとき、利用者名などが写らないように）"""
    try:
        r = os.path.relpath(str(path))
    except ValueError:                                       # Windows で、ドライブが違う
        return str(path)
    if r == os.curdir:
        return "今のフォルダ"
    return r if r.split(os.sep).count(os.pardir) <= 2 else str(path)


def stamp():
    return dt.datetime.now().strftime("%Y%m%d-%H%M%S")


def free_name(folder, stem, tail):
    s, n = stamp(), 0
    while True:
        p = folder / ("%s.%s%s%s" % (stem, s, "-%d" % n if n else "", tail))
        if not p.exists():
            return p
        n += 1


def touch(path):
    """本人だけが読める空のファイルを作る。すでにあれば失敗する"""
    os.close(os.open(str(path), os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600))


def remove(path):
    for x in ("", "-journal", "-wal", "-shm"):
        try:
            os.remove(str(path) + x)
        except FileNotFoundError:
            pass


CHANGED = "作業中に DB が書き換えられました。システムを止めてから、もう一度実行してください"


def touched(path, before):
    """before（os.stat の結果）のあとに、書き込まれたか"""
    try:
        after = os.stat(str(path))
    except OSError:
        return True
    return ((before.st_mtime_ns, before.st_size) != (after.st_mtime_ns, after.st_size)
            or any(os.path.exists(str(path) + x) for x in ("-wal", "-journal")))


def same_owner(src, dst, say):
    """root などで実行したとき、システムが新しい DB を開けなくならないよう、持ち主を引き継ぐ"""
    if not hasattr(os, "chown"):
        return
    a, b = os.stat(str(src)), os.stat(str(dst))
    if (a.st_uid, a.st_gid) == (b.st_uid, b.st_gid):
        return
    try:
        os.chown(str(dst), a.st_uid, a.st_gid)
    except OSError:
        say("[注意] 持ち主を元の DB と同じにできませんでした。システムが開けない場合は、chown で直してください")


def build(src, old, new, out, say):
    """src を鍵 new（None なら暗号化なし）で out に写し、全部を比べる。src は書き込みを止めた状態で渡す"""
    con = open_raw(src, old)
    try:
        opts = {k: con.execute("PRAGMA " + k).fetchone()[0] for k in ("user_version", "application_id", "auto_vacuum")}
        con.execute("ATTACH DATABASE ? AS enc_out KEY ?", (str(out), new or ""))
        con.execute("PRAGMA enc_out.auto_vacuum = %d" % int(opts["auto_vacuum"]))
        con.execute("SELECT sqlcipher_export('enc_out')").fetchall()
        for k in ("user_version", "application_id"):
            con.execute("PRAGMA enc_out.%s = %d" % (k, int(opts[k])))
        con.execute("DETACH DATABASE enc_out")
        st = state(out)
        if st != ("plain" if new is None else "sealed"):
            raise Fail("写した DB の形式が正しくありません（%s）" % st)
        chk = open_raw(out, new)                             # 渡された鍵で、もう一度開き直して確かめる
        try:
            t, n = compare(con, chk)
            for k, v in opts.items():
                if int(chk.execute("PRAGMA " + k).fetchone()[0]) != int(v):
                    raise Fail("%s を引き継げませんでした" % k)
            healthy(chk, new is not None)
        finally:
            chk.close()
    finally:
        con.close()
    say("[ OK ] 全部の行を比べ、同じことを確かめました（表 %d、%s 行）" % (t, format(n, ",")))


def convert(src, old, new, out, tag, say):
    """暗号化・解除・鍵の変更の共通の処理。out がなければ入れ替え、元の DB を別名で残して返す"""
    s = driver()
    src = Path(src).resolve()
    size = src.stat().st_size + (os.path.getsize(str(src) + "-wal") if os.path.exists(str(src) + "-wal") else 0)
    folder = Path(out).resolve().parent if out else src.parent
    if not folder.is_dir():
        raise Fail("フォルダがありません: %s" % folder)
    if shutil.disk_usage(str(folder)).free < size * 1.2 + (1 << 20):
        raise Fail("空き容量が足りません。DB と同じ大きさの空きが必要です")
    if out and Path(out).exists():
        raise Fail("すでにあります。別の名前にしてください: %s" % out)
    lock = open_raw(src, old)
    tmp, wal, done = None, False, False
    try:
        healthy(lock, old is not None)
        try:
            wal = lock.execute("PRAGMA journal_mode").fetchone()[0].lower() == "wal"
            if wal and not out:                              # WAL が残ったまま入れ替えると壊れるので、先に1つのファイルにまとめる
                if lock.execute("PRAGMA journal_mode = DELETE").fetchone()[0].lower() != "delete":
                    raise s.OperationalError("database is locked")
            lock.execute("BEGIN IMMEDIATE")                  # ここから先は、ほかからの書き込みを待たせる
        except s.OperationalError as e:
            raise Fail("DB が使用中か、書き込めません。システムを止めてから実行してください（%s）" % e)
        before = os.stat(str(src))
        tmp = Path(out).resolve() if out else free_name(folder, src.stem, ".tmp" + src.suffix)
        touch(tmp)
        build(src, old, new, tmp, say)
        if wal:
            c = open_raw(tmp, new)
            try:
                c.execute("PRAGMA journal_mode = WAL")
            finally:
                c.close()
        if out:
            done = True
            return None
        lock.execute("ROLLBACK")
        lock.close()                                         # Windows では、開いたままだと名前を変えられない
        if touched(src, before):
            raise Fail(CHANGED)
        shutil.copymode(str(src), str(tmp))
        same_owner(src, tmp, say)
        keep = free_name(folder, src.stem, ".%s%s" % (tag, src.suffix))
        try:
            os.rename(str(src), str(keep))
            try:
                os.rename(str(tmp), str(src))
            except OSError:
                os.rename(str(keep), str(src))
                raise
        except OSError as e:
            raise Fail("DB を入れ替えられません。システムを止めてから実行してください（%s）" % e)
        # 確かめてから入れ替えるまでの間に書き込まれていたら、元に戻す（その書き込みを失わないため）
        if touched(keep, before) or any(os.path.exists(str(src) + x) for x in ("-wal", "-journal")):
            try:
                os.rename(str(src), str(tmp))
                os.rename(str(keep), str(src))
            except OSError as e:
                raise Fail("入れ替えの直前に DB が書き換えられ、元に戻せませんでした。元の DB は %s にあります（%s）" % (show(keep), e))
            raise Fail(CHANGED)
        done = True
        return keep
    finally:
        lock.close()
        if not done:
            if tmp:
                remove(tmp)
            if wal and not out:                              # 元の設定に戻しておく
                try:
                    c = open_raw(src, old)
                    c.execute("PRAGMA journal_mode = WAL")
                    c.close()
                except (Fail, s.Error):
                    pass


# ---------------------------------------------------------------- コマンド
def ask_key(a, name="key", label="鍵"):
    f, e = getattr(a, name + "_file"), getattr(a, name + "_env")
    if f or e:
        if f and e:
            raise Fail("鍵は、ファイルか環境変数のどちらか1つで指定してください")
        if f and Path(f).exists() and Path(a.db).exists() and os.path.samefile(f, a.db):
            raise Fail("鍵のファイルに、DB と同じファイルが指定されています")
        return get_key(key_file=f or None, key_env=e or None)
    if not sys.stdin.isatty():
        raise Fail("%sを --%s-file か --%s-env で指定してください" % (label, name.replace("_", "-"), name.replace("_", "-")))
    return check_key(getpass.getpass("%s（表示されません）: " % label), label)


def new_key(a, name, label):
    """暗号化に使う鍵。手で入れたときは2回聞き、短すぎるものは断る"""
    k = ask_key(a, name, label)
    if not getattr(a, name + "_file") and not getattr(a, name + "_env") and getpass.getpass("もう一度: ") != k:
        raise Fail("2回の入力が違います")
    if len(k) < SHORT:
        raise Fail("%sが短すぎます。%d 文字以上にしてください（sqlite_encrypt.py key で作れます）" % (label, SHORT))
    return k


def need(path, want):
    st = state(path)
    if st == "none":
        raise Fail("DB がありません: %s" % path)
    if st == "empty":
        raise Fail("空のファイルです: %s" % path)
    if want == "plain" and st == "sealed":
        raise Fail("暗号化されているか、SQLite の DB ではありません: %s" % path)
    if want == "sealed" and st == "plain":
        raise Fail("暗号化されていない DB です: %s" % path)


def key_warnings(a, db, out):
    for n in ("key_file", "new_key_file"):
        f = getattr(a, n, None)
        if not f:
            continue
        if Path(f).resolve().parent == Path(db).resolve().parent:
            out("[注意] 鍵が DB と同じフォルダにあります。一緒に盗まれないよう、別の場所に移してください: %s" % f)
        if os.name == "posix" and os.stat(f).st_mode & 0o077:
            out("[注意] 鍵のファイルを、ほかの利用者も読めます。chmod 600 で直してください: %s" % f)


def cmd_key(a, out):
    p = Path(a.file)
    if not p.resolve().parent.is_dir():
        raise Fail("フォルダがありません: %s" % p.parent)
    try:
        fd = os.open(str(p), os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
    except FileExistsError:
        raise Fail("すでにあります。今の鍵を消すと DB を開けなくなるため、上書きはしません: %s" % p)
    with os.fdopen(fd, "w", encoding="ascii", newline="\n") as f:
        # 256 ビットの乱数を、SQLCipher の「生の鍵」の形で書く。推測できない鍵なので、開くたびに鍵を伸ばす計算が要らず、接続が速い
        f.write("x'%s'\n" % secrets.token_hex(32))
    out("[ OK ] 鍵を作りました: %s" % p)
    out("[注意] この鍵をなくすと、DB も控えも二度と開けません。DB とは別の場所に、必ず写しを保管してください。")
    return 0


def finish(a, out, keep, done, note):
    if a.output:
        out("[ OK ] %s: %s" % (done, a.output))
        out("       元の DB は変更していません: %s" % a.db)
    else:
        out("[ OK ] %s: %s" % (done, a.db))
        out("       元の DB: %s" % show(keep))
        out(note)
    return 0


def cmd_encrypt(a, out):
    need(a.db, "plain")
    k = new_key(a, "key", "新しい鍵")
    key_warnings(a, a.db, out)
    keep = convert(a.db, None, k, a.output, "plain", out)
    return finish(a, out, keep, "暗号化しました",
                  "[注意] 元の DB は暗号化されていません。システムが動くことと、鍵の写しがあることを確かめたら、消してください。\n"
                  "       これまでに取った控えも、暗号化されていません。残っていないかは check で調べられます。")


def cmd_decrypt(a, out):
    need(a.db, "sealed")
    k = ask_key(a)
    keep = convert(a.db, k, None, a.output, "enc", out)
    return finish(a, out, keep, "暗号化を解きました", "[注意] この DB は、誰でも中身を読めます。扱いに注意してください。")


def cmd_rekey(a, out):
    need(a.db, "sealed")
    k = ask_key(a, "key", "今の鍵")
    open_raw(a.db, k, "ro").close()                          # 新しい鍵を聞く前に、今の鍵を確かめる
    n = new_key(a, "new_key", "新しい鍵")
    if n == k:
        raise Fail("新しい鍵が、今の鍵と同じです")
    key_warnings(a, a.db, out)
    keep = convert(a.db, k, n, a.output, "oldkey", out)
    return finish(a, out, keep, "鍵を変えました",
                  "[注意] 前に取った控えと、上の元の DB は、古い鍵で開きます。古い鍵が漏れた場合は、どちらも消してください。")


def cmd_backup(a, out):
    need(a.db, "sealed")
    k = ask_key(a)
    key_warnings(a, a.db, out)
    src, folder = Path(a.db).resolve(), Path(a.to)
    if not folder.is_dir():
        raise Fail("控えを置くフォルダがありません: %s" % folder)
    if a.keep is not None and a.keep < 1:
        raise Fail("--keep は 1 以上で指定してください")
    dst = free_name(folder, src.stem, ".bak" + src.suffix)
    con, ok = open_raw(src, k, "ro"), False
    try:
        touch(dst)
        o = driver().connect(str(dst), isolation_level=None)
        try:
            o.execute("PRAGMA cipher_log_level = NONE")
            o.execute("PRAGMA key = '%s'" % k.replace("'", "''"))
            con.backup(o)
            o.execute("PRAGMA journal_mode = DELETE")
        finally:
            o.close()
        if state(dst) != "sealed":
            raise Fail("控えが暗号化されていません")
        c = open_raw(dst, k)
        try:
            healthy(c, True)
        finally:
            c.close()
        ok = True
    finally:
        con.close()
        if not ok:
            remove(dst)
    out("[ OK ] 控えを取り、同じ鍵で開けることを確かめました: %s" % dst)
    if a.keep:
        pat = re.compile(re.escape(src.stem) + r"\.\d{8}-\d{6}(-\d+)?\.bak" + re.escape(src.suffix) + r"\Z")
        old = sorted((p for p in folder.iterdir() if pat.match(p.name)), key=lambda p: (p.stat().st_mtime_ns, p.name), reverse=True)[a.keep:]
        for p in old:
            p.unlink()
        if old:
            out("[情報] 古い控えを %d 個消しました（新しい %d 個を残す設定）" % (len(old), a.keep))
    return 0


def plain_in_zip(p):
    """zip の中にある、暗号化していない SQLite のファイルの名前"""
    with zipfile.ZipFile(str(p)) as z:
        for i in z.infolist()[:10000]:
            if i.is_dir() or i.flag_bits & 1:                # パスワード付きの項目は読めないので飛ばす
                continue
            with z.open(i) as f:
                if f.read(16) == PLAIN:
                    yield i.filename


def leftovers(folder, skip, recursive=False):
    """暗号化していない SQLite のファイルを探す。見つけたものを、表示する名前で返す"""
    items = sorted(folder.rglob("*") if recursive else folder.iterdir())
    for p in items:
        try:
            if p == skip or p.is_symlink() or not p.is_file():
                continue
            low = p.name.lower()
            if low.endswith(".gz"):
                with gzip.open(str(p), "rb") as f:
                    if f.read(16) == PLAIN:
                        yield show(p)
            elif low.endswith(".zip"):
                for n in plain_in_zip(p):
                    yield "%s（中の %s）" % (show(p), n)
            elif state(p) == "plain":
                yield show(p)
        except (OSError, EOFError, Fail, zipfile.BadZipFile, RuntimeError, NotImplementedError):
            continue


def cmd_check(a, out):
    st, bad = state(a.db), 0
    if st == "none":
        raise Fail("DB がありません: %s" % a.db)
    if st != "sealed":
        out("[ NG ] 暗号化されていません: %s" % a.db)
        bad = 1
    else:
        k = ask_key(a)
        con = open_raw(a.db, k, "ro")
        try:
            healthy(con, True)
            n = con.execute("SELECT count(*) FROM sqlite_master WHERE type = 'table' AND name NOT LIKE 'sqlite!_%' ESCAPE '!'").fetchone()[0]
            v = con.execute("PRAGMA cipher_version").fetchone()[0]
        finally:
            con.close()
        out("[ OK ] 暗号化されていて、この鍵で開けます: %s（表 %d）" % (a.db, n))
        out("[ OK ] 壊れている場所はありません（SQLCipher %s）" % v)
    key_warnings(a, a.db, out)
    folder = Path(a.db).resolve().parent
    for d in [folder] + [Path(x).resolve() for x in a.scan]:
        if not d.is_dir():
            raise Fail("フォルダがありません: %s" % show(d))
        hit = list(leftovers(d, Path(a.db).resolve(), a.recursive))
        for p in hit:
            out("[ NG ] 暗号化していない DB が残っています: %s" % p)
        if not hit:
            out("[ OK ] 暗号化していない DB は残っていません: %s" % show(d))
        bad += len(hit)
    return 1 if bad else 0


def cmd_info(a, out):
    st = state(a.db)
    if st == "none":
        raise Fail("DB がありません: %s" % a.db)
    if st == "empty":
        raise Fail("空のファイルです: %s" % a.db)
    out("[情報] ファイル: %s（%s バイト）" % (a.db, format(os.path.getsize(str(a.db)), ",")))
    if st == "plain":
        out("[注意] 暗号化されていません。誰でも中身を読めます")
        con = open_raw(a.db, None, "ro")
    elif not (a.key_file or a.key_env):
        out("[情報] 暗号化されています（または SQLite 以外のファイルです）")
        out("       中身を見るには --key-file か --key-env で鍵を指定してください")
        return 0
    else:
        k = ask_key(a)
        key_warnings(a, a.db, out)
        con = open_raw(a.db, k, "ro")
        out("[ OK ] 暗号化されていて、この鍵で開けます（SQLCipher %s）" % con.execute("PRAGMA cipher_version").fetchone()[0])
    try:
        p = {k: con.execute("PRAGMA " + k).fetchone()[0] for k in ("user_version", "application_id", "journal_mode", "page_size", "auto_vacuum")}
        out("[情報] user_version %s / application_id %s / journal_mode %s / page_size %s / auto_vacuum %s" % tuple(p[k] for k in (
            "user_version", "application_id", "journal_mode", "page_size", "auto_vacuum")))
        names = [r[0] for r in con.execute("SELECT name FROM sqlite_master WHERE type = 'table' AND name NOT LIKE 'sqlite!_%' ESCAPE '!' ORDER BY name")]
        out("[情報] 表 %d" % len(names))
        for n in names:
            try:
                c = format(con.execute("SELECT count(*) FROM %s" % q(n)).fetchone()[0], ",")
            except driver().Error:
                c = "?"
            out("       %s: %s 行" % (n, c))
    finally:
        con.close()
    return 0


COLOR = {"[ OK ]": "32", "[ NG ]": "31", "[注意]": "33", "[情報]": "36"}


def printer(stream=None):
    stream = stream or sys.stdout
    color = not os.environ.get("NO_COLOR") and (bool(os.environ.get("FORCE_COLOR")) or stream.isatty())

    def out(s):
        if color:
            s = re.sub(r"(?m)^(\[ OK \]|\[ NG \]|\[注意\]|\[情報\])", lambda m: "\x1b[%sm%s\x1b[0m" % (COLOR[m.group(1)], m.group(1)), s)
        print(s, file=stream)
    return out


def setup_output():
    """日本語を出せない出力先でも落ちないようにする。ファイルやパイプへは UTF-8 で出す"""
    for s in (sys.stdout, sys.stderr):
        try:
            utf = (s.encoding or "").lower().replace("-", "") != "utf8" and not s.isatty()
            s.reconfigure(encoding="utf-8" if utf else s.encoding, errors="replace")
        except (AttributeError, ValueError, OSError, io.UnsupportedOperation):
            pass


def main(argv=None):
    setup_output()
    p = argparse.ArgumentParser(prog="sqlite-encrypt", description="SQLite の DB を、データを確かめながら安全に暗号化します（SQLCipher を使います）",
                                epilog="くわしくは https://monou-jp.github.io/SqliteEncrypt/ をご覧ください")
    p.add_argument("--version", action="version", version="sqlite-encrypt " + __version__)
    s = p.add_subparsers(dest="cmd", metavar="コマンド", required=True)

    def cmd(name, text, output=True):
        c = s.add_parser(name, help=text, description=text)
        c.add_argument("db", metavar="DB")
        c.add_argument("--key-file", metavar="FILE", help="鍵を書いたファイル（1行）")
        c.add_argument("--key-env", metavar="NAME", help="鍵を入れた環境変数の名前")
        if output:
            c.add_argument("-o", "--output", metavar="FILE", help="入れ替えずに、別のファイルに作る")
        return c
    c = s.add_parser("key", help="推測されにくい鍵を作る", description="推測されにくい鍵を作り、本人だけが読めるファイルに書きます")
    c.add_argument("file", metavar="FILE")
    cmd("encrypt", "暗号化する（元の DB は別名で残す）")
    cmd("decrypt", "暗号化を解く")
    c = cmd("rekey", "鍵を変える")
    c.add_argument("--new-key-file", metavar="FILE", help="新しい鍵を書いたファイル")
    c.add_argument("--new-key-env", metavar="NAME", help="新しい鍵を入れた環境変数の名前")
    c = cmd("backup", "暗号化したまま控えを取り、開けるか確かめる", False)
    c.add_argument("--to", required=True, metavar="DIR", help="控えを置くフォルダ")
    c.add_argument("--keep", type=int, metavar="N", help="新しい N 個だけを残す")
    c = cmd("check", "開けるか、暗号化していない DB が残っていないか調べる", False)
    c.add_argument("--scan", action="append", default=[], metavar="DIR", help="ほかに調べるフォルダ（控えの置き場所など）")
    c.add_argument("-r", "--recursive", action="store_true", help="フォルダの中のフォルダも調べる")
    cmd("info", "暗号化されているかと、表ごとの行の数を表示する", False)
    a = p.parse_args(argv)
    try:
        s = driver() if a.cmd != "key" else None
        try:
            return globals()["cmd_" + a.cmd](a, printer())
        except (s.Error if s else ()) as e:
            raise Fail("DB の処理で失敗しました: %s" % e)
    except Fail as e:
        printer(sys.stderr)("[ NG ] %s" % e)
        return 2
    except OSError as e:
        printer(sys.stderr)("[ NG ] ファイルの処理で失敗しました: %s" % e)
        return 2
    except KeyboardInterrupt:
        print("\n中断しました。", file=sys.stderr)
        return 130


if __name__ == "__main__":
    sys.exit(main())
