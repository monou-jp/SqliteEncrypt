import contextlib
import gzip
import zipfile
import io
import os
import shutil
import sqlite3
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import sqlite_encrypt as lk  # noqa: E402

K = "it's a テスト用の鍵 0123456789"
SQL = """PRAGMA user_version=5;PRAGMA application_id=77;
CREATE TABLE norow(a);INSERT INTO norow VALUES('HIMITSU'),(x'48'),('H'),(1),(1.0),(NULL);DELETE FROM norow WHERE rowid=2;
CREATE TABLE "表 '1"(id INTEGER PRIMARY KEY AUTOINCREMENT, 氏名 TEXT UNIQUE);INSERT INTO "表 '1"(氏名) VALUES('見本'),('b');DELETE FROM "表 '1" WHERE id=2;
CREATE TABLE wr(k TEXT PRIMARY KEY, v) WITHOUT ROWID;INSERT INTO wr VALUES('b',1),('a',2);
CREATE TABLE r(rowid, _rowid_, oid);INSERT INTO r VALUES(3,2,1);
CREATE VIEW vv AS SELECT * FROM wr;CREATE TRIGGER tr AFTER INSERT ON norow BEGIN INSERT INTO wr VALUES('t',9);END;CREATE INDEX i ON norow(a);ANALYZE;"""


class Base(unittest.TestCase):
    def setUp(self):
        self.root = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, str(self.root), True)
        self.d = self.root / "data"
        self.d.mkdir()
        self.db = self.d / "app.db"
        self.k = self.key("k", K)

    def key(self, name, text):
        p = self.root / name
        p.write_text(text + "\n", encoding="utf-8")
        p.chmod(0o600)
        return p

    def make(self, sql=SQL):
        c = sqlite3.connect(str(self.db))
        c.executescript(sql)
        c.close()

    def go(self, *a):
        o, e = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(o), contextlib.redirect_stderr(e):
            try:
                c = lk.main([str(x) for x in a])
            except SystemExit as x:
                c = x.code
        return c, o.getvalue() + e.getvalue()

    def ok(self, *a):
        c, o = self.go(*a)
        self.assertEqual(c, 0, o)
        return o

    def names(self):
        return sorted(p.name for p in self.d.iterdir())

    def one(self, tag):
        return next(p for p in self.d.iterdir() if ".%s." % tag in p.name)


class ConvertTest(Base):
    def test_round_trip(self):
        self.make()
        self.db.chmod(0o640)
        raw = self.db.read_bytes()
        o = self.ok("encrypt", self.db, "--key-file", self.k)
        self.assertNotIn(K, o)
        self.assertEqual(self.one("plain").read_bytes(), raw)
        data = self.db.read_bytes()
        self.assertNotIn(b"HIMITSU", data)
        self.assertNotIn(b"CREATE", data)
        if os.name == "posix":
            self.assertEqual(self.db.stat().st_mode & 0o777, 0o640)
        c = sqlite3.connect(str(self.db))
        try:
            with self.assertRaises(sqlite3.DatabaseError):
                c.execute("SELECT * FROM sqlite_master")
        finally:
            c.close()                                         # Windows では、開いたままだと入れ替えられない
        self.ok("decrypt", self.db, "--key-file", self.k)
        a, b = sqlite3.connect(str(self.one("plain"))), sqlite3.connect(str(self.db))
        self.addCleanup(a.close)
        self.addCleanup(b.close)
        for s in ("SELECT type, name, sql FROM sqlite_master ORDER BY 1, 2", 'SELECT * FROM "表 \'1"', "SELECT * FROM wr", "SELECT * FROM r"):
            self.assertEqual(a.execute(s).fetchall(), b.execute(s).fetchall(), s)
        for s in ("PRAGMA user_version", "PRAGMA application_id", "SELECT rowid, a, typeof(a) FROM norow", "SELECT * FROM sqlite_sequence", "PRAGMA integrity_check"):
            self.assertEqual(a.execute(s).fetchall(), b.execute(s).fetchall(), s)
        self.assertEqual(len(self.names()), 3)

    def test_wal_fts_autovacuum(self):
        self.make("PRAGMA auto_vacuum=2;PRAGMA journal_mode=WAL;CREATE VIRTUAL TABLE f USING fts5(t);INSERT INTO f VALUES('hello');")
        self.ok("encrypt", self.db, "--key-file", self.k)
        c = lk.connect(self.db, key=K)
        self.addCleanup(c.close)
        self.assertEqual(c.execute("PRAGMA journal_mode").fetchone()[0], "wal")
        self.assertEqual(int(c.execute("PRAGMA auto_vacuum").fetchone()[0]), 2)
        self.assertEqual(c.execute("SELECT t FROM f WHERE f MATCH 'hello'").fetchall(), [("hello",)])

    def test_output(self):
        self.make()
        raw = self.db.read_bytes()
        e = self.d / "enc.db"
        self.ok("encrypt", self.db, "--key-file", self.k, "-o", e)
        self.assertEqual(self.db.read_bytes(), raw)
        self.assertEqual(self.names(), ["app.db", "enc.db"])
        self.assertEqual(self.go("encrypt", self.db, "--key-file", self.k, "-o", e)[0], 2)
        self.assertEqual(lk.state(e), "sealed")

    def test_rekey(self):
        self.make()
        n = self.key("n", "another-long-key-9876543210")
        self.ok("encrypt", self.db, "--key-file", self.k)
        self.assertEqual(self.go("rekey", self.db, "--key-file", n, "--new-key-file", self.k)[0], 2)
        self.ok("rekey", self.db, "--key-file", self.k, "--new-key-file", n)
        with self.assertRaises(lk.WrongKey):
            lk.connect(self.db, key_file=self.k)
        lk.connect(self.db, key_file=n).close()
        lk.connect(self.one("oldkey"), key_file=self.k).close()
        self.assertIn("同じ", self.go("rekey", self.db, "--key-file", n, "--new-key-file", n)[1])

    def test_wrong_state(self):
        self.make()
        self.assertEqual(self.go("decrypt", self.db, "--key-file", self.k)[0], 2)
        self.ok("encrypt", self.db, "--key-file", self.k)
        before = self.names()
        self.assertIn("暗号化されているか", self.go("encrypt", self.db, "--key-file", self.k)[1])
        self.assertIn("鍵が違う", self.go("decrypt", self.db, "--key-file", self.key("w", "wrong-wrong-wrong-wrong"))[1])
        self.assertEqual(self.go("encrypt", self.d / "none.db", "--key-file", self.k)[0], 2)
        self.assertEqual(self.names(), before)


class FailureTest(Base):
    """失敗したら、元の DB がそのまま残り、作りかけのファイルが残らないこと"""
    def check(self, word):
        before = self.names()
        raw = self.db.read_bytes()
        c, o = self.go("encrypt", self.db, "--key-file", self.k)
        self.assertEqual(c, 2, o)
        self.assertIn(word, o)
        self.assertEqual(self.names(), before)
        self.assertEqual(self.db.read_bytes(), raw)

    def test_data_mismatch(self):
        self.make()
        real = lk.compare

        def broken(a, b):
            b.execute("UPDATE wr SET v = '1' WHERE k = 'b'")  # 数の 1 と文字の「1」
            return real(a, b)
        with mock.patch.object(lk, "compare", broken):
            self.check("表: wr")

    def test_rename_fails(self):
        self.make()
        real = os.rename

        def bad(a, b):
            if ".tmp" in a:
                raise PermissionError(13, "x")
            real(a, b)
        with mock.patch.object(lk.os, "rename", bad):
            self.check("入れ替えられません")

    def test_written_during_work(self):
        self.make()
        real = lk.build

        def build(*a):
            real(*a)
            os.utime(str(self.db), (1, 1))
        with mock.patch.object(lk, "build", build):
            self.check("書き換えられました")

    def hold(self, sql):
        """別のプロセスで DB をつかんでおく（同じプロセスの中では、ロックが効かないため）"""
        p = subprocess.Popen([sys.executable, "-c", "import sqlite3,sys;c=sqlite3.connect(sys.argv[1],isolation_level=None);c.execute(sys.argv[2]).fetchall();print('ok',flush=True);sys.stdin.read()",
                              str(self.db), sql], stdin=subprocess.PIPE, stdout=subprocess.PIPE)
        self.assertEqual(p.stdout.read(2), b"ok")
        self.addCleanup(p.communicate)
        real = lk.open_raw
        m = mock.patch.object(lk, "open_raw", lambda path, key, mode="rw": real(path, key, mode, .05))
        m.start()
        self.addCleanup(m.stop)

    def test_locked(self):
        self.make()
        self.hold("BEGIN IMMEDIATE")
        c, o = self.go("encrypt", self.db, "--key-file", self.k)
        self.assertEqual(c, 2, o)
        self.assertIn("使用中", o)
        self.assertEqual([n for n in self.names() if "journal" not in n], ["app.db"])

    def test_wal_in_use(self):
        self.make("PRAGMA journal_mode=WAL;" + SQL)
        self.hold("SELECT * FROM wr")
        self.assertIn("使用中", self.go("encrypt", self.db, "--key-file", self.k)[1])
        c = sqlite3.connect(str(self.db))
        self.addCleanup(c.close)
        self.assertEqual(c.execute("PRAGMA journal_mode").fetchone()[0], "wal")
        self.assertEqual(c.execute("SELECT count(*) FROM wr").fetchone()[0], 2)
        self.assertFalse([n for n in self.names() if ".tmp" in n])

    def test_writers_wait(self):
        """写している間は、ほかのプロセスから書き込めない"""
        self.make()
        real, seen = lk.build, []

        def build(*a):
            seen.append(subprocess.run([sys.executable, "-c", "import sqlite3,sys;sqlite3.connect(sys.argv[1],timeout=.05).execute('INSERT INTO wr VALUES(5,5)')", str(self.db)],
                                       stderr=subprocess.PIPE).stderr)
            real(*a)
            seen.append(subprocess.run([sys.executable, "-c", "import sqlite3,sys;sqlite3.connect(sys.argv[1],timeout=.05).execute('INSERT INTO wr VALUES(5,5)')", str(self.db)],
                                       stderr=subprocess.PIPE).stderr)
        with mock.patch.object(lk, "build", build):
            self.ok("encrypt", self.db, "--key-file", self.k)
        self.assertTrue(all(b"locked" in x for x in seen), seen)

    def test_written_just_before_swap(self):
        """確かめたあと、入れ替えの直前に書き込まれたら、元に戻す"""
        self.make()
        real = os.rename

        def rename(a, b):
            real(a, b)
            if ".plain." in str(b):
                os.utime(str(b), (1, 1))
        with mock.patch.object(lk.os, "rename", rename):
            self.check("書き換えられました")

    def test_disk_full(self):
        self.make()
        with mock.patch.object(lk.shutil, "disk_usage", lambda p: mock.Mock(free=10)):
            self.check("空き容量")


class KeyTest(Base):
    def test_key_command(self):
        p = self.root / "new.key"
        o = self.ok("key", p)
        k = lk.read_key_file(p)
        self.assertRegex(k, r"\Ax'[0-9a-f]{64}'\Z")
        self.assertNotIn(k, o)
        if os.name == "posix":
            self.assertEqual(p.stat().st_mode & 0o777, 0o600)
        self.assertEqual(self.go("key", p)[0], 2)
        self.assertEqual(lk.read_key_file(p), k)

    def test_generated_key_everywhere(self):
        """「生の鍵」の形でも、全部のコマンドと接続で使える"""
        self.make()
        a, b = self.root / "a.key", self.root / "b.key"
        self.ok("key", a)
        self.ok("key", b)
        self.ok("encrypt", self.db, "--key-file", a)
        self.ok("rekey", self.db, "--key-file", a, "--new-key-file", b)
        self.ok("backup", self.db, "--key-file", b, "--to", self.root)
        lk.connect(self.db, key_file=b).close()
        with self.assertRaises(lk.WrongKey):
            lk.connect(self.db, key_file=a)
        with self.assertRaises(lk.WrongKey):                 # x'...' を普通の文字の鍵として扱っていないこと
            lk.connect(self.db, key=lk.read_key_file(b)[2:-1])
        self.ok("decrypt", self.db, "--key-file", b)

    def test_bad_keys(self):
        self.make()
        for t in ("short", "", "a" * 20 + "\n" + "b" * 20):
            self.assertEqual(self.go("encrypt", self.db, "--key-file", self.key("b", t))[0], 2, t)
        self.assertEqual(self.go("encrypt", self.db, "--key-file", self.db)[0], 2)
        self.assertEqual(self.go("encrypt", self.db, "--key-env", "LITEKAGI_NONE")[0], 2)
        self.assertEqual(self.names(), ["app.db"])

    def test_env_and_crlf(self):
        self.make()
        (self.root / "crlf").write_bytes(b"\xef\xbb\xbf" + K.encode() + b"\r\n")
        with mock.patch.dict(os.environ, {"LITEKAGI_TEST": K}):
            self.ok("encrypt", self.db, "--key-env", "LITEKAGI_TEST")
        lk.connect(self.db, key_file=self.root / "crlf").close()

    def test_big_key_file(self):
        self.make()
        p = self.key("big", "a" * 5000)
        self.assertIn("大きすぎ", self.go("encrypt", self.db, "--key-file", p)[1])
        self.assertEqual(self.names(), ["app.db"])

    def test_same_folder_warning(self):
        self.make()
        p = self.d / "app.key"
        p.write_text(K, encoding="utf-8")
        self.assertIn("同じフォルダ", self.ok("encrypt", self.db, "--key-file", p))


class UseTest(Base):
    def test_connect_guards(self):
        self.make()
        with self.assertRaisesRegex(lk.Fail, "暗号化されていない"):
            lk.connect(self.db, key=K)
        with self.assertRaises(lk.Fail):
            lk.connect(self.d / "no.db", key=K)
        self.assertFalse((self.d / "no.db").exists())
        with self.assertRaises(lk.Fail):
            lk.connect(self.db)
        c = lk.connect(self.d / "new.db", key=K, create=True)
        c.execute("CREATE TABLE t(a)")
        c.commit()
        c.close()
        self.assertEqual(lk.state(self.d / "new.db"), "sealed")
        lk.connect(self.d / "new.db", key=K).close()

    def test_peewee(self):
        try:
            import peewee
        except ImportError:
            self.skipTest("peewee なし")
        db = lk.peewee_db(self.d / "p.db", key=K, create=True, pragmas={"foreign_keys": 1})

        class T(peewee.Model):
            name = peewee.CharField()

            class Meta:
                database = db
        db.create_tables([T])
        T.create(name="HIMITSU")
        self.assertEqual(T.get().name, "HIMITSU")
        db.close()
        self.assertNotIn(b"HIMITSU", (self.d / "p.db").read_bytes())
        with self.assertRaises(lk.WrongKey):
            lk.peewee_db(self.d / "p.db", key="x" * 20)

    def test_backup(self):
        self.make()
        b = self.root / "bak"
        b.mkdir()
        (b / "app.other.db").write_bytes(b"x")
        self.ok("encrypt", self.db, "--key-file", self.k)
        for _ in range(4):
            self.ok("backup", self.db, "--key-file", self.k, "--to", b, "--keep", "2")
        got = [p for p in b.iterdir() if ".bak" in p.name]
        self.assertEqual(len(got), 2)
        self.assertTrue((b / "app.other.db").exists())
        x, y = lk.open_raw(self.db, K), lk.open_raw(got[0], K)
        lk.compare(x, y)
        x.close()
        y.close()
        self.assertEqual(self.go("backup", self.db, "--key-file", self.key("w", "w" * 20), "--to", b)[0], 2)
        self.assertEqual(len(list(b.iterdir())), 3)

    def test_check(self):
        self.make()
        self.assertEqual(self.go("check", self.db, "--key-file", self.k)[0], 1)
        self.ok("encrypt", self.db, "--key-file", self.k)
        c, o = self.go("check", self.db, "--key-file", self.k)
        self.assertEqual(c, 1)
        self.assertIn(".plain.db", o)
        p = self.one("plain")
        g = self.root / "g"
        g.mkdir()
        with gzip.open(str(g / "x.db.gz"), "wb") as f:
            f.write(p.read_bytes())
        p.unlink()
        self.ok("check", self.db, "--key-file", self.k)
        self.assertEqual(self.go("check", self.db, "--key-file", self.k, "--scan", g)[0], 1)
        raw = bytearray(self.db.read_bytes())
        raw[5000] ^= 1
        self.db.write_bytes(bytes(raw))
        self.assertEqual(self.go("check", self.db, "--key-file", self.k)[0], 2)

    def test_check_zip_and_recursive(self):
        self.make()
        self.ok("encrypt", self.db, "--key-file", self.k)
        p = self.one("plain")
        b = self.root / "bak"
        (b / "2026" / "12").mkdir(parents=True)
        with zipfile.ZipFile(str(b / "old.zip"), "w") as z:
            z.write(str(p), "inner/app.db")
            z.writestr("readme.txt", "x")
        shutil.move(str(p), str(b / "2026" / "12" / "app.db"))
        c, o = self.go("check", self.db, "--key-file", self.k, "--scan", b)
        self.assertEqual(c, 1, o)
        self.assertIn("inner/app.db", o)
        self.assertNotIn("2026", o)
        c, o = self.go("check", self.db, "--key-file", self.k, "--scan", b, "-r")
        self.assertEqual(c, 1, o)
        self.assertIn(str(Path("2026", "12", "app.db")), o)
        (b / "old.zip").unlink()
        (b / "2026" / "12" / "app.db").unlink()
        self.ok("check", self.db, "--key-file", self.k, "--scan", b, "-r")

    def test_info(self):
        self.make()
        o = self.ok("info", self.db)
        self.assertIn("暗号化されていません", o)
        self.assertIn("norow: 5 行", o)
        self.assertIn("user_version 5", o)
        self.assertFalse(lk.is_encrypted(self.db))
        self.ok("encrypt", self.db, "--key-file", self.k)
        self.assertTrue(lk.is_encrypted(self.db))
        o = self.ok("info", self.db)
        self.assertIn("鍵を指定", o)
        self.assertNotIn("norow", o)
        o = self.ok("info", self.db, "--key-file", self.k)
        self.assertIn("この鍵で開けます", o)
        self.assertIn("norow: 5 行", o)
        self.assertIn("application_id 77", o)
        self.assertEqual(self.go("info", self.db, "--key-file", self.key("w", "w" * 20))[0], 2)
        self.assertEqual(self.go("info", self.d / "none.db")[0], 2)
        with self.assertRaises(lk.Fail):
            lk.is_encrypted(self.d / "none.db")


if __name__ == "__main__":
    unittest.main()
