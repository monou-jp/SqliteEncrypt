"""システムから sqlite_encrypt を使う例です。

    python examples/app_example.py sample/data/app.db sample/app.key

起動時に、DB が暗号化されていることと鍵が合っていることを確かめてから使います。
鍵は、ファイル（key_file）か環境変数（key_env）で渡します。プログラムの中に直接書かないでください。
"""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))  # 1ファイルで置いたときと同じように import する
import sqlite_encrypt  # noqa: E402


def open_db(path, key_file):
    try:
        return sqlite_encrypt.connect(path, key_file=key_file)
    except sqlite_encrypt.WrongKey:
        sys.exit("鍵が違います。鍵のファイルを確かめてください: %s" % key_file)
    except sqlite_encrypt.Fail as e:                          # 暗号化されていない、DB がない、など
        sys.exit(str(e))


def main():
    if len(sys.argv) != 3:
        sys.exit(__doc__)
    db, key = sys.argv[1], sys.argv[2]
    con = open_db(db, key)
    try:
        tables = [r[0] for r in con.execute("SELECT name FROM sqlite_master WHERE type = 'table' ORDER BY name")]
        for t in tables:
            n = con.execute('SELECT count(*) FROM "%s"' % t.replace('"', '""')).fetchone()[0]
            print("%s: %d 行" % (t, n))
    finally:
        con.close()


if __name__ == "__main__":
    main()
