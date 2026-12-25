"""試すための DB（sample/data/app.db）を作ります。人の名前などは架空のものです。"""
import sqlite3
import sys
from pathlib import Path

d = Path(sys.argv[1] if len(sys.argv) > 1 else "sample") / "data"
if (d / "app.db").exists():
    sys.exit("すでにあります: %s（作り直すときは消してください）" % (d / "app.db"))
d.mkdir(parents=True, exist_ok=True)
con = sqlite3.connect(str(d / "app.db"))
con.executescript("""
PRAGMA user_version = 3;
CREATE TABLE 患者 (id INTEGER PRIMARY KEY, 氏名 TEXT);
CREATE TABLE 予約 (id INTEGER PRIMARY KEY, 患者id INTEGER, 日付 TEXT);
""")
con.executemany("INSERT INTO 患者 (氏名) VALUES (?)", [("見本 %d" % i,) for i in range(1, 241)])
con.executemany("INSERT INTO 予約 (患者id, 日付) VALUES (?, ?)", [(i % 240 + 1, "2026-12-01") for i in range(860)])
con.commit()
con.close()
print("作りました: %s" % (d / "app.db"))
