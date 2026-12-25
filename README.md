# sqlite-encrypt

> SQLite の DB を、データを確かめながら安全に暗号化するツール

[![test](https://github.com/monou-jp/SqliteEncrypt/actions/workflows/test.yml/badge.svg)](https://github.com/monou-jp/SqliteEncrypt/actions/workflows/test.yml)
[![License: BSD 3-Clause](https://img.shields.io/badge/License-BSD%203--Clause-blue.svg)](LICENSE)
![Python 3.10+](https://img.shields.io/badge/Python-3.10%2B-blue.svg)
![依存](https://img.shields.io/badge/dependencies-sqlcipher3-green.svg)
![1ファイル](https://img.shields.io/badge/single--file-yes-green.svg)

控えを入れた USB の紛失や、DB ファイルの流出で、中身を読まれないようにします。暗号は、広く使われている [SQLCipher](https://www.zetetic.net/sqlcipher/) に任せます。sqlite-encrypt は、全部の行が正しく写ったかの確認、鍵の作成と変更、暗号化していない写しの消し忘れ探しなど、その前後の作業を受け持ちます。

**画像つきのマニュアル: <https://monou-jp.github.io/SqliteEncrypt/>**　/　[English](README.en.md)

![鍵を作って、暗号化する](docs/img/encrypt.png)

## 目次

- [こんなときに](#こんなときに)
- [解決できること](#解決できること)
- [インストール](#インストール)
- [まず試す（5分）](#まず試す5分)
- [コマンド](#コマンド)
- [システムを対応させる](#システムを対応させる)
- [控えを毎日取る](#控えを毎日取る)
- [安全のための仕組み](#安全のための仕組み)
- [守れるもの、守れないもの](#守れるもの守れないもの)
- [注意点](#注意点)
- [困ったとき](#困ったとき)

## こんなときに

- 院内や事務所の PC で動くシステムに、患者やお客様の情報が入っている
- 控えを USB や外付けディスクに入れて持ち運んでいる
- SQLCipher を使いたいが、移し漏れや鍵の扱いが不安
- 担当者が代わったので、DB の鍵を変えたい

## 解決できること

| 困りごと | sqlite-encrypt では |
|---|---|
| 控えを入れた USB をなくしたら、中身を読まれてしまう | 控えも暗号化したまま取り、鍵がなければ開けない |
| 暗号化したら、一部のデータや設定が消えていないか不安 | 全部の行を元の DB と比べ、版の番号などの設定も引き継ぐ |
| 鍵が違うのか、DB が壊れたのか分からない | 原因の候補を、分かる言葉で示す |
| 暗号化したのに、元の DB が残ったままになっている | `check` で、暗号化していない DB や控え（.gz / .zip の中も）を見つける |
| 暗号化されているのか、見ただけでは分からない | `info` で、暗号化の状態と表ごとの行の数を示す |

## インストール

必要なもの: **Python 3.10 以上** と **sqlcipher3**（SQLCipher を Python から使うライブラリ。pip で入ります。ビルド済みのものがない環境では、SQLCipher の開発用ファイルとコンパイラが必要です）。

### コマンドとして入れる（おすすめ）

```sh
python -m pip install git+https://github.com/monou-jp/SqliteEncrypt
sqlite-encrypt --version
```

Peewee から使う場合は `"sqlite-encrypt[peewee] @ git+https://github.com/monou-jp/SqliteEncrypt"` とします。

### 1ファイルだけ置く

`sqlite_encrypt.py` は1ファイルで動きます。システムのフォルダに置いて、import して使うこともできます。

```sh
curl -O https://raw.githubusercontent.com/monou-jp/SqliteEncrypt/main/sqlite_encrypt.py
python -m pip install sqlcipher3
python sqlite_encrypt.py --version
```

この場合は、以下の `sqlite-encrypt` を `python sqlite_encrypt.py` に読み替えてください。

> **ヒント:** システム全体の Python を汚したくないときは、先に `python -m venv .venv` で作業用の環境を作り、有効にしてから入れてください。

## まず試す（5分）

見本の DB を作って、手元で一通り試せます。見本の名前などは架空のものです。

```sh
git clone https://github.com/monou-jp/SqliteEncrypt
cd SqliteEncrypt
python -m pip install .

python examples/make_sample.py                                   # 見本の DB（sample/data/app.db）を作る
sqlite-encrypt key sample/app.key                                # 鍵を作る
sqlite-encrypt info sample/data/app.db                           # 今は暗号化されていない
sqlite-encrypt encrypt sample/data/app.db --key-file sample/app.key   # 暗号化する
sqlite-encrypt info sample/data/app.db --key-file sample/app.key      # 暗号化され、同じ行の数がある
sqlite-encrypt check sample/data/app.db --key-file sample/app.key     # 消し忘れとして、元の DB が見つかる
```

`sample/` と `*.key` は `.gitignore` に入っているので、誤ってコミットされません。

## 使い方の流れ

![使い方の流れ](docs/img/flow.svg)

1. **鍵を作る** — `key` で作り、DB とは別の場所に置く。写しを別に保管する
2. **暗号化する** — システムを止めてから `encrypt`。全部の行を比べてから入れ替える
3. **システムを対応させる** — 接続の部分を `sqlite_encrypt.connect()` に変える（[下記](#システムを対応させる)）
4. **確かめる** — システムを動かし、`check` で元の DB や古い控えの消し忘れを探して消す

## コマンド

| コマンド | 内容 |
|---|---|
| `sqlite-encrypt key ../app.key` | 推測できない鍵（256 ビット）を作り、本人だけが読めるファイルに書く |
| `sqlite-encrypt encrypt app.db --key-file ../app.key` | 暗号化する（元の DB は `app.<日時>.plain.db` として残す） |
| `sqlite-encrypt encrypt app.db --key-file ../app.key -o app-enc.db` | 入れ替えずに、別のファイルに作る（お試しや、暗号化した写しを渡すとき） |
| `sqlite-encrypt info app.db --key-file ../app.key` | 暗号化の状態、設定、表ごとの行の数を見る（鍵なしなら、暗号化されているかだけ） |
| `sqlite-encrypt check app.db --key-file ../app.key --scan 控え -r` | 開けるか、壊れていないか、暗号化していない DB が残っていないか調べる |
| `sqlite-encrypt backup app.db --key-file ../app.key --to 控え --keep 14` | 使用中でも、暗号化したまま控えを取る。新しい14個を残す |
| `sqlite-encrypt rekey app.db --key-file ../app.key --new-key-file ../new.key` | 鍵を変える |
| `sqlite-encrypt decrypt app.db --key-file ../app.key` | 暗号化を解く（元の暗号化した DB は `.enc.db` として残す） |

鍵の渡し方は、どのコマンドも次の3つから選べます。鍵をコマンドの引数に直接書く方法は、履歴やほかの利用者から見えるため用意していません。

- `--key-file FILE` — 鍵を1行で書いたファイル
- `--key-env NAME` — 鍵を入れた環境変数の名前
- どちらも付けない — 画面で入力する（表示されません。暗号化では2回聞きます）

すべての指定は `sqlite-encrypt --help`、`sqlite-encrypt <コマンド> --help` で確認できます。

### 終了コード

| コード | 意味 |
|---|---|
| 0 | 成功 |
| 1 | `check` で問題が見つかった |
| 2 | 指定の間違いや失敗（元の DB は変わっていません） |
| 130 | Ctrl+C で中断した |

### 画面の例

| 消し忘れを調べる | 鍵が違うとき |
|---|---|
| ![消し忘れを調べる](docs/img/check.png) | ![鍵が違うとき](docs/img/wrong.png) |

| 状態を見る | 控えを取る |
|---|---|
| ![状態を見る](docs/img/info.png) | ![暗号化したまま控えを取る](docs/img/backup.png) |

## システムを対応させる

暗号化した DB は、標準の `sqlite3` では開けません。`sqlite_encrypt.py` を import できるようにして（pip で入れるか、システムのフォルダに置く）、接続の部分を変えます。

`sqlite3` を直接使っている場合（`sqlite3.connect` と同じように使えます）:

```python
import sqlite_encrypt

con = sqlite_encrypt.connect("data/app.db", key_file="/home/user/app.key")
con.execute("SELECT ...")
```

Peewee の場合:

```python
import sqlite_encrypt

db = sqlite_encrypt.peewee_db("data/app.db", key_file="/home/user/app.key", pragmas={"foreign_keys": 1})
```

| 引数・関数 | 内容 |
|---|---|
| `key_file=` / `key_env=` / `key=` | 鍵の渡し方。どれか1つ |
| `create=True` | DB がなければ、暗号化した新しい DB を作る |
| そのほかの引数 | `sqlcipher3.connect` にそのまま渡す（`timeout=`、`check_same_thread=` など） |
| `sqlite_encrypt.is_encrypted(path)` | 暗号化されていれば `True`（起動時の確認に） |
| `sqlite_encrypt.WrongKey` | 鍵が違うときの例外（`sqlite_encrypt.Fail` の一種） |

暗号化されていない DB を渡すと、黙って開かずに `Fail` で止まります。暗号化を忘れたまま運用が続くことを防ぎます。

[examples/app_example.py](examples/app_example.py) に、起動時に確かめて使う例があります。

## 控えを毎日取る

`backup` はシステムが動いている間でも使えます。取った控えが同じ鍵で開けるか、壊れていないかまで確かめます。

Linux / macOS（cron。毎日 2:30 に取り、14日分を残す）:

```cron
30 2 * * * /usr/local/bin/sqlite-encrypt backup /srv/app/data/app.db --key-file /etc/app/app.key --to /mnt/backup --keep 14 >> /var/log/app-backup.log 2>&1
```

Windows（タスク スケジューラ）:

```bat
schtasks /Create /SC DAILY /ST 02:30 /TN "app-backup" /TR "\"C:\Python313\Scripts\sqlite-encrypt.exe\" backup C:\app\data\app.db --key-file D:\keys\app.key --to E:\backup --keep 14"
```

月に1度は `check` で控えの置き場所も調べると安心です。

```sh
sqlite-encrypt check app.db --key-file ../app.key --scan /mnt/backup -r
```

## 安全のための仕組み

![encrypt の中で行う手順](docs/img/safety.svg)

| 仕組み | 内容 |
|---|---|
| 全部の行を確認 | 写した DB を渡された鍵で開き直し、構造・全部の行・値の型（数の 1 と文字の "1" も区別）を元の DB と比べる |
| 設定の引き継ぎ | SQLCipher の書き出しでは失われる `user_version`・`application_id`・WAL・`auto_vacuum` を引き継ぐ |
| 失敗したら元のまま | 入れ替えるのは最後だけ。途中で失敗したら、作りかけを消して元の DB を残す |
| 書き込みとの競合 | 作業中はほかからの書き込みを待たせ、入れ替えの前後で書き込みがなかったか確かめる。あれば元に戻して止まる |
| 権限・持ち主 | 新しい DB は元の DB と同じ権限・持ち主にする（root で実行しても、システムが開けなくならない） |
| 一時ファイル | 作業中の並べ替えなどは、ディスクの一時ファイルではなくメモリーで行う |
| 鍵の扱い | 鍵は引数で受け取らず、画面にも出さない。鍵が DB と同じフォルダにある、ほかの利用者が読める、といった置き方を警告する |

## 守れるもの、守れないもの

- **守れる:** 控えの紛失、DB ファイルだけの流出、PC の盗難（鍵を別の場所に置いた場合）
- **守れない:** システムにログインされた場合、鍵ごとサーバに侵入された場合、画面や印刷からの情報漏れ

鍵を DB と同じ PC に置くと、PC ごと盗まれたときに両方が渡ります。PC の盗難に備えるなら、BitLocker や FileVault などのディスク全体の暗号化も使ってください。

### 鍵の決めごと（例）

- 鍵の写しを、DB とは別の場所に2つ以上保管する（例: 金庫に入れた紙と、パスワード管理ソフト）
- 誰が持っているかを記録し、担当者が代わったら `rekey` で変える
- 半年に1度は、控えを写しの鍵で開けるか（`info --key-file`）確かめる

## 注意点

- **鍵をなくすと、DB も控えも二度と開けません。** 作った人にも、門王にも戻せません。
- **encrypt のあと、元の DB と前に取った控えは、暗号化されずに残ります。** 動作を確かめてから消してください。SSD や USB では、消しても復元される場合があります。
- 暗号化や鍵の変更の間は、システムを止めてください。使用中なら、何もせずに止まります。
- 標準の `sqlite3` を使う道具では開けません。控えは `backup` で取ってください。
- SQLCipher 4 の形式だけに対応しています。
- Windows では、鍵のファイルをほかの利用者が読めないよう、フォルダの権限を設定してください。
- 配布するシステムに組み込むときは、[SQLCipher のライセンス](https://www.zetetic.net/sqlcipher/license/)に従い、著作権表示を載せてください。

## 困ったとき

| 表示 | 原因と対処 |
|---|---|
| `sqlcipher3 が入っていません` | `python -m pip install sqlcipher3` を、使う Python で実行する |
| `開けません。鍵が違うか…` | 鍵のファイルを確かめる。`rekey` 前の控えは古い鍵で開く。SQLCipher 3 以前で作った DB は対象外 |
| `DB が使用中か、書き込めません` | システムを止めてから、もう一度実行する |
| `作業中に DB が書き換えられました` | 同上。元の DB はそのまま残っています |
| `空き容量が足りません` | DB と同じくらいの空きを作る |
| `[注意] 鍵が DB と同じフォルダにあります` | 鍵を別のフォルダ（できれば別のディスク）に移す |

不具合は [Issue](https://github.com/monou-jp/SqliteEncrypt/issues) へ。脆弱性は公開せず、[SECURITY.md](SECURITY.md) の方法でお知らせください。

## 開発

```sh
python -m pip install -e ".[dev]"
python -m unittest discover -s tests
ruff check .
```

ファイル構成:

```
sqlite_encrypt.py        本体（1ファイル）
tests/                   テスト
examples/                見本の DB を作る例、システムから使う例
docs/                    GitHub Pages のマニュアル（docs/index.html）と画像
.github/                 CI、Issue と PR のひな形
```

GitHub Pages は、リポジトリの Settings → Pages で「Deploy from a branch」「main」「/docs」を選ぶと公開されます。

参加のしかたは [CONTRIBUTING.md](CONTRIBUTING.md)、変更履歴は [CHANGELOG.md](CHANGELOG.md) をご覧ください。

## ライセンス

[BSD 3-Clause License](LICENSE)

SQLite は Hipp, Wyrick & Company, Inc. の登録商標です。SQLCipher は Zetetic LLC の商標です。このツールは、どちらの公式プロジェクトとも関係ありません。

制作: [門王](https://monou.jp)
