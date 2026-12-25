# 開発に参加する

不具合の報告、機能の提案、プルリクエストを歓迎します。脆弱性は公開の Issue ではなく、[SECURITY.md](SECURITY.md) の方法でお知らせください。

## 方針

- 1ファイル（`sqlite_encrypt.py`）で動くことを保ちます。必要なライブラリは sqlcipher3 だけです
- 暗号の処理や設定を、自分で作ったり変えたりしません
- 元の DB に触る変更には、途中で失敗しても元の DB が残ることを確かめるテストを付けます
- 画面に出す言葉は、専門用語を避け、何が起きて次に何をすればよいかが分かるように書きます

## 手元での準備

```sh
git clone https://github.com/monou-jp/SqliteEncrypt
cd SqliteEncrypt
python -m venv .venv
. .venv/bin/activate            # Windows では .venv\Scripts\activate
python -m pip install -e ".[dev]"
```

## 確かめる

```sh
python -W error::ResourceWarning -m unittest discover -s tests -v
ruff check .
```

CI では Windows・macOS・Linux と、複数の Python で同じテストを動かします。

## プルリクエスト

1. `main` から作業用のブランチを作る
2. 変更とテストを書く
3. 必要なら README.md・docs/index.html・CHANGELOG.md（`[Unreleased]` の下）も直す
4. プルリクエストを送る

## 版を出す（管理者向け）

1. `sqlite_encrypt.py` の `__version__` と CHANGELOG.md を更新する
2. `git tag v1.2.3 && git push --tags`
3. GitHub の Releases で、CHANGELOG の内容を載せて公開する
