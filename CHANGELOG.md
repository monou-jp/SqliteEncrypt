# 変更履歴

このプロジェクトの主な変更を記録します。書き方は [Keep a Changelog](https://keepachangelog.com/ja/1.1.0/)、版の付け方は [セマンティック バージョニング](https://semver.org/lang/ja/) に従います。

## [Unreleased]

## [1.1.0] - 2026-12-25

### 追加

- `info` コマンド: 暗号化の状態、設定、表ごとの行の数を表示する（鍵なしでも、暗号化されているかは分かる）
- `check -r`（`--recursive`）: フォルダの中のフォルダも調べる
- `check` が `.zip` の中の、暗号化していない DB も見つける
- `is_encrypted()` 関数
- `examples/app_example.py`（システムから使う例）
- 英語の README（README.en.md）

### 変更

- 必要な Python を 3.10 以上にした（テストしている版に合わせた）
- 画面に出すファイルの名前を、今のフォルダからの相対にした（利用者名などが写らないように）
- エラーの `[ NG ]` にも色を付けた
- `backup` でも、鍵の置き場所の注意を出す

### 修正

- 確かめてから入れ替えるまでのわずかな間に DB へ書き込まれると、その書き込みが失われるおそれがあった。入れ替えのあとにも確かめ、書き込みがあれば元に戻して止まる
- root などで実行すると、入れ替えた DB の持ち主が変わり、システムが開けなくなることがあった。元の DB の持ち主を引き継ぐ
- 作業中の並べ替えなどで、ディスクの一時ファイルに中身が書き出されないようにした（`temp_store = MEMORY`）
- 大きなファイルを鍵のファイルに指定すると、全部を読み込んでいた。4 KB を超えるものは断る
- Windows で、テストが DB を開いたままにしていたため失敗していた
- ドキュメントの GitHub の URL を、実際のリポジトリ（monou-jp/SqliteEncrypt）に合わせた

## 1.0.0 - 2026-12-25（非公開）

### 追加

- 暗号化・解除・鍵の変更（全部の行を確かめてから入れ替え）
- 鍵の作成、暗号化したままの控え、暗号化していない DB の消し忘れ探し
- システムから使うための `connect` と `peewee_db`

[Unreleased]: https://github.com/monou-jp/SqliteEncrypt/compare/v1.1.0...HEAD
[1.1.0]: https://github.com/monou-jp/SqliteEncrypt/releases/tag/v1.1.0
