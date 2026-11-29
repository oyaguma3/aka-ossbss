# よくあるパスワードの一覧

`common12.txt` は、パスワードを決めるときに断る「よくあるパスワード」の一覧です（設計概要 §5.3）。外のサービスには問い合わせず、この一覧と照らします。

| 項目 | 内容 |
|---|---|
| 出どころ | [danielmiessler/SecLists](https://github.com/danielmiessler/SecLists) の `Passwords/Common-Credentials/` の 2 つ: `100k-most-used-passwords-NCSC.txt`（英国の NCSC が公開した、漏えいで多く見つかったパスワードの上位 10 万件の写し）と `Pwdb_top-1000000.txt`（漏えいしたデータベースから数えた上位 100 万件） |
| 取ったコミット | `ba0ab4140247b1a1d31bd829053fe70df2d40bbd`（2026-11-28） |
| 元のファイルの SHA-256 | NCSC: `c2e5696882c603b76bb67a47ee970897e5a76fc4c3f5547abe3d0ca340c576e0`（99,840 行）、Pwdb: `e9a88f67aafe65496682dc374559ee714e978bee50314767494c3e37a18c9fc8`（1,000,000 行） |
| ライセンス | SecLists は MIT License（`LICENSE-SecLists`。GitHub の API でリポジトリのライセンスが MIT であることを確かめた） |
| 加工 | NFKC にそろえて小文字にし、12 文字以上 128 文字以下のものだけを残して、重なりを除き、並べ替えた（30,381 行。NCSC から 1,197 件、Pwdb から 31,116 件で、重なりと、メールアドレスの形の行（漏えいしたデータの他人のアドレス。公開のリポジトリに写さない）を除いた数。OWASP ASVS 6.2.4 の「方針に合う上位 3,000 件以上」を満たすため、2026-11-29 に Pwdb を足した。`docs/asvs-login.md`）。12 文字より短いパスワードは長さの検査で断るので、入れていない |

作り直すときは、元のファイルを取り、SHA-256 を確かめてから次を実行します。

```bash
python3 -I scripts/filter-common-passwords.py 100k-most-used-passwords-NCSC.txt Pwdb_top-1000000.txt internal/login/commonpasswords/common12.txt
```
