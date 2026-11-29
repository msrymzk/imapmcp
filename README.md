# 汎用 IMAP リモート MCP サーバー（Muse / iCloud Mail 対応・参照専用）

iCloud Mail をはじめとする任意の IMAP メールサーバーを、**Muse** などのリモート MCP クライアントからインターネット越しに安全かつ**参照専用**で操作するための MCP サーバーです。  
自宅サーバー上の **Docker Compose**（`imap-mcp` + `cloudflared`）で完結稼働します。

## 主な特徴
- **完全参照専用**: SMTP 送信・削除・移動・既読変更なし。全 IMAP 操作で `readOnly: true`（IMAP `EXAMINE`）を使用するため、AI がメールを読んでも未読が既読になりません。
- **複数 IMAP サーバー対応**: iCloud Mail (`imap.mail.me.com`) に限らず、任意の IMAPS (993) / STARTTLS (143) サーバーを複数登録して切り替え参照できます（1アカウント時は `account` 指定不要）。
- **OAuth 2.1 + MCP Authorization Spec 準拠**: RFC 9728 / RFC 8414 / RFC 7591 (DCR) / PKCE S256 / RFC 8707 (`resource`) / Refresh Token ローテーション対応。
- **添付ファイル処理**: テキスト・CSV・JSON・PDF のテキスト抽出、および短命・回数制限付き一時ダウンロード URL（`/files/:token`）を発行。
- **ポート開放不要**: Cloudflare Tunnel (`cloudflared`) 経由で Docker 内部ネットワークから安全に公開。

## 提供 MCP ツール
| ツール名 | 概要 |
|---|---|
| `list_accounts` | 登録済み IMAP アカウント一覧を取得（パスワード非表示） |
| `list_mailboxes` | フォルダ一覧と総数・未読数を取得 |
| `list_messages` | 指定フォルダのメール一覧を新着順でページング取得 |
| `search_messages` | キーワード・差出人・宛先・件名・日付・未読で検索（日本語フォールバック対応） |
| `get_message` | メール詳細・プレーンテキスト本文・添付メタデータを取得 |
| `get_attachment` | 添付のテキスト抽出および/または一時ダウンロード URL を発行 |

---

## セットアップ手順（Docker Compose）

### 1. 管理者パスワードハッシュと JWT 秘密鍵を生成
```bash
npm install
npm run hash-password
```
出力された `OAUTH_ADMIN_PASSWORD_HASH` と `JWT_SECRET` を控えます。

### 2. iCloud Mail のアプリ用パスワードを用意（iCloud を使う場合）
1. [account.apple.com](https://account.apple.com) にサインイン（2ファクタ認証必須）。
2. 「サインインとセキュリティ」→「アプリ用パスワード」で新しいパスワードを発行（`xxxx-xxxx-xxxx-xxxx`）。

### 3. Cloudflare Tunnel を作成
1. Cloudflare Zero Trust ダッシュボード → **Networks → Tunnels** で新しい Tunnel を作成。
2. **Public Hostname** を追加し、以下のように設定:
   - ドメイン例: `mcp-mail.example.com`
   - Service: `HTTP` → `imap-mcp:3000`
3. 発行された Tunnel Token を控えます。

### 4. `.env`（および任意で `accounts.json`）を作成
```bash
cp .env.example .env
chmod 600 .env
```

`.env` に以下を設定します:
- `PUBLIC_BASE_URL=https://mcp-mail.example.com`
- `OAUTH_ADMIN_PASSWORD_HASH=...`
- `JWT_SECRET=...`
- `CLOUDFLARE_TUNNEL_TOKEN=...`
- **単一アカウントの場合**: `IMAP_HOST`, `IMAP_PORT`, `IMAP_TLS_MODE`, `IMAP_USER`, `IMAP_PASSWORD` を記入。
- **複数アカウントの場合**:
  1. `cp accounts.example.json accounts.json && chmod 600 accounts.json`
  2. `accounts.json` を編集（パスワードは `passwordEnv` で環境変数名を指定）。
  3. `.env` に `IMAP_ACCOUNTS_FILE=/config/accounts.json` と各 `IMAP_PASS_*` を設定。
  4. `docker-compose.yml` の `- ./accounts.json:/config/accounts.json:ro` のコメントを解除。

### 5. 起動
```bash
docker compose up -d --build
```

ログ確認:
```bash
docker compose logs -f imap-mcp
```

### 6. Muse への接続設定
1. Muse の **Settings → Connectors → Add custom connector** を開く。
2. URL に `https://mcp-mail.example.com/mcp` を入力。
3. 自動で開くブラウザの認可画面で、手順 1 で設定した管理者パスワードを入力し「許可する」を押す。

---

## 開発・テスト
```bash
npm run typecheck
npm test
```
