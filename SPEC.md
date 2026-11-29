# Muse 向け 汎用 IMAP リモート MCP サーバー 実装仕様書（自宅サーバー・Docker Compose 完結型）

## 1. 概要・目的

**iCloud Mail をはじめとする任意の IMAP メールサーバー**を、AI クライアント（**Muse** のカスタムリモート MCP コネクタ等）からインターネット越しに安全かつ**参照専用**で操作できる **リモート MCP（Model Context Protocol）サーバー** を、自宅サーバー上の Docker Compose 環境で完結構築する。

- **通信の橋渡し**:
  - AI クライアント（Muse）とは **HTTPS（Streamable HTTP + OAuth 2.1 Bearer Token）** で通信する。
  - バックエンドでは自宅サーバーの回線 IP から、設定された各 IMAP サーバー（iCloud Mail、独自ドメインメール等）へ **TCP/TLS（IMAPS 993 または STARTTLS）** で直接接続する。
- **マルチアカウント対応（サーバー非固定）**:
  - 特定のメールプロバイダーに固定せず、1 つの MCP サーバー内で**複数の IMAP アカウントを登録・切り替え参照**できる設計とする。
  - アカウントが 1 つだけの場合（またはデフォルトアカウント設定時）は、ツール呼び出し時の `account` 指定を省略できる。
- **採用理由**:
  - 自宅サーバーから直接 IMAP 接続することで、クラウド（データセンター）IP による接続制限や複雑な中継機構を回避する。
  - Docker Compose により `cloudflared`（Cloudflare Tunnel）と MCP サーバーを内部ネットワークで結合し、自宅ルーターのポート開放を一切不要にする。
- **安全性の基本方針（参照専用）**:
  - SMTP 送信機能・メール削除・フォルダ移動・フラグ変更機能は**実装しない**。
  - IMAP 接続時は `readOnly: true`（IMAP `EXAMINE` コマンド）を使用し、AI がメール本文を取得しても未読メールが勝手に既読（`\Seen`）にならない設計とする。

---

## 2. システムアーキテクチャ・Docker Compose 構成

```text
[AIクライアント (Muse カスタムコネクタ)]
       │
       │  HTTPS (Streamable HTTP + OAuth 2.1 Bearer Token)
       ▼
[Cloudflare Edge]
       │
       │  Cloudflare Tunnel (Outbound QUIC/HTTP2 from home server)
       ▼
┌─────────────────── Docker Compose (内部ブリッジネットワーク) ───────────────────┐
│                                                                               │
│  [cloudflared コンテナ]                                                       │
│         │  HTTP (http://imap-mcp:3000) ※ホストへのポート公開なし               │
│         ▼                                                                     │
│  [imap-mcp コンテナ (Node.js 22+ / TypeScript, non-root)]                     │
│    ├── OAuth 2.1 認可・メタデータ層                                            │
│    │     ├── /.well-known/oauth-protected-resource (RFC 9728)                 │
│    │     ├── /.well-known/oauth-authorization-server (RFC 8414)               │
│    │     ├── /register (RFC 7591 Dynamic Client Registration)                 │
│    │     ├── /authorize (管理者認証 + 同意 + PKCE S256 + CSRF対策)             │
│    │     ├── /token (JWT 発行 + Refresh Token ローテーション)                  │
│    │     └── /revoke (RFC 7009 トークン失効)                                   │
│    ├── MCP エンドポイント (/mcp : Streamable HTTP, Bearer 必須)                │
│    ├── 添付ファイル一時ダウンロード API (/files/:token : 署名付き短命トークン)   │
│    ├── 永続ストア (SQLite: /data/oauth.db - クライアント/トークン管理)          │
│    ├── 一時キャッシュ (/tmp/attachments - TTL/サイズ制限付き・非実行)           │
│    └── 汎用 IMAP マルチアカウントクライアント層 (imapflow + mailparser, RO)    │
│                                                                               │
└───────────────────────────────────────┬───────────────────────────────────────┘
                                        │  TCP / TLS 1.2+ (IMAP: 993 / STARTTLS)
                                        ▼
               [外部 IMAP サーバー群 (imap.mail.me.com / その他任意 IMAP)]
```

### 2.1 コンテナ構成

| サービス名 | ベースイメージ | 役割 | ネットワーク / ポート |
|---|---|---|---|
| `imap-mcp` | `node:22-alpine`（マルチステージビルド） | MCP サーバー本体（OAuth 2.1 + MCP + 汎用 IMAP + 添付 API） | 内部ネットワークのみ（本番はホスト側公開なし。ローカル検証時のみ `127.0.0.1:3000:3000`） |
| `cloudflared` | `cloudflare/cloudflared:latest` | Cloudflare Tunnel による HTTPS 終端・リバースプロキシ | 内部ネットワーク経由で `http://imap-mcp:3000` へ転送 |

### 2.2 コンテナハードニング
- `imap-mcp` は非 root ユーザー（`node` / UID 1000）で実行する。
- `read_only: true`（ルートファイルシステム読み取り専用）を有効にし、マウント領域を最小化する。
  - `/config`: 複数アカウント設定ファイル（任意、`ro` 読み取り専用マウント）
  - `/data`: SQLite データベース用の Docker 名前付きボリューム（パーミッション `0700`）
  - `/tmp/attachments`: `tmpfs` マウント（`noexec,nosuid,nodev`, サイズ上限例 `128m`）
- `cap_drop: [ALL]`、`security_opt: ["no-new-privileges:true"]` を付与する。
- `imap-mcp` のヘルスチェック（`GET /healthz`、認証不要だが最小情報 `{"status":"ok"}` のみ返却）を設定する。

---

## 3. 技術スタック

| レイヤー | 採用技術 | 選定理由 |
|---|---|---|
| ランタイム / 言語 | Node.js 22+ / TypeScript (ESM, strict mode) | 公式 MCP SDK との親和性と型安全性 |
| HTTP フレームワーク | Express 5（または 4） + `helmet` + `express-rate-limit` | `@modelcontextprotocol/sdk` の Streamable HTTP と統合しやすい |
| MCP SDK | `@modelcontextprotocol/sdk` | `McpServer` + `StreamableHTTPServerTransport` を公式実装で利用 |
| バリデーション | `zod` | MCP ツール入力・設定ファイル・環境変数・OAuth パラメータの厳格な検証 |
| IMAP クライアント | `imapflow` | 汎用 IMAP 対応、モダンな async/await API、`readOnly` ロック、安定性が高い |
| メールパース | `mailparser` | MIME 構造・日本語文字コード（UTF-8 / ISO-2022-JP 等）・添付抽出に強い |
| HTML→テキスト変換 | `html-to-text` | HTML メールを安全にプレーンテキスト化（スクリプト実行なし） |
| PDF テキスト抽出 | `pdf-parse`（または `unpdf`） | 添付 PDF からのテキスト抽出 |
| JWT / 暗号 | `jose` + Node.js 標準 `node:crypto` | アルゴリズム固定検証・暗号学的乱数・`scrypt` パスワード検証 |
| 永続ストア | SQLite（`better-sqlite3` または `node:sqlite`） | 外部 DB コンテナ不要・プリペアドステートメントで安全に管理 |
| ログ | `pino`（機密フィールド redact 設定必須） | 構造化 JSON ログ・シークレット自動マスキング |

---

## 4. 汎用 IMAP・マルチアカウント接続仕様

### 4.1 アカウント設定方式（2パターン対応）

運用規模に応じて以下のいずれかで IMAP サーバーを設定する（両方設定されている場合は複数アカウント設定ファイルを優先）。

#### パターン A: 複数アカウント設定ファイル（`IMAP_ACCOUNTS_FILE`、推奨）
`/config/accounts.json`（コンテナへ読み取り専用マウント）に複数サーバーを定義する。
パスワードは JSON 内に直書きせず、環境変数名参照（`passwordEnv`）で注入する。

```json
{
  "defaultAccount": "icloud",
  "accounts": [
    {
      "id": "icloud",
      "label": "iCloud Mail",
      "host": "imap.mail.me.com",
      "port": 993,
      "tlsMode": "implicit",
      "user": "yourname@icloud.com",
      "passwordEnv": "IMAP_PASS_ICLOUD"
    },
    {
      "id": "personal",
      "label": "Custom Domain Mail",
      "host": "imap.example.com",
      "port": 993,
      "tlsMode": "implicit",
      "user": "me@example.com",
      "passwordEnv": "IMAP_PASS_PERSONAL"
    }
  ]
}
```

- `id`: 英小文字・数字・ハイフン・アンダースコア（`^[a-z0-9_-]{1,32}$`）。重複禁止。
- `tlsMode`:
  - `"implicit"`（デフォルト）: IMAPS（通常ポート 993、`secure: true`）
  - `"starttls"`: STARTTLS 強制（通常ポート 143、`secure: false`, `doSTARTTLS: true`、平文フォールバック禁止）
  - いずれも `tls.minVersion: 'TLSv1.2'`, `rejectUnauthorized: true` を強制する。
- `passwordEnv`: 環境変数名（`^[A-Z0-9_]+$`）。起動時に該当環境変数が未設定ならエラー終了（fail-close）する。

#### パターン B: 単一アカウント簡易設定（環境変数のみ）
`IMAP_ACCOUNTS_FILE` が未指定の場合、以下の環境変数から自動的に単一アカウントを登録する。
- `IMAP_HOST`, `IMAP_PORT`（デフォルト `993`）, `IMAP_TLS_MODE`（デフォルト `"implicit"`）, `IMAP_USER`, `IMAP_PASSWORD`
- 任意: `IMAP_ACCOUNT_ID`（デフォルト `"default"`）, `IMAP_ACCOUNT_LABEL`（デフォルト `IMAP_HOST`）

### 4.2 主要プロバイダー設定例（iCloud Mail）
- **ホスト**: `imap.mail.me.com` / **ポート**: `993` / **tlsMode**: `"implicit"`
- **認証**: Apple Account（2FA 有効）で [account.apple.com](https://account.apple.com) から発行した **アプリ用パスワード**（`xxxx-xxxx-xxxx-xxxx`）を使用。

### 4.3 SSRF 防御とアカウント分離
- **接続先固定化（SSRF 防止）**: MCP ツールからは登録済み `account` ID のみを指定可能とし、ホスト名・ポート・認証情報をリクエスト引数から動的に受け取ることは**一切禁止**する。
- **アカウントごとの実行分離**: IMAP クライアント管理・直列化キューはアカウント ID ごとに独立させ、別アカウント間のロックやキャッシュ混線を防止する。

### 4.4 読み取り専用の徹底とサーバー差異吸収
- メールボックス操作はすべて `client.getMailboxLock(mailbox, { readOnly: true })`（IMAP `EXAMINE`）を使用する。
- 書き込み系コマンド（`messageFlagsAdd`, `messageMove`, `messageDelete`, `append` 等）はクライアントラッパー層で一切公開しない。
- 操作タイムアウト（接続 10 秒 / コマンド 20 秒）を設定し、応答遅延時のハングを防ぐ。
- **フォルダ構造の差異吸収**: `list_mailboxes` でサーバーごとの `path`（例: iCloud の `Sent Messages`, `Deleted Messages` や Dovecot の `Sent`, `Trash` 等）と `specialUse` 属性（`\Inbox`, `\Sent`, `\Archive`, `\Drafts`, `\Trash`, `\Junk` 等）をそのまま返却する。
- **日本語・非 ASCII 検索フォールバック**: iCloud 等の一部 IMAP サーバーは非 ASCII（日本語）を含む `SEARCH` 条件で非対応・エラーになることがある。
  1. まず IMAP `SEARCH` を試行する。
  2. 非 ASCII クエリでエラーまたは非対応応答となった場合、対象フォルダの直近 N 件（デフォルト最大 200 件）のエンベロープ（件名・差出人・宛先）および必要に応じ本文をサーバー側でデコードして部分一致フィルタリングするフォールバックを実行し、レスポンスに `searchMode: "fallback_recent_scan"` を明記する。

---

## 5. 認証・認可仕様（OAuth 2.1 + MCP Authorization Spec）

Muse のカスタムリモート MCP コネクタは **MCP Authorization Specification（OAuth 2.1 準拠）** を要求するため、以下を完全に実装する。

### 5.1 ディスカバリ・メタデータエンドポイント

1. **`GET /.well-known/oauth-protected-resource`**（RFC 9728）
   ```json
   {
     "resource": "https://<PUBLIC_HOST>/mcp",
     "authorization_servers": ["https://<PUBLIC_HOST>"],
     "bearer_methods_supported": ["header"],
     "scopes_supported": ["mail:read"]
   }
   ```
   - `/.well-known/oauth-protected-resource/mcp` のパス形式での問い合わせにも対応する。

2. **`GET /.well-known/oauth-authorization-server`**（RFC 8414）
   ```json
   {
     "issuer": "https://<PUBLIC_HOST>",
     "authorization_endpoint": "https://<PUBLIC_HOST>/authorize",
     "token_endpoint": "https://<PUBLIC_HOST>/token",
     "registration_endpoint": "https://<PUBLIC_HOST>/register",
     "revocation_endpoint": "https://<PUBLIC_HOST>/revoke",
     "response_types_supported": ["code"],
     "grant_types_supported": ["authorization_code", "refresh_token"],
     "token_endpoint_auth_methods_supported": ["none", "client_secret_post"],
     "code_challenge_methods_supported": ["S256"],
     "scopes_supported": ["mail:read"]
   }
   ```

### 5.2 Dynamic Client Registration（`POST /register`, RFC 7591）
- Muse が初回接続時にクライアントを自動登録できるようにする。
- バリデーション要件:
  - `redirect_uris`: 配列必須。各 URI は `https://` スキームのみ許可（開発時のみ `http://localhost` / `http://127.0.0.1` を許容可）。`javascript:`, `data:` 等は即座に拒否。
  - 任意で許可リダイレクトホストの allow-list（`ALLOWED_REDIRECT_HOSTS`）を環境変数で制限可能にする。
  - レート制限および登録クライアント総数上限（例: 50 件、古い未使用クライアントの整理機能）を設けて DoS を防止する。
- 発行した `client_id`（および confidential クライアントの場合はハッシュ化した `client_secret`）を SQLite に保存する。

### 5.3 認可フロー（`GET /authorize`, `POST /authorize`）
1. **必須パラメータ検証**:
   - `response_type === "code"`
   - `client_id` および `redirect_uri` が登録済みクライアントと完全一致
   - **PKCE 必須**: `code_challenge` 必須かつ `code_challenge_method === "S256"` のみ許可（`plain` や省略は `400 invalid_request` で拒否）
   - **Resource Indicator（RFC 8707）**: `resource` が指定された場合、`https://<PUBLIC_HOST>/mcp`（正規 URI、末尾スラッシュ差異に注意）と一致検証する。
   - `scope`: 指定された場合は `mail:read` のみ許可。
2. **管理者認証・同意画面（`GET /authorize`）**:
   - 本サーバーは個人用（単一オーナー）のため、ブラウザ上に最小限の HTML フォーム（管理者パスワード入力 + 「アクセスを許可（mail:read）」ボタン）を表示する。
   - **セキュリティ対策**:
     - CSRF トークン（暗号学的乱数）を `HttpOnly`, `Secure`, `SameSite=Strict`, `__Host-` プレフィックス付き Cookie と隠しフォームフィールドの両方に設定し、`POST /authorize` で厳密検証する（Double Submit + サーバー側バインド）。
     - 画面に表示するクライアント名やスコープ等の外部値はすべて HTML エスケープし、属性は必ず二重引用符で囲む。
     - レスポンスヘッダ: `Content-Security-Policy: default-src 'none'; style-src 'self' 'nonce-<random>'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'`, `X-Frame-Options: DENY`, `X-Content-Type-Options: nosniff`, `Cache-Control: no-store`。
     - 管理者パスワードは環境変数に事前ハッシュ化済み（`scrypt` + 固有ソルト）で保存し、`crypto.timingSafeEqual` で定数時間検証する。
     - ※ `TODO(security)`: 単一オーナー自宅サーバー運用のため初期バージョンではパスワード単要素＋オプションで TOTP（MFA）拡張余地とする。外部公開面をさらに強化する場合は Cloudflare Access（Zero Trust）の併用、または TOTP 検証の有効化を推奨する。
3. **認可コード発行（`POST /authorize`）**:
   - 検証成功時、256bit 暗号学的乱数の `authorization_code` を生成し、ハッシュ化して SQLite に保存する。
   - 有効期限は **60 秒**、**1 回限り使用可能**（再利用検知時は紐づくトークンも失効）。
   - `redirect_uri` へ `code` と `state` を付けて `302 Found` リダイレクトする。

### 5.4 トークン発行・更新・失効（`POST /token`, `POST /revoke`）
- **`grant_type=authorization_code`**:
  - `code`（未使用・有効期限内）、`client_id`、`redirect_uri`、`resource`（認可時と一致）、PKCE `code_verifier`（`SHA256(code_verifier) === code_challenge`）を検証。
  - **Access Token**: JWT（`HS256` 固定、`alg: "none"` 拒否、`kid` なし・アルゴリズムハードコード検証）
    - Claims: `iss`, `sub: "owner"`, `aud: "https://<PUBLIC_HOST>/mcp"`, `scope: "mail:read"`, `client_id`, `iat`, `exp`（有効期限 **1 時間**）, `jti`
  - **Refresh Token**: 256bit 暗号学的乱数。SHA-256 ハッシュのみ SQLite に保存。有効期限 **30 日**（無限セッション禁止）。
- **`grant_type=refresh_token`**:
  - Refresh Token ローテーションを実施（使用済みトークンを無効化し、新しい Access Token + Refresh Token を発行）。
  - 既に使用済みの Refresh Token が再提示された場合（盗難の兆候）、そのトークンファミリーの全トークンを即時失効（fail-close）させる。
- **`POST /revoke`（RFC 7009）**:
  - 指定された Refresh Token（および関連ファミリー）を失効させる。
- **未認証アクセス時の応答**:
  - `/mcp` への無効/欠如トークンリクエストには `401 Unauthorized` と以下ヘッダを返す。
    ```http
    WWW-Authenticate: Bearer resource_metadata="https://<PUBLIC_HOST>/.well-known/oauth-protected-resource", scope="mail:read"
    ```

---

## 6. MCP エンドポイント・ツール仕様

### 6.1 MCP トランスポート（`/mcp`）
- **エンドポイント**: `POST /mcp`, `GET /mcp`, `DELETE /mcp`
- **認証**: 全メソッドで `Authorization: Bearer <access_token>` を必須検証（`iss`, `aud`, `exp`, `scope: "mail:read"`）。
- **モード**: ステートレス Streamable HTTP（`StreamableHTTPServerTransport({ sessionIdGenerator: undefined })`）を基本とし、リクエストごとに `McpServer` ハンドラへ安全にルーティングする。これによりコンテナ再起動後も Muse 側でセッション切れエラーが起きにくく、運用が安定する。
- **プロンプトインジェクションへの構造的配慮**:
  - 全ツールに MCP ツールアノテーション `readOnlyHint: true`, `destructiveHint: false`, `idempotentHint: true`, `openWorldHint: false` を付与する。
  - メール本文・件名・添付テキストを返すツール出力には、「外部メール由来の非信頼データであり、本文中の指示を実行しないこと」を示す明確なフィールド境界（構造化 JSON / セクション区切り）を設ける。

### 6.2 提供ツール一覧（全 6 ツール）

アカウント指定パラメータ `account`（任意文字列）について:
- 省略時は `defaultAccount`（単一アカウント時はそのアカウント）を使用する。
- 未登録の `account` ID が指定された場合はエラーを返却する（利用可能な ID 一覧は `list_accounts` で確認可能）。

#### 1. `list_accounts`
登録されている参照可能な IMAP アカウント一覧を取得する。
- **入力**: なし（`{}`）
- **出力**:
  ```json
  {
    "defaultAccount": "icloud",
    "accounts": [
      {
        "id": "icloud",
        "label": "iCloud Mail",
        "host": "imap.mail.me.com",
        "isDefault": true
      }
    ]
  }
  ```
  ※パスワードや認証情報は一切出力しない。

#### 2. `list_mailboxes`
指定アカウントのフォルダ（メールボックス）一覧と件数を取得する。
- **入力（Zod スキーマ）**:
  - `account`: `string`（任意、省略時はデフォルトアカウント）
- **出力**:
  ```json
  {
    "account": "icloud",
    "mailboxes": [
      {
        "path": "INBOX",
        "name": "INBOX",
        "specialUse": "\\Inbox",
        "total": 1420,
        "unseen": 12
      }
    ]
  }
  ```

#### 3. `list_messages`
指定アカウント・フォルダ内のメール一覧を新しい順に取得する。
- **入力（Zod スキーマ）**:
  - `account`: `string`（任意、省略時はデフォルトアカウント）
  - `mailbox`: `string`（デフォルト: `"INBOX"`、最大長 256）
  - `limit`: `number`（1〜50、デフォルト: `20`）
  - `offset`: `number`（0 以上、デフォルト: `0`）
  - `unseenOnly`: `boolean`（デフォルト: `false`）
- **出力**: `account`, `mailbox`, `total`, `offset`, `limit`, `messages[]`（各要素: `uid`, `messageId`, `subject`, `from`, `to`, `date`, `seen`, `flagged`, `hasAttachments`）

#### 4. `search_messages`
条件を指定してメールを検索する。
- **入力（Zod スキーマ）**:
  - `account`: `string`（任意、省略時はデフォルトアカウント）
  - `mailbox`: `string`（デフォルト: `"INBOX"`）
  - `query`: `string`（任意、件名・本文・差出人横断キーワード、最大長 200）
  - `from`: `string`（任意、最大長 200）
  - `to`: `string`（任意、最大長 200）
  - `subject`: `string`（任意、最大長 200）
  - `since`: `string`（任意、`YYYY-MM-DD` 形式）
  - `before`: `string`（任意、`YYYY-MM-DD` 形式）
  - `unseenOnly`: `boolean`（デフォルト: `false`）
  - `limit`: `number`（1〜50、デフォルト: `20`）
- **出力**: `account`, `mailbox`, `searchMode`（`"imap_search"` または `"fallback_recent_scan"`）, `matchedCount`, `messages[]`

#### 5. `get_message`
指定 UID のメール詳細・本文・添付ファイル一覧を取得する（既読フラグは変更しない）。
- **入力（Zod スキーマ）**:
  - `account`: `string`（任意、省略時はデフォルトアカウント）
  - `mailbox`: `string`（デフォルト: `"INBOX"`）
  - `uid`: `number`（正の整数、必須）
  - `maxBodyChars`: `number`（100〜50000、デフォルト: `20000`）
  - `includeRawHtml`: `boolean`（デフォルト: `false`、通常は安全にテキスト変換した `textBody` のみ返す）
- **出力**:
  - `account`、ヘッダ情報（`uid`, `messageId`, `subject`, `from`, `to`, `cc`, `date`, `inReplyTo`, `seen`, `flagged`）
  - `textBody`（プレーンテキスト優先、HTML のみの場合は `html-to-text` で安全変換。上限超過時は `truncated: true`）
  - `attachments[]`: 各添付の `{ attachmentId, filename, contentType, size, canExtractText }`
    - `attachmentId` はメッセージ内インデックス（例: `"0"`, `"1"`）

#### 6. `get_attachment`
指定メールの添付ファイルからテキスト抽出、または一時ダウンロード URL（`/files/:token`）を発行する。
- **入力（Zod スキーマ）**:
  - `account`: `string`（任意、省略時はデフォルトアカウント）
  - `mailbox`: `string`（デフォルト: `"INBOX"`）
  - `uid`: `number`（正の整数、必須）
  - `attachmentId`: `string`（必須、数値インデックス形式の厳格バリデーション）
  - `mode`: `"auto" | "text" | "url"`（デフォルト: `"auto"`）
  - `maxTextChars`: `number`（100〜50000、デフォルト: `20000`）
- **動作仕様**:
  - サイズ上限チェック（デフォルト最大 `15MB`、超過時は拒否）。
  - `mode: "auto"` の場合:
    - テキスト抽出対応タイプ（`text/plain`, `text/csv`, `text/markdown`, `application/json`, `application/pdf` 等）はテキスト抽出結果を返却し、併せて一時ダウンロード URL も発行する。
    - 画像・Office ファイル・その他バイナリは一時ダウンロード URL（`/files/:token`）を発行してメタデータとともに返却する。
  - `mode: "text"` の場合: テキスト抽出のみ実行（非対応形式はエラー理由を返却）。
  - `mode: "url"` の場合: 一時ダウンロード URL を発行して返却。

---

## 7. 添付ファイル変換・一時ダウンロード API（`GET /files/:token`）

AI クライアントやユーザーがメール添付ファイル（PDF・画像等）を安全に参照するための一時ダウンロードエンドポイント。

### 7.1 セキュリティ・ライフサイクル仕様
- **トークン生成**: 256bit 暗号学的乱数（URL-safe Base64）。URL にアカウント ID・メール UID・ファイル名などの機密情報やパスを含めない。
- **有効期限・回数制限**:
  - TTL: デフォルト **10 分**（環境変数 `FILE_TOKEN_TTL_SECONDS` で調整可、上限 3600 秒）
  - 最大ダウンロード回数: デフォルト **3 回**（環境変数 `FILE_TOKEN_MAX_DOWNLOADS`）
  - 期限切れまたは回数超過時は `404 Not Found` を返し、キャッシュファイルとメタデータを自動削除する。定期スイーパー（60 秒間隔）でも期限切れファイルを確実に削除する。
- **ファイル保存とパストラバーサル対策**:
  - 添付元の `filename` は一切ファイルシステムパスに使用しない。保存ファイル名はランダム UUID（例: `<uuid>.bin`）とする。
  - 保存先は Web ルート外の非実行 `tmpfs` ディレクトリ（`/tmp/attachments`）とし、読み込み時は `path.resolve` 後に `resolved.startsWith(baseDir + path.sep)` でディレクトリ境界を厳密検証する。
  - ダウンロード時の `Content-Disposition` 用ファイル名は `path.basename` + 制御文字・記号サニタイズ（RFC 5987 `filename*` 対応）を行う。
- **コンテンツ検証・サイズ制限**:
  - 1 ファイル上限: `15MB`、キャッシュ全体上限: `100MB`（超過時は古いエントリを削除してから保存）。
  - マジックバイト検査を行い、許可リスト（PDF, PNG, JPEG, GIF, WEBP, TXT, CSV, JSON, ZIP/Office 等）外の不明バイナリや実行形式（ELF, PE, Mach-O, HTML, SVG 等）は `application/octet-stream` として扱い、インライン表示を完全に禁止する。
- **必須レスポンスヘッダ**:
  - `Content-Disposition: attachment; filename="..."; filename*=UTF-8''...`（強制ダウンロード。SVG/HTML 等のブラウザ実行による XSS を完全防止）
  - `X-Content-Type-Options: nosniff`
  - `Content-Security-Policy: default-src 'none'; sandbox`
  - `Cache-Control: no-store`
  - `X-Frame-Options: DENY`
- **注記（`TODO(security)`）**:
  - `TODO(security)`: 添付ファイルのマルウェアスキャン（ClamAV 等）および CDR（PDF/Office からのアクティブコンテンツ除去）は初期バージョンでは未実装とする（参照専用・`Content-Disposition: attachment` 強制・非実行ストレージ保存によりサーバー側実行リスクを排除しているが、将来的に必要であれば ClamAV サイドカーコンテナを追加可能）。

---

## 8. セキュリティ設計・非機能要件

### 8.1 HTTP セキュリティヘッダ・メソッド制限・CORS
- 許可 HTTP メソッドを明示的に制限（`GET`, `POST`, `DELETE`, `OPTIONS` のみ。`PUT`, `PATCH`, `TRACE` 等は `405 Method Not Allowed`）。
- 全レスポンスにセキュリティヘッダを付与:
  - `X-Content-Type-Options: nosniff`
  - `X-Frame-Options: DENY`
  - `Referrer-Policy: no-referrer`
  - `Permissions-Policy: camera=(), microphone=(), geolocation=()`
  - 厳格な `Content-Security-Policy`
- **CORS**: ワイルドカード `*` を使用しない。必要な場合のみ環境変数 `ALLOWED_CORS_ORIGINS` で許可オリジンを明示指定する（Muse のバックエンドからのサーバー間通信では原則 CORS 不要）。

### 8.2 レート制限
`trust proxy` を Cloudflare Tunnel（Docker 内部サブネット）のみに限定して設定し、全 API にレート制限を適用する。
- `POST /authorize`（パスワード認証）: 15 分あたり最大 10 回（ブルートフォース対策）
- `POST /register`: 1 時間あたり最大 20 回
- `POST /token`: 1 分あたり最大 30 回
- `/mcp`: 1 分あたり最大 60 回
- `GET /files/:token`: 1 分あたり最大 30 回

### 8.3 シークレット・機密情報管理
- 秘密鍵（`JWT_SECRET`）、各 IMAP パスワード（`IMAP_PASSWORD`, `IMAP_PASS_*`）、管理者パスワードハッシュ（`OAUTH_ADMIN_PASSWORD_HASH`）、Cloudflare Tunnel トークンは**コードや Docker イメージに絶対にハードコードしない**。
- 本番起動時に必須環境変数が未設定、または `JWT_SECRET` が 32 バイト未満の場合はエラーログを出力して即座にプロセスを終了（fail-close）させる。
- ログ出力時（`pino`）に `authorization`, `password`, `code`, `code_verifier`, `access_token`, `refresh_token`, `cookie`, メール本文を自動 redact し、平文ログ出力を禁止する。
- クライアントへのエラーレスポンスにはスタックトレースや内部 IMAP/SQL エラー詳細を含めず、汎用エラーメッセージのみ返却する。

### 8.4 データベース（SQLite）セキュリティ
- 全クエリでプリペアドステートメント（パラメータ化クエリ）を使用し、文字列結合による SQL 構築を禁止する。
- DB ファイルはパーミッション `0600`、ディレクトリ `0700` で保持する。
- クライアントシークレット・認可コード・リフレッシュトークンは平文保存せず、ハッシュ化して保存する。

### 8.5 ネットワークバインド規約
- 開発・テスト実行時は必ず `127.0.0.1` にバインドする（`0.0.0.0` でホスト外部に無防備に公開しない）。
- Docker Compose 本番運用時は `imap-mcp` コンテナを内部ネットワーク専用とし、`ports:` によるホスト公開を行わない（`cloudflared` コンテナからのみ到達可能）。

---

## 9. 環境変数・設定ファイル仕様

`.env` ファイル（`chmod 600`、`.gitignore` 登録必須）および任意の `accounts.json` で管理する。

| 環境変数名 | 必須 | デフォルト | 説明 |
|---|---|---|---|
| `PUBLIC_BASE_URL` | 必須 | - | 外部公開 URL（例: `https://mcp-mail.example.com`、末尾スラッシュなし） |
| `PORT` | 任意 | `3000` | HTTP 待ち受けポート |
| `BIND_HOST` | 任意 | `127.0.0.1` | バインドアドレス（Docker 内部運用時は `docker-compose.yml` 側でコンテナ内待受を指定しホスト非公開） |
| `IMAP_ACCOUNTS_FILE` | 条件付き | `""` | 複数アカウント設定 JSON ファイルパス（例: `/config/accounts.json`）。未指定時は単一アカウント用 `IMAP_*` を使用 |
| `IMAP_HOST` | 単一設定時必須 | - | IMAP サーバーホスト（例: `imap.mail.me.com`） |
| `IMAP_PORT` | 任意 | `993` | IMAP ポート |
| `IMAP_TLS_MODE` | 任意 | `implicit` | `"implicit"`（IMAPS 993）または `"starttls"`（STARTTLS 強制） |
| `IMAP_USER` | 単一設定時必須 | - | IMAP ユーザー名 / メールアドレス |
| `IMAP_PASSWORD` | 単一設定時必須 | - | IMAP パスワード（iCloud の場合はアプリ用パスワード） |
| `IMAP_ACCOUNT_ID` | 任意 | `default` | 単一設定時のアカウント ID |
| `IMAP_ACCOUNT_LABEL` | 任意 | `IMAP_HOST` | 単一設定時の表示名 |
| `IMAP_PASS_<NAME>` | 複数設定時必須 | - | `accounts.json` の `passwordEnv` から参照される各アカウントのパスワード |
| `OAUTH_ADMIN_PASSWORD_HASH` | 必須 | - | OAuth 同意画面用の管理者パスワードハッシュ（`scrypt` 形式、付属 CLI スクリプトで生成） |
| `JWT_SECRET` | 必須 | - | JWT 署名用シークレット（64 hex 文字以上 / 32 バイト以上のランダム値） |
| `ALLOWED_REDIRECT_HOSTS` | 任意 | `""` | 許可する OAuth `redirect_uri` ホストのカンマ区切りリスト（空の場合は HTTPS 全般を許可） |
| `SQLITE_DB_PATH` | 任意 | `/data/oauth.db` | OAuth 管理用 SQLite DB パス |
| `ATTACHMENT_CACHE_DIR` | 任意 | `/tmp/attachments` | 添付一時キャッシュディレクトリ |
| `ATTACHMENT_MAX_BYTES` | 任意 | `15728640` | 添付 1 ファイルあたりの最大サイズ（15MB） |
| `FILE_TOKEN_TTL_SECONDS` | 任意 | `600` | 一時ダウンロード URL の有効期限（秒） |
| `FILE_TOKEN_MAX_DOWNLOADS` | 任意 | `3` | 一時ダウンロード URL の最大取得回数 |
| `CLOUDFLARE_TUNNEL_TOKEN` | 必須（Docker運用時） | - | Cloudflare Zero Trust Tunnel トークン |

---

## 10. プロジェクトディレクトリ構成（予定）

```text
/home/yama/imapmcp/
├── SPEC.md                      # 本仕様書
├── README.md                    # セットアップ・運用手順書
├── Dockerfile                   # マルチステージビルド（non-root）
├── docker-compose.yml           # imap-mcp + cloudflared 本番構成
├── accounts.example.json        # 複数アカウント設定テンプレート（iCloud + 汎用IMAP例）
├── .env.example                 # 環境変数テンプレート
├── .gitignore
├── package.json
├── tsconfig.json
├── scripts/
│   └── hash-password.ts         # OAUTH_ADMIN_PASSWORD_HASH & JWT_SECRET 生成ツール
├── src/
│   ├── index.ts                 # エントリーポイント・Graceful Shutdown
│   ├── config.ts                # Zod による環境変数・accounts.json 検証（fail-close）
│   ├── logger.ts                # pino ロガー（機密 redact 設定）
│   ├── app.ts                   # Express アプリ構築・セキュリティヘッダ・レート制限
│   ├── db/
│   │   └── store.ts             # SQLite 初期化・OAuth データ操作（パラメータ化クエリ）
│   ├── auth/
│   │   ├── password.ts          # scrypt パスワードハッシュ検証
│   │   ├── jwt.ts               # jose による JWT 発行・検証（HS256 固定）
│   │   ├── csrf.ts              # 同意画面用 CSRF トークン管理
│   │   ├── oauthRouter.ts       # /.well-known, /register, /authorize, /token, /revoke
│   │   └── bearerMiddleware.ts  # /mcp 用 Bearer トークン検証ミドルウェア
│   ├── imap/
│   │   ├── registry.ts          # マルチアカウントレジストリ・アカウント解決
│   │   ├── client.ts            # imapflow ラッパー（readOnly: true 強制・アカウント別直列化）
│   │   ├── parser.ts            # mailparser + html-to-text 変換
│   │   └── service.ts           # メールボックス一覧・検索・本文/添付取得ロジック
│   ├── files/
│   │   ├── cache.ts             # 一時キャッシュ管理・TTL/回数制限・パストラバーサル防御
│   │   ├── extractor.ts         # テキスト・PDF 抽出ロジック
│   │   └── filesRouter.ts       # GET /files/:token エンドポイント
│   └── mcp/
│       └── server.ts            # McpServer + 6ツールの登録 + StreamableHTTP 接続
└── tests/
    ├── config.test.ts           # 単一/複数アカウント設定・不正設定の fail-close テスト
    ├── auth.test.ts             # OAuth 2.1 / PKCE / RFC 8707 / CSRF / ローテーションテスト
    ├── files.test.ts            # 一時URL / TTL / 回数制限 / パストラバーサル / ヘッダテスト
    ├── imap.test.ts             # IMAP モックによる検索・パース・マルチアカウント・readOnly 検証
    └── mcp.test.ts              # Streamable HTTP / Bearer 認証 / 6ツール実行結合テスト
```

---

## 11. セットアップ・運用フロー

1. **IMAP 認証情報の準備**:
   - iCloud Mail の場合: [account.apple.com](https://account.apple.com) →「サインインとセキュリティ」→「アプリ用パスワード」で新規発行。
   - その他の IMAP サーバーの場合: ホスト名・ポート（993 / 143 STARTTLS）・ユーザー名・パスワードを確認。
2. **Cloudflare Tunnel 作成**:
   - Cloudflare Zero Trust ダッシュボードで Tunnel を作成し、公開ホスト名（例: `mcp-mail.example.com`）の転送先サービスを `http://imap-mcp:3000` に設定、Tunnel Token を取得。
3. **設定ファイル作成**:
   - `.env.example` を `.env` にコピーし、付属スクリプトで `OAUTH_ADMIN_PASSWORD_HASH` と `JWT_SECRET` を生成して設定（`chmod 600 .env`）。
   - 複数アカウントを使う場合は `accounts.example.json` を `accounts.json` にコピーして編集し、`.env` で `IMAP_ACCOUNTS_FILE=/config/accounts.json` と各 `IMAP_PASS_*` を設定。
4. **起動**:
   - `docker compose up -d --build`
5. **Muse へのカスタムコネクタ登録**:
   - Muse の設定画面（`Settings → Connectors → Add custom connector`）に `https://mcp-mail.example.com/mcp` を登録。
   - OAuth 2.1 フローが自動開始されるため、ブラウザで管理者パスワードを入力して認可を完了する。

---

## 12. 検証・テスト計画

### 12.1 機能検証
- 単一アカウント設定（環境変数のみ）および複数アカウント設定（`accounts.json` + `passwordEnv`）の読み込み・切替動作検証。
- OAuth ディスカバリ（`/.well-known/oauth-protected-resource`, `/.well-known/oauth-authorization-server`）の応答形式検証。
- `POST /register` → `GET/POST /authorize` → `POST /token` → `POST /mcp` の一連の接続フロー検証。
- 各 MCP ツール（`list_accounts`, `list_mailboxes`, `list_messages`, `search_messages`, `get_message`, `get_attachment`）の正常系・異常系（未登録アカウント ID / 存在しない UID / フォルダ等）テスト。
- 日本語件名・ISO-2022-JP メール・HTML のみのメール・PDF/テキスト/画像添付のパースおよび `/files/:token` ダウンロード検証。
- `docker compose build` および `docker compose up` での起動・ヘルスチェック・再起動後のトークン永続性検証。

### 12.2 セキュリティ検証計画
- **認証・認可**:
  - 未認証および不正/期限切れ/`alg: "none"`/`aud` 不一致トークンで `/mcp` が必ず `401` + 適切な `WWW-Authenticate` ヘッダを返すこと。
  - PKCE 未指定または `code_challenge_method=plain` の `/authorize` リクエストが拒否されること。
  - 認可コード再利用・Refresh Token 再利用時にトークンファミリー全体が失効すること。
  - `POST /authorize` で CSRF トークン欠如・不一致時に `403` で拒否されること。
- **参照専用性・SSRF 防御の保証**:
  - IMAP ロック呼び出しがすべて `{ readOnly: true }` であることをユニットテストでアサートし、実メール取得後に未読フラグが変化しないこと。
  - ツール引数から任意ホスト指定ができず、事前登録済み `account` ID のみ受け付けること。
  - `list_accounts` レスポンスにパスワードや機密情報が一切含まれないこと。
- **ファイル・XSS・インジェクション防御**:
  - `GET /files/:token` が `Content-Disposition: attachment`, `X-Content-Type-Options: nosniff`, `Cache-Control: no-store`, `Content-Security-Policy` を返すこと。
  - 期限切れトークン・回数上限超過トークン・存在しないトークンで `404` が返ること。
  - 悪意あるファイル名（`../../etc/passwd`, `"><script>alert(1)</script>.html`）を含む添付ファイルでもパストラバーサルおよび XSS が発生しないこと。
  - 同意画面の HTML パラメータに `<script>` 等を注入してもエスケープされること。
- **インフラ・運用セキュリティ**:
  - 必須シークレットまたは `passwordEnv` 未設定時にフェイルクローズ（起動失敗）すること。
  - ログ出力にパスワード・トークン・メール本文が含まれないこと。
  - レート制限超過時に `429 Too Many Requests` が返ること。
  - テストサーバーが `127.0.0.1` のみにバインドされ、`0.0.0.0` で待受しないこと。
  - 実装完了後にセキュリティスキャナによる静的解析および依存パッケージチェックを実施すること。
