# Niwari

Tailnet内で、ユーザーごとに隔離されたOpenCode環境を提供する小さなGo製ゲートウェイです。

- 管理者がユーザーを作成し、一度きりの初期設定URLを発行
- ID／パスワード認証（Argon2id）
- ユーザーごとに1つの永続OpenCodeインスタンス
- rootless Podmanでコンテナを起動・停止
- OpenCodeは`127.0.0.1`のランダムポートでのみ公開
- 未アクセス時に自動停止
- Tailscale Serveでtailnet内のみに公開
- HTTP／WebSocket／SSEのReverse Proxy
- Quintによる状態モデル、RapidによるGoプロパティテスト

## 構成

```text
Browser
  ↓ HTTPS / Tailscale Serve
Go Gateway (127.0.0.1:8080)
  ├─ /admin      管理画面
  ├─ /login      ログイン
  ├─ /setup      初期パスワード設定
  └─ /           OpenCodeへProxy
                      ↓
              rootless Podman
              ユーザー別コンテナ＋Volume
                      ↓
                  LLMプロバイダ
```

OpenCode標準のWeb UIをそのまま使い、ゲートウェイが認証と利用者の振り分けを担当します。

## 必要要件

- Linux
- Go 1.26+
- Podman 6+
- Tailscale
- systemd user service（常時起動する場合）

Podmanはrootlessで動かしてください。ゲートウェイもPodmanを実行するのと同じUnixユーザーで実行します。

## ビルド

```bash
cd ~/src/niwari
go build -o bin/niwari ./cmd/niwari
```

Goが未導入の場合、miseなら以下で導入できます。

```bash
mise use -g go@1.26.0
```

## 初期設定

### 1. TailscaleのURLを確認

```bash
tailscale status
```

例として `https://niwari.example.ts.net` を使います。

### 2. 管理者を作成

```bash
export NIWARI_BASE_URL="https://niwari.example.ts.net"
export NIWARI_COOKIE_SECURE=true

./bin/niwari bootstrap --username admin
```

表示された `/setup?token=...` をブラウザで開き、管理者パスワードを設定します。URLは15分で失効し、一度だけ使えます。

### 3. ゲートウェイを起動

```bash
export NIWARI_BASE_URL="https://niwari.example.ts.net"
export NIWARI_COOKIE_SECURE=true
./bin/niwari serve
```

デフォルトでは `127.0.0.1:8080` を待ち受けます。

### 4. Tailscale Serveで公開

```bash
tailscale serve --bg 127.0.0.1:8080
```

表示されるHTTPS URLをブラウザで開きます。TailscaleのACLでアクセス可能なユーザー／デバイスを制限してください。

## ユーザー作成

1. 管理者で `/admin` を開く
2. ユーザー名と権限を指定して作成
3. 表示された初期設定URLを本人に渡す
4. 本人がパスワードを設定
5. 以後、`/` にアクセスすると専用OpenCodeが起動

メール送信はありません。設定URLは管理者が手渡しします。

## 自動起動・自動停止

- ユーザーが `/` にアクセスすると、既存Volumeを使ってOpenCodeを起動
- 30分以上アクセスがなければ停止
- セッション、設定、ワークスペースはVolumeに保存
- 管理画面から起動・停止・削除も可能
- 削除時はVolumeも削除される

SSEの `/api/event` はアイドル判定の対象外です。接続中でも未操作なら停止できます。通常のHTTPリクエストやWebSocket接続中は停止を遅延します。

## 環境変数

| 変数 | 既定値 | 内容 |
|---|---|---|
| `NIWARI_LISTEN_ADDR` | `127.0.0.1:8080` | 待ち受けアドレス |
| `NIWARI_DB` | `~/.local/share/niwari/gateway.db` | SQLite DB |
| `NIWARI_MASTER_KEY` | `~/.local/share/niwari/master.key` | OpenCodeバックエンド認証情報の暗号鍵 |
| `NIWARI_BASE_URL` | `http://127.0.0.1:8080` | 外部URL |
| `NIWARI_COOKIE_SECURE` | `true` | セッションCookieのSecure属性 |
| `NIWARI_PODMAN` | `podman` | Podmanバイナリ |
| `NIWARI_OPENCODE_IMAGE` | `ghcr.io/anomalyco/opencode:2.4.2` | OpenCodeイメージ |
| `NIWARI_LLM_BASE_URL` | 未設定 | LLMゲートウェイのOpenAI-compatible Base URL |
| `NIWARI_LLM_API_KEY` | 未設定 | LLMゲートウェイのAPIキー |
| `NIWARI_LLM_MODEL` | `longcat-2.5` | ゲートウェイ経由で使うモデルID |
| `NIWARI_IDLE_TIMEOUT` | `30m` | 自動停止までの時間 |
| `NIWARI_SESSION_TTL` | `168h` | ログインセッション有効時間 |
| `NIWARI_SETUP_TTL` | `15m` | 初期設定URL有効時間 |
| `NIWARI_MEMORY` | `4g` | コンテナ別メモリ上限 |
| `NIWARI_CPUS` | `2` | コンテナ別CPU上限 |
| `NIWARI_PIDS` | `512` | コンテナ別PID上限 |

## OtariなどのLLMゲートウェイに接続

Otari自体のPodman Quadlet定義は [`deploy/otari.container`](deploy/otari.container) にまとめています。ダッシュボードで管理するプロバイダー情報やAPIキーは、永続Volume `otari` 内のSQLiteに保存されます。

OpenCodeコンテナからLLMゲートウェイを経由してモデルを利用できます。

```bash
export NIWARI_LLM_BASE_URL="http://100.64.0.1:8000/api/v1"
export NIWARI_LLM_API_KEY="tk-..."
export NIWARI_LLM_MODEL="longcat-2.5"
```

Gatewayは各OpenCodeコンテナのOpenAI provider設定をLLMゲートウェイへ向け、`OTARI_API_KEY`を渡します。モデル参照は`openai/<モデルID>`です。OpenCode GoをOtariのOpenAI-compatible providerとして使う場合、OtariのClient options JSONで`x-opencode-session`を補完してください。

```json
{"default_headers":{"x-opencode-session":"ses_niwari_local_gateway"}}
```

`NIWARI_LLM_API_KEY`は各ユーザーコンテナ内から参照できるため、専用キーと予算上限を設定し、信頼できるtailnet内でのみ利用してください。

## systemdで常時起動

`~/.config/niwari/gateway.env`:

```dotenv
NIWARI_BASE_URL=https://niwari.example.ts.net
NIWARI_COOKIE_SECURE=true
NIWARI_OPENCODE_IMAGE=ghcr.io/anomalyco/opencode:2.4.2
NIWARI_IDLE_TIMEOUT=30m
```

`~/.config/systemd/user/niwari.service`:

```ini
[Unit]
Description=Niwari
After=network-online.target

[Service]
Type=simple
EnvironmentFile=%h/.config/niwari/gateway.env
WorkingDirectory=%h/src/niwari
ExecStart=%h/src/niwari/bin/niwari serve
Restart=on-failure
RestartSec=3

[Install]
WantedBy=default.target
```

```bash
systemctl --user daemon-reload
systemctl --user enable --now niwari
loginctl enable-linger "$USER"
```

## テスト

### Go＋Rapid

```bash
go test ./...
go test -race ./...
go vet ./...
```

Rapidは認証、DB、インスタンスlifecycleのランダムな操作列を検証します。

### Podman結合テスト

```bash
NIWARI_PODMAN_INTEGRATION=1 go test ./internal/runtime ./internal/server -run 'Test(Podman|NiwariPodman)Integration' -v
```

### Quint

```bash
npx @informalsystems/quint typecheck spec/auth.qnt
npx @informalsystems/quint typecheck spec/instances.qnt
npx @informalsystems/quint test spec/auth.qnt
npx @informalsystems/quint test spec/instances.qnt
npx @informalsystems/quint run spec/auth.qnt --max-samples=5000 --max-steps=15
npx @informalsystems/quint run spec/instances.qnt --max-samples=5000 --max-steps=20
```

JDK 21以上があればbounded model checkingも実行できます。

```bash
quint verify spec/auth.qnt --max-steps=8
quint verify spec/instances.qnt --max-steps=10
```

Quintは抽象モデルの安全性を検証します。Go実装、Podman、HTTP、Tailscaleの設定まで自動的に証明するものではありません。

## セキュリティ上の前提

- tailnet内限定で利用する
- Tailscale ACLで公開範囲を制限する
- ゲートウェイは外部へ直接ポート公開しない
- Podman APIソケットをネットワークに公開しない
- OpenCodeコンテナは`127.0.0.1`のランダムポートのみ公開する
- ユーザーコンテナにホストのDocker/Podmanソケットを渡さない
- ホストディレクトリをマウントしない
- rootless Podmanを使用する
- `master.key` と `gateway.db` をバックアップする

rootless Podmanはホストrootからは切り離されますが、コンテナ同士はホストカーネルを共有します。外部の敵対的なユーザーを扱う場合は、gVisor、Kata、マイクロVMなどへの移行を検討してください。

## 制限事項

- 初期対応はOpenCodeのみ
- ユーザーごとの権限はMember／Adminの2種類
- メール送信、SSO、SCIMは未対応
- 単一ホストのSQLite／Podman構成
- コンテナのディスク使用量はPodman Volumeに依存
- 管理者は全ユーザーのOpenCodeを起動・停止・削除可能
- 初期設定URLはクエリ文字列で表示されるため、履歴やログへの注意が必要
