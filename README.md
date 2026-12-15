# Niwari

Niwariは、AIエージェントにホストのホームディレクトリを直接触らせず、tailnet内でユーザーごとに隔離された作業環境を提供する、単一ホスト向けの小さなGo製ゲートウェイです。

## コンセプト

### 何のためにあるか

- **エージェントをコンテナに閉じ込める** — Niwariは、AIエージェントにホストのホームディレクトリを直接作業させないためのゲートウェイです。エージェントはユーザー×サービスごとのコンテナの中で動き、ファイルシステム上の作業範囲はそのコンテナ内（永続Volume `/data` と、管理者が明示的に設定したマウント）に限られます。ホストのホームディレクトリは既定では見えません。
- **人間がユーザーと権限を決める** — 管理者がユーザーを作成し、ロール（既定ロールと追加ロール）とユーザー個別の許可／拒否の上書きで、誰が何をできるかを決めます。拒否（deny）は常に優先し、明示的に許可された操作だけが通ります。エージェントはユーザーアカウントでログインして使うため、エージェントにできることもこのパーミッションの範囲に収まります。エージェント専用の別の権限モデルはありません。
- **ファイルの受け渡しは転送スペース経由** — エージェントとの間でファイルをやり取りするときは、各インスタンスの `/data/transfer/` を `/niwari/transfer` API または `/niwari/files` 画面から使い、ワークスペース全体をAPIに晒しません。これはエージェントとの受け渡し専用の場所で、ユーザー間でファイルを共有する機能ではありません。
- **本番への反映は人間の承認を通す** — デプロイは「申請 → 人間の承認 → 固定メニューの実行」という流れです。デプロイについて、エージェントやメンバーは申請だけができ、管理者が承認したときにだけ実行されます。ホスト側の `unitdeploy` は、マニフェストで許可された systemd user unit と操作だけを固定メニューで実行する汎用コアです。Niwariはその認証・UI・承認・監査を提供するアダプタの一つで、任意コマンドや任意の `systemctl` 引数は受け付けません。
- **tailnet内限定・単一ホスト** — `127.0.0.1` で待ち受けるゲートウェイを Tailscale Serve でtailnet内にだけ公開し、Tailscale ACL で到達範囲を制限する前提です。小さなGo製バイナリ（`niwari` と `unitdeploy`）と SQLite、rootless Podman で単一ホスト上に収まる構成を取ります。

### 何をしないか（境界）

- ホストのホームディレクトリ全体をエージェントに渡しません。コンテナへ入るホスト側のディレクトリは、`NIWARI_SHARED_DIR` による読み取り専用の `/mnt/shared` か、`services.toml` の `mount` で管理者が明示的に指定したものだけです。同じホストディレクトリを複数ユーザーやサービスに `mount` すれば、その範囲は共有されます（セルフホスティングの作業ツリー共有はこの仕組みを使います）。
- ユーザー間のファイル共有機能は提供しません。転送スペースは自分のインスタンスと外部エージェントとの受け渡し専用です。メール送信、SSO、SCIMは未対応です。
- エージェントに本番環境を直接操作させません。デプロイ先・対象unit・許可する操作はホスト側のマニフェストで固定され、Niwariから到達できるのは認可された申請・承認・デプロイ・ロールバックの経路だけです。直接デプロイやロールバックは `deploy.execute` / `deploy.rollback` を管理者が付与した人間のユーザーに限られます。
- 強固なサンドボックスやマルチホスト基盤ではありません。rootless Podman はホストのカーネルを共有し、ホストのUnixユーザー権限は信頼境界の内側です。外部の敵対的ユーザーを扱う場合は gVisor やマイクロVMなどを検討してください（詳細は「セキュリティ上の前提」を参照）。
- Niwari自身はインターネット公開用のTLS終端やACL管理を行いません。公開・到達制御は Tailscale に任せ、外部へ直接ポートを開けない前提です。

## 主な機能

- 管理者がユーザーを作成し、一度きりの初期設定URLを発行
- ID／パスワード認証（Argon2id）
- ユーザー×サービスにつき永続インスタンスを1つ作成
- rootless Podmanでコンテナを起動・停止
- バックエンドは`127.0.0.1`のランダムポートでのみ公開
- 未アクセス時に自動停止
- Tailscale Serveでtailnet内のみに公開
- HTTP／WebSocket／SSEのReverse Proxy
- Quintによる状態モデル、RapidによるGoプロパティテスト

## サービス切り替え

ログイン後は `/niwari/home` でサービスを選択できます。

| URL | サービス |
|---|---|
| `/niwari/home` | サービス選択画面 |
| `/niwari/login` | ログイン |
| `/niwari/admin` | 管理画面（管理者のみ） |
| `/` | そのユーザーの既定rootサービス（初期値はOpenCode） |
| `/opencode` | OpenCodeを既定rootにして `/` を開く |
| `/dsh/` | DeepSeek Harness（dsh） |
| `/hermes` | Hermes Agentを既定rootにして `/` を開く |
| `/otari` | Otariダッシュボードを既定rootにして `/` を開く（管理者のみ。LLMバックエンドがotariのとき自動追加） |

Niwariの画面は `/niwari/*` に集約され、それ以外のパスはプロキシです。旧パス（`/login`、`/home`、`/admin`、`/setup?token=...`）は `/niwari/*` へリダイレクトするため、発行済みの初期設定URLもそのまま使えます。

**`/sw.js` はNiwariが応答します**：rootサービス（OpenCodeなど）はPWAのService Workerを `/sw.js` に登録します。スクリプトがルート直下にあるためスコープが `/` になり、そのままだと画面遷移がすべてサービスのSPAシェルで上書きされ、`/niwari/admin` や `/niwari/login` が開けなくなります。rootサービスが定義されている場合、Niwariは `/sw.js` に何も横取りしないパススルーWorkerを返してサービスのWorkerを置き換えます（トレードオフはそのサービスのオフラインキャッシュが無効になることだけで、オンライン動作は変わりません）。

OpenCode v2のHTTP APIは `/api/*` 配下に集約されています。v1のスペル（`/session`、`/global/health`、`/config`）はv2には存在せず、**OpenCode自身が**SPAシェル（GET）や405（POST）を返します。これらが返ってきてもプロキシは正常に動作しています。ログイン後の動作確認は次のパスで行ってください（結合テスト `TestNiwariPodmanIntegration` が同じ内容を検証します）:

| 用途 | パス | 応答 |
|---|---|---|
| サーバー情報 | `GET /api/info` | JSON |
| セッション作成 | `POST /api/session` | JSON（`"id":"ses_..."`） |
| イベントストリーム | `GET /api/event` | `text/event-stream`（SSE、バッファなし） |
| 設定ファイル一覧 | `GET /api/config` | JSON |
| プロジェクト一覧 | `GET /api/project` | JSON |

セッションなしのアクセスは、ブラウザの画面遷移なら `/niwari/login` へリダイレクトし、fetch/XHR/curlにはHTMLではなく `401` JSONを返します。

**ルートの共有と個人毎の既定**：`path = "/"` のサービス（rootサービス）は複数定義できます。各ユーザーはrootサービスのエイリアス（例：`/opencode`）を開いた時点で、そのサービスが自分の「既定のroot」に記録されます（`users.default_root_service`）。それ以降の `/` はそのユーザーの既定rootにルーティングされ、未設定のユーザーは `root_default = true` のサービスにフォールバックします。同じユーザーが2つのrootサービスを「同時」に開くことはできず、エイリアスで切り替える形になります（深掘りリンクは切り替え後の別アプリのシェルを開きうる点は既知の限界です）。

**API/自動化向けヘッダールーティング**：`X-Niwari-Service: <name>` ヘッダーでrootへのリクエストを任意の有効なbasicサービスに振り替えられます（パスはそのまま転送、パスマウントが常に優先、`Vary: X-Niwari-Service, Cookie` 付き、ヘッダーはバックエンドに転送されません）。ブラウザの画面遷移では任意ヘッダーを付けられないため、UI側はエイリアス／マウントパスを使います。

OpenCode・dsh・Hermes Agentは別のコンテナ・Volume・ネットワークです。あるユーザーのデータが別ユーザーや別サービスから見えることはありません。

dshはNiwariのログイン認証に加えて、dsh独自の起動時トークンと署名Cookieも使用します。起動トークンはdshプロセスの存続中に再利用され、Niwariがトークン交換を代行します。CookieのPathは `/dsh/` に隔離されます。

Hermes Agentはrootサービスとして追加します（ダッシュボードがルート絶対パスの資産を配信するため）。コンテナ内のnginxがNiwariのBasic認証を検証し、ループバックのHermesダッシュボードへ転送するので、Hermes自身のログイン画面は出ません。データは他サービスと同じくユーザー×サービスごとのVolumeに隔離されます。

## 多言語表示

Niwari自身の画面（ログイン、初期設定、ホーム、管理画面、エラーページ、プロキシHTMLに注入するコントロールパネル）は日本語と英語に対応しています。

- 初回アクセス時はブラウザの `Accept-Language` から選択し、対応言語がなければ日本語になります。
- 画面右上の言語切替（日本語 / English）で選択すると `niwari_lang` Cookie に1年間保存されます。
- 管理操作の完了メッセージやエラーも、選択中の言語で表示されます。
- 監査ログの操作名や対象IDなど、記録されるデータ自体は翻訳しません。

言語切替は `GET /niwari/lang?lang=en&next=/niwari/admin` のように動作し、`next` は `/niwari/` 配下のパスのみ受け付けます。

## 構成

```text
Browser
  ↓ HTTPS / Tailscale Serve
Go Gateway (127.0.0.1:8080)
  ├─ /niwari/*  Niwari本体（login / setup / admin / static）
  ├─ /          OpenCode / Hermes Agentなど既定rootへProxy
  ├─ /dsh/      DeepSeek HarnessへProxy
  ├─ /hermes    Hermes Agentを既定rootへ切り替え
  ├─ /otari     Otariダッシュボードを既定rootへ切り替え（管理者のみ）
  │             ↑コンテナを持たないproxyサービスは既存upstreamへ直接転送
  └─ /tool/     services.tomlで宣言した任意のproxyサービス
                      ↓
              rootless Podman
              ユーザー×サービス別コンテナ＋Volume
                      ↓
                  Otari / LLM Provider
```

## 必要要件

- Linux
- Go 1.26+
- Podman 6+
- Tailscale
- dsh用イメージ（後述）
- Hermes Agent用イメージ（任意。後述）
- systemd user service（常時起動する場合）

Podmanはrootlessで動かしてください。ゲートウェイもPodmanを実行するのと同じUnixユーザーで実行します。

### dshイメージ

既定値は `localhost/dsh-web:local` です。Niwariリポジトリ内の [`deploy/dsh.Containerfile`](deploy/dsh.Containerfile) が、[shiguredo/deepseek-harness](https://github.com/shiguredo/deepseek-harness) のフォークを `DSH_FORK_COMMIT` のコミットでソースからビルドします。npm版の `@deepseek-ai/dsh` は使いません。

```bash
cd ~/src/niwari
podman build -f deploy/dsh.Containerfile -t localhost/dsh-web:local .
```

フォークを更新するときは `deploy/dsh.Containerfile` の `DSH_FORK_COMMIT` を新しいコミットに変えて再ビルドしてください。ビルドには数分かかり、イメージは約4.5GBになります。`image-update` timer（[`deploy/README.md`](deploy/README.md) の「Image update timer」）を有効にすると、Otari・OpenCode・dshのイメージを毎週自動で取得／ビルド・ヘルスチェックして切り替えます。`~/.config/niwari/image-update.env` の `DSH_PIN`（コミット）や `OPENCODE_PIN`、`OTARI_PIN` で固定できます。

別のイメージを使う場合は `NIWARI_DSH_IMAGE` を指定してください。イメージはNode 24.22.3以上または26.13.1以上と、Linux x64ネイティブアドオンに対応している必要があります。

このイメージには mise が入っており、`/data/workspace` 配下のリポジトリは `.mise.toml` に従ってツールチェーンを導入できます（初回は `mise install`）。インストール先は `/data` のインスタンスボリュームなので、コンテナを作り直しても残ります。Go などはイメージに焼いていません。

### Hermes Agentイメージ

[`deploy/hermes.Containerfile`](deploy/hermes.Containerfile) が、公式の [`nousresearch/hermes-agent`](https://hub.docker.com/r/nousresearch/hermes-agent) イメージをNiwari向けに変換します。

```bash
cd ~/src/niwari
podman build -f deploy/hermes.Containerfile -t localhost/hermes-agent:local .
```

公式イメージはroot+s6前提で `--user` を拒否しますが、Niwariは `1000:1000`・read-only rootfs・`/data` Volumeで動かします。この派生イメージはs6の代わりに小さな非rootランチャーを使い、状態をすべて `/data` に置きます。ダッシュボードは `127.0.0.1:9119` にバインドし、コンテナ内のnginxがNiwariのBasic認証を検証して転送します。そのためHermes側の追加ログインはありません。

サービス定義は [`deploy/services.example.toml`](deploy/services.example.toml) の `hermes` ブロックを参照してください。`path = "/"` のrootサービスで、`/hermes` が切替エイリアスです。初回起動時だけ `config_file` が `/data/config.yaml` にコピーされ、以降はダッシュボードでの編集が優先されます。メール連携（GmailのIMAP/SMTPなど）やメッセージングの認証情報は、初回ログイン後にダッシュボードまたはシェルAPIで設定してください。

例では `idle_timeout = "2h"` にしていますが、Hermesのgatewayはcronとメッセージングのポーリングも回します。定期実行やメール受信を常時動かす場合は `idle_timeout` を長くする（例: `"8760h"`）か、インスタンスを起動したままにしてください。Niwariはアイドル状態のコンテナを止め、gatewayも一緒に止まります。

イメージは上流 `v0.23.6` のマニフェストダイジェストに固定しています。上流を追う場合はContainerfileのタグとダイジェストを更新して再ビルドしてください。

## ビルド

```bash
cd ~/src/niwari
make build   # bin/niwari と bin/unitdeploy をビルド
# 個別にビルドする場合:
# go build -o bin/niwari ./cmd/niwari
# go build -o bin/unitdeploy ./cmd/unitdeploy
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

例として `https://niwari.example.ts.net:8443` を使います。

### 2. 管理者を作成

```bash
export NIWARI_BASE_URL="https://niwari.example.ts.net:8443"
export NIWARI_COOKIE_SECURE=true

./bin/niwari bootstrap --username admin
```

表示された `/niwari/setup?token=...` をブラウザで開き、管理者パスワードを設定します。URLは15分で失効し、一度だけ使えます。

### 3. ゲートウェイを起動

```bash
export NIWARI_BASE_URL="https://niwari.example.ts.net:8443"
export NIWARI_COOKIE_SECURE=true
./bin/niwari serve
```

デフォルトでは `127.0.0.1:8080` を待ち受けます。

### 4. Tailscale Serveで公開

```bash
tailscale serve --bg --https=8443 127.0.0.1:8080
```

TailscaleのACLでアクセス可能なユーザー／デバイスを制限してください。

## ユーザー作成

1. 管理者で `/niwari/admin` を開く
2. ユーザー名と権限を指定して作成
3. 表示された初期設定URLを本人に渡す
4. 本人がパスワードを設定
5. ログイン後、`/niwari/home` からOpenCodeまたはdshを開く

メール送信はありません。設定URLは管理者が手渡しします。

## ロールとパーミッション

認可はサーバー側の**パーミッション**だけで決まります。画面は見える操作を減らすだけであり、API・プロキシ・画面のすべての入口で同じ判定を行います。既定は拒否で、明示的に許可された操作だけが通ります。

### 判定順序

1. **ロール** — ユーザーの既定ロール（`users.role` の `admin` / `member`）と、割り当てられた追加ロール（複数可）のパーミッションを合算
2. **ユーザー個別の許可** — `allow` は1つのパーミッションを追加
3. **ユーザー個別の拒否** — `deny` はロール・許可より優先して削除

拒否は常に優先されます。カタログにない値は無視されるため、古い行が権限を広げることはありません。

### パーミッション一覧

| パーミッション | 操作 |
|---|---|
| `deploy.request` | デプロイ申請 |
| `deploy.approve` | デプロイ承認・却下 |
| `deploy.execute` | 直接デプロイ |
| `deploy.rollback` | ロールバック |
| `logs.view` | 監査ログ・デプロイジョブ・ログの閲覧 |
| `transfer.list` | 転送ファイル一覧・転送画面 |
| `transfer.upload` | 転送アップロード |
| `transfer.download` | 転送ダウンロード |
| `transfer.delete` | 転送ファイル削除 |
| `shell.exec` | シェル実行API |
| `instance.start` | インスタンス起動 |
| `instance.stop` | インスタンス停止 |
| `instance.delete` | インスタンス削除 |
| `instance.access` | 他ユーザーのコンテナを代理閲覧（view-as） |
| `user.read` | ユーザー一覧・詳細の閲覧 |
| `user.manage` | ユーザー作成・設定URL・有効化/無効化・削除 |
| `role.manage` | ロール管理、ユーザーへの割り当て、個別上書き |
| `secret.read` | 秘密情報の参照 |
| `secret.update` | 秘密情報の更新 |
| `secret.delete` | 秘密情報の削除 |
| `service.open` | ホームのサービスカード・プロキシの利用 |

`deploy.*` はデプロイ連携で使用します。`secret.*` は秘密情報管理のために定義済みですが、現在のNiwariの画面・APIに秘密情報を参照・更新・削除する操作はありません。`unitdeploy` の秘密ストアはNiwariアダプタに開放しておらず、別のケーパビリティとACLで管理します。

### 既定ロール（移行）

起動時に2つの組み込みロールが作成されます。既存ユーザーの `users.role` は変更せず、その値を既定ロールとして解決するため、**既存ユーザーの権限は広がりも狭まりもしません**。`user_roles` へのバックフィルも行いません。

| ロール | 内容 | 変更 |
|---|---|---|
| `admin` | 全パーミッション（ワイルドカード `*`） | 変更・削除不可。将来追加されるパーミッションも自動で含む |
| `member` | `deploy.request`, `transfer.*`, `shell.exec`, `service.open` | パーミッションのみ編集可。削除不可 |

`member` の初期値は、ロール導入前のメンバーができた操作（転送・シェル・サービス利用）に、デプロイ連携が全ユーザーへ許可していた申請だけを加えたものです。管理系は含みません。

### 管理画面

- `/niwari/admin` — ユーザー一覧の要約行（`user.read` / `user.manage` / `role.manage`）と監査ログ（`logs.view`）。各セクションは権限に応じて出し分けます
- `/niwari/admin/roles` — ロール一覧の要約行。`/niwari/admin/roles/new` で作成、`/niwari/admin/roles/<id>` で名前・説明・パーミッション（検索付きの折りたたみグループ）を編集、カスタムロールは削除
- `/niwari/admin/users/<id>` — 「パーミッション」セクションで既定ロールと追加ロール（複数）を設定し、個別の上書きは明示的な例外（許可 / 拒否）だけを一覧表示。追加はピッカーから選び、`継承` に戻すと削除。有効なパーミッションは折りたたみで確認できます

組み込み `admin` は読み取り専用、`member` はパーミッションのみ編集できます。カスタムロールは `role.manage` を持つユーザーが管理します。

### 管理権限の保護

- 最後の `role.manage` 保持者を外す変更（既定ロール変更、ロール削除、ユーザー無効化・削除）は拒否
- 自分自身の `role.manage` を失う変更は、他の管理者がいても拒否
- `instance.start` などインスタンス操作は、`user.read` がなければ自分のインスタンスだけに限定

### 監査ログ

権限変更は `role_create` / `role_update` / `role_delete` / `user_permissions_update` として記録します。`user_permissions_update` は操作者・対象ユーザー・結果のロール・追加/削除されたパーミッション・許可/拒否の内容を detail に残します。ロール編集は追加/削除されたパーミッションを detail に残します。

### デプロイ連携との対応

`deploy-integration` は `main` にマージ済みで、デプロイ画面もこの仕組みで認可しています。

| 入口 | パーミッション |
|---|---|
| `GET /niwari/deploy` と申請API | `deploy.request`（または管理系のいずれか） |
| `POST /niwari/deploy/requests` | `deploy.request` |
| 承認・却下 | `deploy.approve` |
| 直接デプロイ | `deploy.execute` |
| ロールバック | `deploy.rollback` |
| ジョブ画面・ログAPI | `logs.view` またはデプロイ管理系 |


## パスキー（WebAuthn）でログイン

パスワードログインはそのまま残し、パスキーを追加のログイン手段として使えます。パスキーの管理はログイン済みユーザーが `/niwari/home` から自分の分だけ行えます（管理者による他人のパスキー管理は対象外です）。

```dotenv
NIWARI_WEBAUTHN_RPID=niwari.example.ts.net
# 既定は "https://" + RPID。複数originはカンマ区切り。
# 非443ポートで公開する場合は必ず明示してください。
NIWARI_WEBAUTHN_ORIGINS=https://niwari.example.ts.net:8443
```

- `NIWARI_WEBAUTHN_RPID` が未設定ならパスキー機能は完全に無効です。`/niwari/passkey/*` は404になり、ログイン画面・ホーム画面にもUIは出ません
- `NIWARI_WEBAUTHN_ORIGINS` が未設定なら `https://` + RPID が唯一の許可originになります。**443以外のポートでデプロイする場合は、ブラウザが送るoriginにポートが含まれるため、`NIWARI_WEBAUTHN_ORIGINS` にそのoriginを明示する必要があります**
- 登録・削除には現在のパスワードの再入力が必要です。ログインはユーザー名を入力しないdiscoverable credential方式で、UserVerificationは必須です
- 成功したパスキーログインはパスワードログインと同じセッション発行経路を通り、`niwari_session` Cookieを発行します
- 監査ログには `passkey_registered` / `passkey_deleted` / `passkey_login` が記録されます

## 他のユーザーのコンテナを見る（管理者）

管理画面でユーザー行の「詳細」を開き、インスタンスの「開く」を押すと、そのユーザーのコンテナを管理者セッションのまま新しいタブで開けます。

- 認可・CSRF・監査は管理者（操作者）のまま、プロキシ先だけが対象ユーザーのコンテナになります
- 表示中はNiwariの画面上部に「管理者として `<user>` のコンテナを表示中です」と出て、「終了」で元に戻ります
- 対象ユーザーが無効な場合は開けません。停止中のコンテナは開いたときに起動します
- 開始・終了は監査ログに `admin_instance_access` / `admin_instance_access_end` として残ります
- view-as はセッション単位です。同じブラウザの他のタブも対象ユーザーのコンテナを見るため、終了してから自分の作業に戻ってください

## コントロールパネル（プロキシHTMLへの注入）

OpenCodeやdshの画面（HTMLの画面遷移）の最上部中央に、庭モチーフのアイコンボタンを注入します。押すとメニューが開き、全ユーザー共通で「サービス選択」「管理画面（管理者のみ）」「ログアウト」、view-as中は「`<user>` を終了」が使えます。アイコンはドラッグで移動でき、位置は `localStorage` に保存されます（同一オリジンなのでサービスをまたいで保持）。

- 対象は `200` かつ `Content-Type: text/html` のナビゲーションのみ。API/JSON/SSE/WebSocketはそのまま流します
- 4MiBを超えるHTMLと圧縮されたレスポンスは注入せず素通しします
- パネルはセッションのCSRFトークンを含むため、注入したページは `Cache-Control: no-store` になります
- `NIWARI_CONTROL_PANEL=false` で無効化できます
- サービスのCSPがインラインstyleを禁止している場合、パネルは素の見た目になります（リンク・ボタンは動作します）

## 転送ファイルAPI（/niwari/transfer）

Museなどの外部エージェントとインスタンス間でファイルを受け渡すための、転送専用のAPIです。対象は自分のインスタンス内の `/data/transfer/` ディレクトリだけ（なければアップロード時に作成）。ワークスペース全体はAPIから見えません。base64をプロンプトに貼る運用を置き換えることを想定しています。

| エンドポイント | メソッド | CSRF | 挙動 |
|---|---|---|---|
| `/niwari/transfer/<name>` | PUT | 必須 | リクエストボディの生バイナリをそのままファイルへ。同名ファイルは上書き |
| `/niwari/transfer/<name>` | GET | 不要 | 生バイナリでダウンロード（`application/octet-stream`、Content-Length付き） |
| `/niwari/transfer` | GET | 不要 | 一覧（JSON） |
| `/niwari/transfer/<name>` | DELETE | 必須 | 削除。存在しなければ404 |

- **認証**: shell API（`POST /niwari/shell/exec`）と同じ方式。`niwari_session` Cookieのセッション認証に加え、状態を変えるPUT/DELETEには `X-CSRF-Token` ヘッダーでCSRFトークンを渡します。トークンは `/niwari/home` のHTML内 `csrf-token` metaタグから取得します。未ログインのリクエストは（shell APIと同じく）ログイン画面への303リダイレクトになります
- **インスタンス解決**: shell APIと同じ規則。インスタンスを複数持っていて既定rootに該当がない場合だけ `?instance_id=` クエリで指定します（他人のインスタンスIDは404）
- **サイズ上限**: 1ファイル100MB。Content-Lengthでの事前チェックとストリーミング中のチェックの両方で413を返します。上限を超えたアップロードが既存ファイルを壊すことはありません（一時ファイルに書き込んだ後にアトミックに置換するため）
- **ファイル名の規則**: 単一セグメントのみ。空名、`.`、`..`、スラッシュ（URLエンコードされた `%2F` もデコード後に拒否）、バックスラッシュ、制御文字、不正UTF-8、255バイト超は400で拒否します
- **一覧の形式**: `{"instance_id":"ins_...","files":[{"name":"report.pdf","size":1234,"modified_at":1734048000}, ...]}`（名前順）
- **ブラウザUI**: ログイン後の `/niwari/home` にある「ファイル転送」から `/niwari/files` を開くと、一覧・アップロード（選択／ドラッグ&ドロップ）・ダウンロード・削除（確認付き）を同じAPIで操作できます
- **監査ログ**: `transfer_upload` / `transfer_download` / `transfer_list` / `transfer_delete` を記録します。detailにはファイル名とサイズのみ入り、**ファイル内容は記録されません**
- 古いファイルの自動削除は行いません。転送ディレクトリの掃除は利用者側で行ってください
- ドットから始まる名前（`.hidden` など）はアップロード・ダウンロードはできますが一覧には出ません

```bash
BASE=https://niwari.example.ts.net:8443

# 1. ログインしてCookieを保存し、CSRFトークンを取り出す
curl -fsS -c jar -d 'username=muse&password=…' "$BASE/niwari/login" -o /dev/null
CSRF=$(curl -fsS -b jar "$BASE/niwari/home" | sed -n 's/.*name="csrf-token" content="\([^"]*\)".*/\1/p')

# 2. アップロード（生バイナリ）
curl -fsS -b jar -H "X-CSRF-Token: $CSRF" -T report.pdf "$BASE/niwari/transfer/report.pdf"

# 3. ダウンロード
curl -fsS -b jar -o report.pdf "$BASE/niwari/transfer/report.pdf"

# 4. 一覧
curl -fsS -b jar "$BASE/niwari/transfer"

# 5. 削除
curl -fsS -b jar -X DELETE -H "X-CSRF-Token: $CSRF" "$BASE/niwari/transfer/report.pdf"
```

## 自動起動・自動停止

- 各サービスへのアクセス時に、既存Volumeを使ってコンテナを起動
- 2時間以上アクセスがなければ停止
- セッション、設定、ワークスペースはVolumeに保存
- 管理画面から起動・停止・削除も可能
- 削除時はVolumeも削除される
- イメージ・モデル・共有ディレクトリ等の設定変更時は、Volumeを残してコンテナを再作成

OpenCodeのSSE `/api/event` はアイドル判定の対象外です。通常のHTTPリクエストやWebSocket接続中は停止を遅延します。

## 全ユーザー向け読み取り専用共有

`NIWARI_SHARED_DIR` を設定すると、全ユーザーの全サービスコンテナへ同じディレクトリが `/mnt/shared:ro` としてマウントされます。

```dotenv
NIWARI_SHARED_DIR=/home/you/niwari-shared
```

コンテナ側:

```text
/mnt/shared  read-only
```

注意点:

- 未設定の場合はマウントされません
- ホスト側ディレクトリは事前に作成してください
- コンテナ内UID 1000から読める権限が必要です
- 書き込みはできません
- マウント元には秘密情報を置かないでください

## 環境変数

| 変数 | 既定値 | 内容 |
|---|---|---|
| `NIWARI_LISTEN_ADDR` | `127.0.0.1:8080` | 待ち受けアドレス |
| `NIWARI_DB` | `~/.local/share/niwari/gateway.db` | SQLite DB |
| `NIWARI_MASTER_KEY` | `~/.local/share/niwari/master.key` | バックエンド認証情報の暗号鍵 |
| `NIWARI_BASE_URL` | `http://127.0.0.1:8080` | 外部URL |
| `NIWARI_COOKIE_SECURE` | `true` | セッションCookieのSecure属性 |
| `NIWARI_CONTROL_PANEL` | `true` | プロキシするHTMLページにNiwariのコントロールパネルを注入する |
| `NIWARI_WEBAUTHN_RPID` | 未設定 | パスキー（WebAuthn）を有効にするRP ID。未設定なら完全に無効 |
| `NIWARI_WEBAUTHN_ORIGINS` | `https://<RPID>` | 許可するorigin（カンマ区切り）。非443ポートでは明示必須 |
| `NIWARI_PODMAN` | `podman` | Podmanバイナリ |
| `NIWARI_OPENCODE_IMAGE` | `ghcr.io/anomalyco/opencode:2.4.2` | OpenCodeイメージ（サービス定義ファイルがない場合の既定） |
| `NIWARI_OPENCODE_WORKTREE_DIR` | 未設定 | OpenCodeの `worktree.directory`。worktreeセッションの親ディレクトリ（絶対パス推奨。例: `/data/worktrees`）。未設定ならOpenCode既定 |
| `NIWARI_OPENCODE_DISABLE_TERMINAL` | `false` | OpenCodeのエージェント用シェルツールを拒否する。OpenCodeのHTTP shell/PTY APIは設定で無効化できないため引き続き到達可能 |
| `NIWARI_DSH_IMAGE` | `localhost/dsh-web:local` | DeepSeek Harnessイメージ（同上） |
| `NIWARI_SHARED_DIR` | 未設定 | `/mnt/shared:ro` のマウント元 |
| `NIWARI_LLM_BASE_URL` | 未設定 | LLMゲートウェイのOpenAI-compatible Base URL |
| `NIWARI_LLM_API_KEY` | 未設定 | 共有モード／フォールバック用のLLMゲートウェイAPIキー |
| `NIWARI_LLM_KEY_MODE` | `auto` | `auto`（master keyがあればper-user）、`per-user`、`shared` |
| `NIWARI_LLM_KEY_FALLBACK` | `fail` | per-user発行失敗時。`fail`（起動失敗）か `shared`（共有キーへ退避） |
| `NIWARI_LLM_USER_BUDGET_USD` | `5` | ユーザー毎の月次予算（USD）。`0`で上限なし |
| `NIWARI_LLM_USER_BUDGET_RESET` | `calendar_month` | 予算のリセット境界（`calendar_day` / `calendar_week` / `calendar_month`） |
| `NIWARI_OTARI_ADMIN_URL` | `NIWARI_LLM_BASE_URL` | Otari管理APIのBase URL（ゲートウェイからのみ使用。ダッシュボードのupstreamもここから導出） |
| `NIWARI_OTARI_MASTER_KEY` | 未設定 | Otari管理API用master key（コンテナには渡さない） |
| `NIWARI_OTARI_TENANT` | `niwari` | Otari上のユーザー／予算IDの接頭辞 |
| `NIWARI_OTARI_SIGNIN_EMAIL` | 未設定 | ダッシュボード自動ログイン用のoperatorメールアドレス（`_PASSWORD`とセットで設定） |
| `NIWARI_OTARI_SIGNIN_PASSWORD` | 未設定 | ダッシュボード自動ログイン用のoperatorパスワード |
| `NIWARI_OTARI_ALLOWED_MODELS` | 未設定 | 発行キーへ押し込むモデルallow-list（`instance:model`セレクターをそのままOtariへ送る。未設定なら適用しない） |
| `NIWARI_LLM_MODEL` | `deepseek-v4.1-flash` | 既定モデルID |
| `NIWARI_LLM_MODELS` | `deepseek-v4.1-flash,glm-5.3-flash,glm-5.3` | UIで選択可能なモデルID |
| `NIWARI_IDLE_TIMEOUT` | `2h` | 自動停止までの時間 |
| `NIWARI_SHELL_TIMEOUT` | `60s` | シェル実行APIの1コマンドあたりの制限時間 |
| `NIWARI_SESSION_TTL` | `168h` | ログインセッション有効時間 |
| `NIWARI_SETUP_TTL` | `15m` | 初期設定URL有効時間 |
| `NIWARI_MEMORY` | `4g` | コンテナ別メモリ上限 |
| `NIWARI_CPUS` | `2` | コンテナ別CPU上限 |
| `NIWARI_PIDS` | `512` | コンテナ別PID上限 |
| `NIWARI_SERVICES_FILE` | `~/.config/niwari/services.toml` | サービス定義ファイル（TOML、省略時は内蔵既定） |
| `NIWARI_DEPLOY_SOCKET` | 未設定 | ホスト側 `unitdeploy`（同じリポジトリの汎用コア）のUnixソケット。未設定ならデプロイ連携は完全に無効 |
| `NIWARI_DEPLOY_TOKEN_FILE` | 未設定 | `unitdeploy` の `niwari` 呼び出し用トークンファイル（0600）。ソケット設定時は必須 |
| `NIWARI_DEPLOY_CALLER` | `niwari` | `unitdeploy` に名乗る呼び出し元名 |
| `NIWARI_DEPLOY_TIMEOUT` | `15s` | `unitdeploy` API呼び出しのタイムアウト |

## OpenTelemetry

`OTEL_EXPORTER_OTLP_ENDPOINT` を設定したときだけ、OTLP/HTTP で traces と metrics を送信します。サービス名は `OTEL_SERVICE_NAME`（既定値 `niwari`）です。未設定時は計装を一切有効化しない（no-op）ため、従来どおり動作します。logs は OTLP に送らず、これまでどおり slog が stderr に出力します。初期化に失敗した場合は警告を出して、計装なしで起動を続けます。

```sh
OTEL_EXPORTER_OTLP_ENDPOINT=http://127.0.0.1:4318 \
OTEL_SERVICE_NAME=niwari \
niwari serve
```

## サービス定義ファイル

`~/.config/niwari/services.toml` に各サービスのコンテナとURLを定義できます。ファイルがなければ内蔵の既定（OpenCodeを`/`に、dshを`/dsh/`に、`/opencode`を`/`へのエイリアスとして）を使います。Hermes Agentは [`deploy/services.example.toml`](deploy/services.example.toml) の `hermes` ブロックのように、このファイルへ追加します。書式は同ファイルを参照してください。

- `kind`：サービス種別。省略時は `container`（ユーザーごとにPodmanコンテナを起動）。`proxy` はコンテナを持たず、`upstream`（絶対http(s) URL、base path付き可）へそのまま転送します。共有Hermesや内部ダッシュボードなど、どこかで既に動いているものをNiwariの認証・ロール制御の内側に出すときに使います
  - proxyサービスでは `image`/`port`/`command`/`env`/`health`/`idle_timeout`/`mount` などのコンテナ専用フィールドは設定エラーになります（何も起動しないので）
  - `path = "/"`（rootサービス）は絶対パスSPA（HermesやOtariダッシュボードなど）向け。エイリアス（例: `/hermes-shared`）を開いたユーザーの既定rootになり、originルートに置かれるため壊れません。`root_default = true` は不可
  - `path = "/prefix/"` はサブパス耐性のある上流向け。マウント接頭辞を剥がして転送します
  - `auth = "basic"`（任意）は固定資格情報を注入します。ユーザー名は `username`（既定はサービス名）、パスワードは `password_env` に指定した**gateway起動時の環境変数**から読みます（services.tomlに秘密を書かない）。niwariのHermesイメージから共有インスタンスを立てた場合、entrypointが `OPENCODE_PASSWORD` からhtpasswdを作るため、同じ値を注入すればそのまま使えます
  - `upstream` はゲートウェイプロセスからのみ使われます。`127.0.0.1` でも構いません（コンテナへ注入される `NIWARI_LLM_BASE_URL` とは無関係）
- `roles`：サービスを開けるロール。`["admin"]`、`["member"]`、`["member","admin"]` の部分集合で、省略時は全ユーザー。**containerサービスでも使えます**。対象ロール以外にはホーム画面のカードが出ず、エイリアス・パス・`X-Niwari-Service` いずれの入口も403になります
- `path`：サービスのマウント先。`"/"`（rootサービス）か `"/prefix/"` 形式。rootサービスは複数可（1つだけ `root_default = true`、各ユーザーはエイリアス経由で自分の既定rootを選択）
- `aliases`：エイリアス。rootサービスでは「そのサービスを自分の既定にして `/` を開く」切替入口（例：`/opencode`）、パスサービスではマウント先へのリダイレクト
- `auth`：`basic`（ゲートウェイがインスタンスごとのパスワードでBasic認証を注入）か `token`（起動トークン交換。下記契約）
- `health`：起動完了判定。basicの既定は `GET /api/info`（認証付き）、tokenでは宣言必須
- `enabled`：`false` にすると `/niwari/home` から隠れ、起動もできなくなります
- `idle_timeout`：サービスごとの自動停止時間（既定は `NIWARI_IDLE_TIMEOUT`）
- `command` / `env` / `workdir`：コンテナの起動レシピ。未指定なら `serve --hostname 0.0.0.0 --port <port>`。tokenサービスには `NIWARI_PORT`、`NIWARI_PUBLIC_URL`（= BaseURL + path）、`NIWARI_TRUSTED_HOST` が注入されます
- `config_file`：Go text/templateでレンダリングしてコンテナに読み込み専用マウントするファイル（`target`＝コンテナ内パス、`content`＝インライン、または `template`＝ホスト側ファイル）。テンプレ変数：`.InstanceID`、`.LLMBaseURL`、`.LLMAPIKey`、`.LLMModel`、`.LLMModels`
- `secret_env`：`env` のうちレスポンスへ流出させてはならない変数名。該当値はプロキシするJSONボディ内で `***` に置換されます（バックエンドが設定をechoしてくる事故対策）。ゲートウェイが注入するインスタンスのBasic認証パスワードと LLM APIキーは宣言なしで常に伏字対象です
- `mount`：ホストディレクトリをコンテナへ**書き込み可**でマウント（`[[service.mount]]`、`host`＝ホスト側絶対パス・実在必須、`target`＝コンテナ内絶対パス）。マウントを持つサービスはkeep-idユーザー名前空間で動き、**IDE内での編集がホストではゲートウェイ実行ユーザー自身のファイルとして現れます**（git作業ツリーの共有に最適）
- `tmp_exec`：`true` にするとコンテナの `/tmp` を `exec` 可でマウントします（既定は `noexec`）。Goなどがテストバイナリを `/tmp` に書いて実行するため、コンテナ内でビルド・テストする開発用サービスでは必須です。通常のサービスでは `noexec` のままにしてください

**secretの伏字**：ゲートウェイは自分がコンテナへ渡した秘密（LLM APIキー、インスタンスごとのBasic認証パスワード、`secret_env` 宣言値）を、プロキシするJSONレスポンスから自動的に `***` へ置換します。OpenCode v2.4.xの `/api/config` が `{env:...}` 参照を解決済みの平文キーで返す（v2.4.2/v2.4.3で確認済み）ため、ゲートウェイ側で防いでいます。SSE・WebSocket・1MiB超の大きなボディはバッファしないため対象外です（それらに秘密をechoするサービスは `secret_env` を使っても防げないので設計しないでください）。

**token系の契約**（dshがリファレンス実装）：コンテナは起動ログにトークンを含む行を出力し（`token_pattern` のキャプチャグループ1がトークン）、`{path}?token=` を自分のCookie（`<auth_cookie_prefix>*`）に交換、期限切れは401を返します（ゲートウェイが再取得してリダイレクト）。LLM設定は不要なtokenサービスにも対応します。秘密を含む `env` を書けるため、services.tomlは0600推奨です。

OpenCodeのWeb UIは資産もAPIもルート絶対パス（`/_assets/*`、`/api/*`）で配信されるため、`path = "/opencode/"` のような真のサブパス配置はできません。ルートに置き、`aliases = ["/opencode"]` を入口として使ってください。Hermes Agentも同じ理由でrootサービス＋`/hermes` エイリアスにします。dshはNiwariが `--public-url` / `--trusted-host` を渡すためサブパス運用が可能です。設定を変更したら `systemctl --user restart niwari` で反映します（既存コンテナはspecハッシュが変わるため、次回アクセス時に再作成されます）。

## niwariをniwari経由で開発する（セルフホスティング）

OpenCode／dsh／Hermes Agentのワークスペースへ同じホストディレクトリ（例: `~/src`）を `mount` すると、どのサービスからも同じチェックアウトを編集できます。管理者とmuseのように、同じサービスのインスタンスを持つ全ユーザーが**同一の作業ツリー**を共有します。

```bash
# 1. 開発ツール入りイメージ（mise・git・Cコンパイラ入り。Goなどは各リポジトリで導入する）
podman build -f deploy/opencode-dev.Containerfile -t localhost/opencode-dev:local .
```

```toml
# 2. services.toml の opencode サービスでイメージを差し替え、マウントを宣言
[[service]]
name  = "opencode"
image = "localhost/opencode-dev:local"
# /tmp を exec 可にする。これが無いと go がテストバイナリを実行できません
tmp_exec = true
idle_timeout = "2h"
# ...（既定どおり path = "/" / aliases = ["/opencode"] / root_default = true）

[[service.mount]]
host   = "/home/<user>/src"
target = "/data/workspace/src"
```

dshやHermes Agentでも同じ `[[service.mount]]` を書けば、`/data/workspace/src` が同じ内容になります（dsh側は `auth = "token"` などの既存設定を残したまま追記）。

```toml
[[service]]
name = "dsh"
# ...（既存の path / auth / command / config_file など）

[[service.mount]]
host   = "/home/<user>/src"
target = "/data/workspace/src"
```

3. `systemctl --user restart niwari`。既存インスタンスは次回アクセス時に再作成されます（ボリュームは保持。keep-id化に伴いボリューム内のファイル所有者がゲートウェイ実行ユーザーに揃います）。

opencode-dev と dsh の両イメージには言語ツールチェーンを焼かず、mise だけを入れています。IDE内でリポジトリの `.mise.toml` に従って初回に導入してください。インストール先は `/data` のインスタンスボリュームなので、コンテナを作り直しても残ります。

```bash
cd /data/workspace/src/niwari
mise install
go version   # .mise.toml の Go（例: 1.26）
```

`/data/workspace` 配下の `.mise.toml` は信頼済みなので `mise trust` は不要です。`.mise.toml` のないディレクトリでは、PATH 上の既存ツールにフォールバックします。

IDE内では `cd /data/workspace/src/niwari` で `go build ./...`・`go test ./...`・`go test -race ./...`・`git` がそのまま動き、編集・コミットは**ホストの作業ツリーに直接**入ります。gitの名前は `git -c user.name=muse -c user.email=muse@example commit` のように指定してください（イメージの既定は `niwari-dev`）。`-race` のためイメージには gcc と musl-dev が入り、`CGO_ENABLED=1` になっています。

- ホストのターミナルとIDEが**同じチェックアウト**を触ります。同時編集には注意してください
- OpenCodeのworktreeセッション（新規worktreeで始めるセッション）の作成先は `NIWARI_OPENCODE_WORKTREE_DIR` で制御できます（例: `/data/worktrees`）。設定しないとプロジェクトのプライマリチェックアウト相対の既定位置に作られます
- コンテナ内にpodmanは無いため、Podman結合テスト（`NIWARI_*_INTEGRATION=1`）はホスト側で実行します
- マウント先（`target`）は `/data`（インスタンスボリューム）や `/mnt/shared` と衝突しない絶対パスなら自由です

## OtariなどのLLMゲートウェイに接続

Otari自体のPodman Quadlet定義は [`deploy/otari.container`](deploy/otari.container) にまとめています。ダッシュボードで管理するプロバイダー情報やAPIキーは、永続Volume `otari` 内のSQLiteに保存されます。

OpenCodeとdshの両方からLLMゲートウェイを経由してモデルを利用できます。

```bash
export NIWARI_LLM_BASE_URL="http://100.64.0.1:8000/api/v1"
export NIWARI_LLM_API_KEY="tk-..."
export NIWARI_LLM_MODEL="deepseek-v4.1-flash"
export NIWARI_LLM_MODELS="deepseek-v4.1-flash,glm-5.3-flash,glm-5.3,iceman-contributor-free,muse-spark-1.3-contributor"
```

OpenCodeにはOpenAI provider設定を生成し、dshには専用patchを生成します。APIキーは環境変数としてのみ渡し、設定ファイルには書き込みません。

### ユーザー毎のAPIキー

`NIWARI_OTARI_MASTER_KEY` を設定すると（`NIWARI_LLM_KEY_MODE=auto` の既定）、Niwariは初回アクセス時に各Niwariユーザーへ専用のOtari APIキーを自動発行します。

- Otari側にユーザー `niwari-<userID>`、予算 `niwari-<userID>-budget`、キー `niwari/<username>` を作成
- 予算は既定で `$5`／`calendar_month`。`NIWARI_LLM_USER_BUDGET_USD` と `NIWARI_LLM_USER_BUDGET_RESET` で変更
- キーのスコープは `inference:run` と `usage:read` のみ（後者はユーザー自身の残予算を読むため）
- `NIWARI_OTARI_ALLOWED_MODELS` を設定した場合のみ、そのエントリーをそのままリモートユーザーとキーの `allowed_models` へ適用し、Otariがリクエストを拒否します。設定変更時は次回アクセスにキーをローテーションせず同期します
- 発行したキーは `master.key` で暗号化して `gateway.db` に保存し、そのユーザーのコンテナにだけ `NIWARI_LLM_API_KEY` として注入
- ユーザー無効化でOtariキーも無効化、有効化で再開
- 設定した予算を変更すると、次回アクセス時にOtari側の予算へ同期（キーはローテーションしない）
- **`/niwari/home` にそのユーザーの今月の使用料・残予算・リセット日が表示されます**（per-userモードのみ。そのユーザーのキーでOtariの `GET /api/v1/key/budget` を読むため、表示は実効値そのものです）

master keyはNiwariプロセスの環境変数にだけ置き、コンテナには渡しません。発行に失敗した場合は**起動を失敗**させます（共有キーへ黙って退避しない）。可用性を優先する場合だけ `NIWARI_LLM_KEY_FALLBACK=shared` を設定してください。

`NIWARI_LLM_API_KEY` は `shared` モードとフォールバック時だけ使います。`per-user` モードでは空でも構いません。

```dotenv
NIWARI_LLM_BASE_URL=http://100.64.0.1:8000/api/v1
NIWARI_OTARI_MASTER_KEY=otari-mk-...
NIWARI_LLM_KEY_MODE=per-user
NIWARI_LLM_USER_BUDGET_USD=5
NIWARI_LLM_USER_BUDGET_RESET=calendar_month
```

キーをローテーションした場合やモードを切り替えた場合はコンテナのspecハッシュが変わるため、次回アクセス時にコンテナが再作成されます（データVolumeは維持）。

OpenCode GoをOtariのOpenAI-compatible providerとして使う場合、OtariのClient options JSONで `x-opencode-session` を補完してください。

```json
{"default_headers":{"x-opencode-session":"ses_niwari_local_gateway"}}
```

`NIWARI_LLM_API_KEY` は各ユーザーコンテナ内から参照できます。per-userモードではユーザー毎のキーと予算上限が適用されるため、`shared` モードを使う場合だけ専用キーと予算上限を設定し、信頼できるtailnet内でのみ利用してください。

### Otariダッシュボードを開く（管理者のみ）

LLMバックエンドがotariのとき、Niwariは**Otariダッシュボードを内蔵のproxyサービスとして自動追加**します。追加のポートも設定も不要です。

- ホーム画面（`/niwari/home`）に管理者だけへ「Otari」カードが出ます
- `/otari` を開くとダッシュボードがそのユーザーの既定rootになります（既存rootサービスと同じ仕組み）。ダッシュボードはSPAで絶対パス（`/assets`、`/api/v1`）を使うため、originルートに置くことで壊れずに動きます。OpenCodeへ戻るときは `/opencode` を開いてください
- Memberロールにはカードも `/otari` も出ません（403）
- upstreamは `NIWARI_OTARI_ADMIN_URL`（未設定なら `NIWARI_LLM_BASE_URL`）から導出します。ゲートウェイプロセムからのみ使われるため、`NIWARI_OTARI_ADMIN_URL=http://127.0.0.1:8000` を指定すれば転送はloopback経由にできます（コンテナへ渡される `NIWARI_LLM_BASE_URL` は別変数なので影響なし）
- NiwariのセッションCookieはOtariへ転送されません。Otari側のセッションCookie（`otari_*`）がユーザーコンテナへ流れることもありません（コンテナ転送時に除去します）
- `services.toml` に自分で `name = "otari"` のサービスを書くと内蔵定義は追加されません（upstreamやロールのカスタマイズ、`enabled = false` での非表示も可能。ただし自動ログインは付きません）

**ログインなしで開く（自動ログイン）**: `NIWARI_OTARI_SIGNIN_EMAIL` と `NIWARI_OTARI_SIGNIN_PASSWORD` にOtariのoperatorアカウント（セットアップで登録したもの）を設定すると、Niwariがサーバー側でサインインしてセッションCookieを同じレスポンスで渡します。ブラウザ側にOtariのログイン画面は出ません。ページを開くたびにNiwariがセッションの有効性を確認し、切れていれば再サインインします。credentialはgateway.env（0600推奨）に置かれ、ブラウザへ送られることはありません。未設定の場合、またはOtariが拒否した場合は、これまでどおりOtari自身のログイン画面が出ます

  - セットアップ直後（operatorをまだclaimしていない）状態なら `NIWARI_OTARI_MASTER_KEY` だけでもサインインできます。一度でもemail/パスワードでclaimするとmaster keyでのサインインは拒否されるため、その後は `_SIGNIN_EMAIL` / `_SIGNIN_PASSWORD` を使ってください

**旧方式（専用ポート）からの移行**: `NIWARI_OTARI_PROXY_ADDR` と2つ目の `tailscale serve --https=8444` は廃止されました。gateway.envから変数を削除し、該当するtailscale serveのエントリを削除してください（残っていると起動時に警告が出ます）。

### OtariでDeepSeek Flash／GLM＋contributor系だけを許可

モデル制限は2つの層でかかります。**ダッシュボードのHosted providersでモデルのservingを絞るのが主戦場**です（Niwariの構成に関係なく全キーへ効く）。

1. **Provider単位の配信制限**（ダッシュボードで設定、全キーへ効く）: OtariダッシュボードのOpenCode Go Providerで、次を設定してください
   - DeepSeek V4.1 Flashを有効
   - GLM 5.3／GLM 5.3 Flashを有効
   - contributor系（Iceman Contributor、Muse Spark 1.3 Contributor）を有効
   - **free系（Beam Free、HungerG Free、Hy4 flash Free）を無効** — OpenCode GoのOpenAI互換エンドポイントはこれらを410（Gone）や400で拒否するため、Otari経由では呼べません
   - 他ベンダーのモデルを無効
   - DeepSeek V4 Proを無効
   - Muse Spark 1.2 Contributorを無効
   - `Serve unlisted models` を無効

   これでNiwari経由のキーから呼べるのは上記5モデルだけになります。価格はOtariのPricing画面で設定してください。contributor系は OpenCode Go 実費（Iceman $0、Muse Spark 1.3 は $0.10/$0.20 per 1M）に揃えます（`require_pricing` が有効なため、価格のないモデルはservingオンにできません。管理API `PATCH /api/v1/hosted-providers/OpenCode%20Go/models/<row-id>` でも設定可）

2. **キー単位のallow-list**（`NIWARI_OTARI_ALLOWED_MODELS`、任意）: リモートユーザーと発行キーへ `allowed_models` を押し込みます。**エントリーはOtariの `instance:model` セレクター書式でなければ拒否されます**（例: `openai:gpt-4o`、`openai:*`、カタログID `mistralai/mistral-small-3`）。裸の別名（`deepseek-v4.1-flash` など）はallow-listには使えません

   **重要な制限**: ダッシュボードで登録したHosted provider（DB管理のインスタンス）経由で**だけ**配信されるモデルは、allow-listエントリーで名指しできないため、この層では制限できません（設定すると全モデルが拒否され、コンテナ起動に失敗します）。Hosted provider運用ではこの変数を**未設定のまま**にして、層1のProvider設定で制限してください。any-llmのベンダープロバイダや `config.yml` の `providers:` で宣言したインスタンス経由なら有効です

3. **contributor系の毎日自動同期**（`otari-model-sync.timer`、任意）: 層1のうちcontributor系を手作業で保つ代わりに、[`deploy/otari-model-sync.py`](deploy/otari-model-sync.py) が毎日00:00（±10分、`Persistent=true`）にロスターを取得し、IDが `contributor` を含むモデルを自動で許可します（free系はOtari経由で410/400になるため対象外）。OpenCode Goが新しいcontributorモデルを追加すれば翌日に拾われます
   - 価格の未設定モデルは末尾 `-free` → $0/$0（Iceman型）、それ以外 → $0.10/$0.20 で補完（設定済みの価格は変更しない）
   - `NIWARI_MODEL_SYNC_EXCLUDE`（gateway.env、カンマ区切り）に挙げたIDは管理対象から外し、servingがオンならオフへ戻します（現在: `muse-spark-1.2-contributor`。新しいMuse Sparkが出たら古い方をここへ足してください）
   - `NIWARI_LLM_MODELS` を「パターン一致しない運営モデル＋管理対象（ソート済み）」へ書き換え、変わったときだけ `niwari.service` を再起動します
   - 動作確認: `journalctl --user -u otari-model-sync.service`、試算のみ `python3 deploy/otari-model-sync.py --dry-run`

## systemdで常時起動

`~/.config/niwari/gateway.env`:

```dotenv
NIWARI_BASE_URL=https://niwari.example.ts.net:8443
NIWARI_COOKIE_SECURE=true
NIWARI_OPENCODE_IMAGE=ghcr.io/anomalyco/opencode:2.4.2
NIWARI_DSH_IMAGE=localhost/dsh-web:local
NIWARI_LLM_BASE_URL=http://100.64.0.1:8000/api/v1
NIWARI_OTARI_MASTER_KEY=otari-mk-...
NIWARI_LLM_KEY_MODE=per-user
NIWARI_LLM_USER_BUDGET_USD=5
NIWARI_LLM_USER_BUDGET_RESET=calendar_month
NIWARI_LLM_MODEL=deepseek-v4.1-flash
NIWARI_LLM_MODELS=deepseek-v4.1-flash,glm-5.3-flash,glm-5.3,iceman-contributor-free,muse-spark-1.3-contributor
NIWARI_IDLE_TIMEOUT=2h
```

実際の認証情報・接続情報はこのファイルにのみ保存し、Gitには含めないでください。

```bash
chmod 600 ~/.config/niwari/gateway.env
systemctl --user daemon-reload
systemctl --user restart niwari.service
```

ログ:

```bash
journalctl --user -u niwari.service -f
podman ps --filter name=niwari-
podman logs -f <container-name>
```

CSRF失敗はユーザー名・User ID・IP・パスを記録し、監査ログにも `csrf_reject` を残します。トークン自体は記録しません。

dshの起動URLにはプロセス起動時に発行されたトークンが含まれるため、`podman logs` の閲覧権限にも注意してください。

## デプロイ連携（unitdeploy / Niwari アダプタ）

同じリポジトリに、systemd user unit を限定的に操作する汎用のホスト側エージェント **`unitdeploy`** と、それを使う **Niwari 連携アダプタ** があります。`NIWARI_DEPLOY_SOCKET` と `NIWARI_DEPLOY_TOKEN_FILE` を設定すると、Niwari の `/niwari/deploy` からデプロイ連携が有効になります。

- **汎用コア（Niwari 非依存）**: `cmd/unitdeploy` + `internal/deployer`（クライアントは `internal/deployer/client`）。Unix socket だけで待ち受け、マニフェストで許可された unit・操作だけを固定メニューで実行します（`deploy(service, branch)` / `status(job)` / `logs(job)` / `rollback(service)` / 許可された unit への `restart` / `start` / `stop` / `status` / 秘密情報の管理・注入）。任意コマンドや任意 systemctl 引数は受け付けません。設定・unit・マニフェスト例と詳細は [`deploy/unitdeploy/README.md`](deploy/unitdeploy/README.md) を参照してください。
- **Niwari アダプタ**: `internal/deploy`（unitdeploy クライアント）、`internal/server/deploy.go` + `templates/deploy.html`、`internal/store` の `deploy_requests` が、認証・ロール・CSRF・承認フロー・画面・Niwari 側監査ログを提供します。Niwari は汎用コアのクライアントの一つという位置づけです。
- **管理者（admin）**: `/niwari/deploy` で直接デプロイ開始・ロールバック・申請の承認/却下、ジョブ状態とログ閲覧ができる。APIは `POST /niwari/deploy`、`POST /niwari/deploy/rollback`、`POST /niwari/deploy/requests/{id}/approve`、`POST /niwari/deploy/requests/{id}/reject`、`GET /niwari/deploy/api/jobs/{id}`、`GET /niwari/deploy/api/jobs/{id}/logs`（状態変更はCSRF必須）
- **メンバー／エージェント**: `POST /niwari/deploy/requests` で申請だけできる。`GET /niwari/deploy/api/requests` と `GET /niwari/deploy/api/requests/{id}` で自分の申請と紐づくジョブ状態を確認できる。直接デプロイ・承認・却下・ロールバック・他人の申請やログの閲覧は403/404
- **承認の境界**: メンバーの申請は `deploy_requests` テーブルに `pending` で保存され、管理者が承認したときにだけNiwariがunitdeployへ `deploy` を送る。承認処理はDB上で原子的に `approving` へ遷移させ、unitdeployが失敗したら `pending` に戻す
- **Niwari再起動を跨ぐジョブ**: unitdeploy側で非同期実行され、ジョブ状態・ログはホストに永続化される。NiwariはジョブIDだけを保存するため、Niwari自身のデプロイでNiwariが再起動しても、復帰後に `/niwari/deploy` の一覧・詳細から結果を取得できる
- **秘密情報**: Niwariアダプタの呼び出し元には `unitdeploy` の `secrets.admin` / `secrets.use` ケーパビリティを与えない。秘密情報の値はNiwariの画面・API・監査ログ・ジョブログのいずれにも返らない。
- **監査ログ**: `deploy_start` / `deploy_start_failed` / `deploy_rollback` / `deploy_request_create` / `deploy_request_approve` / `deploy_request_approve_failed` / `deploy_request_reject` をNiwariの監査ログに記録する
- **無効時**: 環境変数が未設定なら各ルートは404を返し、ホーム/ナビにもデプロイ導線を出さない

## テスト

### 静的解析とGitフック

設定は `.golangci.yml`（golangci-lint）と `lefthook.yml`（Gitフック）にあります。miseを使う場合は `.mise.toml` でGo・golangci-lint・lefthookのバージョンを揃えられます。

```bash
mise install   # go / golangci-lint / lefthook を導入
make hooks     # pre-commit: lint + go mod tidyの確認 / pre-push: go test
make lint
make fmt       # gofmt / goimports を適用
make check     # lint + test
```

`make hooks` は `.git/hooks` にフックをインストールします。外す場合は `lefthook uninstall` を実行してください。

### Go＋Rapid

```bash
go test ./...
go test -race ./...
go vet ./...
```

### Podman結合テスト

OpenCode:

```bash
NIWARI_PODMAN_INTEGRATION=1 go test ./internal/runtime ./internal/server -run 'Test(Podman|NiwariPodman)Integration' -v
```

DeepSeek Harness:

```bash
NIWARI_DSH_PODMAN_INTEGRATION=1 go test ./internal/runtime ./internal/server -run 'Test(DSH|NiwariDSH)PodmanIntegration' -v
```

dsh結合テストは起動・ヘルスチェック・起動トークン・共有マウントの読み取り専用・設定変更時の再作成・WebSocketアップグレード・ログアウト時の切断を確認します。

### 稼働中インスタンスのE2E

デプロイ済みのNiwariへ実際のURLでアクセスし、Tailscale証明書、認証、旧パスのリダイレクト、OpenCode、dshのトークン交換、ログアウト後のセッション失効を確認します。コンテナのビルドや起動は行いません。

```bash
NIWARI_E2E_BASE_URL=https://niwari.example.ts.net:8443 \
NIWARI_E2E_ADMIN_PASSWORD="$(sed -n 's/^Password: //p' ~/.config/niwari/niwari-admin.txt)" \
make e2e
```

| 変数 | 既定 | 内容 |
|---|---|---|
| `NIWARI_E2E_BASE_URL` | 未設定 | 対象URL。未設定ならE2Eはスキップ |
| `NIWARI_E2E_ADMIN_USERNAME` | `admin` | 管理者ユーザー名 |
| `NIWARI_E2E_ADMIN_PASSWORD` | 必須 | 管理者パスワード |
| `NIWARI_E2E_MEMBER_USERNAME` | 未設定 | MemberでProxyを確認する場合のユーザー名 |
| `NIWARI_E2E_MEMBER_PASSWORD` | 未設定 | 同上のパスワード |
| `NIWARI_E2E_DESTRUCTIVE` | 未設定 | `1` でログアウト時にWebSocketが切断されることを確認 |
| `NIWARI_E2E_INSECURE_TLS` | 未設定 | `1` で自己署名証明書を許可（Tailscale証明書では不要） |

`NIWARI_E2E_DESTRUCTIVE=1` のテストは管理者のログアウトを実行するため、同じ管理者で開いている他のWebSocketも切断されます。

### Quint

```bash
npx @informalsystems/quint typecheck spec/auth.qnt
npx @informalsystems/quint typecheck spec/instances.qnt
npx @informalsystems/quint test spec/auth.qnt
npx @informalsystems/quint test spec/instances.qnt
npx @informalsystems/quint run spec/auth.qnt --max-samples=5000 --max-steps=15
npx @informalsystems/quint run spec/instances.qnt --max-samples=5000 --max-steps=20
```

## セキュリティ上の前提

- tailnet内限定で利用する
- Tailscale ACLで公開範囲を制限する
- ゲートウェイは外部へ直接ポート公開しない
- Podman APIソケットをネットワークに公開しない
- バックエンドコンテナは`127.0.0.1`のランダムポートのみ公開する
- ユーザーコンテナにホストのDocker/Podmanソケットを渡さない
- ホストディレクトリは設定した共有ディレクトリのみを読み取り専用でマウントする
- rootless Podmanを使用する
- `master.key` と `gateway.db` をバックアップする

rootless Podmanはホストrootからは切り離されますが、コンテナ同士はホストカーネルを共有します。外部の敵対的なユーザーを扱う場合は、gVisor、Kata、マイクロVMなどへの移行を検討してください。

dshはエージェントのコード実行・ネットワークアクセスが可能なオーナー権限のサービスです。Niwariの認証と読み取り専用ルートだけを境界として扱わないでください。ログアウト・ユーザー無効化・Niwariセッション期限では、確立済みのWebSocketも切断します。

## 制限事項

- 内蔵既定はOpenCodeとDeepSeek Harness。`services.toml` でHermes Agentなど任意のbasic／tokenサービスを追加可能。`kind = "proxy"` でコンテナを持たない転送サービスも定義可能（LLMバックエンドがotariならOtariダッシュボードを自動追加）
- 権限は操作単位のパーミッションで判定する。組み込みロールは `admin` / `member` の2つで、カスタムロールの追加とユーザー個別の `allow` / `deny` 上書きが可能（deny優先）。`roles` でサービス単位のアクセス制限もできる（proxy／container両方）
- メール送信、SSO、SCIMは未対応
- 単一ホストのSQLite／Podman構成
- コンテナのディスク使用量はPodman Volumeに依存
- 管理者は全ユーザーの全サービスを起動・停止・削除・閲覧可能
- 初期設定URLとdsh起動URLはクエリ文字列で表示されるため、履歴やログへの注意が必要
