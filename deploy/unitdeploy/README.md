# unitdeploy（汎用の限定 systemd user unit 操作・デプロイ基盤）

`unitdeploy` は niwari-host 上で、**任意の systemd user unit** をマニフェストで許可された範囲だけ操作するための、汎用のホスト側エージェントです。Go の単体バイナリで、**Unix socket だけで待ち受けます**。任意コマンド実行 API は持たず、固定メニュー（デプロイ、ロールバック、許可された unit の `restart` / `start` / `stop` / `status`、ジョブ状態・ログ、秘密情報の管理）だけを実行します。

このコードは Niwari リポジトリ内にありますが、**コア（`internal/deployer`）は Niwari に依存しません**。Niwari は認証・UI・承認フローを提供するクライアントアダプタの一つです（`internal/deploy`, `internal/server/deploy.go`, `internal/store` の `deploy_requests`）。コアは別クライアントからも同じ Unix socket API で利用できます。

- リポジトリ: `/home/you/src/niwari`
- 汎用コア: `cmd/unitdeploy` + `internal/deployer`（+ `internal/deployer/client`）
- Niwari 連携アダプタ: `internal/deploy`（Unix socket クライアント）、`internal/server/deploy.go` + `templates/deploy.html`、`internal/store` の `deploy_requests`
- 設定例・unit 例: `deploy/unitdeploy/`
- 現在の変更ブランチ: `deploy-integration`（`main` には未マージ）
- 本作業では本番デプロイ・サービス再起動・Tailscale ACL 変更・認証情報の実値変更は行っていません。

## 構成とパッケージ境界

```text
クライアント（複数想定・Niwari はその一つ）
  ├─ ホスト CLI: unitdeploy ...
  ├─ Niwari アダプタ: /niwari/deploy (ログイン/管理者/CSRF/承認/UI/監査)
  └─ その他クライアント（任意の caller token + capabilities）
        │
        │ Unix socket (0600) / HTTP+JSON
        │ X-Unitdeploy-Caller / X-Unitdeploy-Token
        ▼
┌──────────────────────────────────────────────────────────────┐
│ unitdeploy core (systemd --user, niwari-host ホスト)             │
│  ※ Niwari パッケージ・環境変数・URL を一切知らない           │
│                                                              │
│  SO_PEERCRED + caller token 認証 / ケーパビリティ            │
│  マニフェスト (services/<name>.toml)                         │
│    - repo / target_branch / build / unit / units / operations│
│    - health_url / rollback / env_file / [[secret]]           │
│  固定メニューAPI:                                            │
│    deploy / rollback / unit(restart|start|stop|status)       │
│    jobs / logs / services / audit / secrets                  │
│  ジョブ永続化・非同期実行・サービス/リポジトリ排他ロック     │
│  SecretStore (AES-256-GCM, per-secret ACL, audit, 伏字)      │
│  audit.jsonl（誰が・いつ・何を・結果。値は記録しない）       │
└───────┬──────────────────────────────┬───────────────────────┘
        │ systemctl --user             │ git / build / health
        ▼                              ▼
  許可された unit のみ          ~/src/.../<repo>
  restart/start/stop/status     ff-only merge → build → env注入(0600)
                                → restart → health → 自動rollback
```

### ディレクトリ構成（単一リポジトリ）

```text
niwari/
  cmd/niwari/                      # Niwari ゲートウェイ本体
  cmd/unitdeploy/main.go           # 汎用 unitdeploy の serve / CLI
  internal/deployer/               # 汎用コア（Niwari 非依存）
    config.go                      # caller・トークン・パス設定
    manifest.go                    # サービス別マニフェスト検証
    envfile.go                     # dotenvパース・EnvironmentFile生成
    secrets.go                     # 暗号化SecretStore・per-secret ACL
    audit.go                       # 追記型JSONL監査ログ・伏字
    engine.go                      # ジョブ・git/build/health/rollback/unit ops
    server.go                      # Unix socket HTTP API・認証
    types.go                       # ジョブ・型定義
  internal/deployer/client/        # 汎用コア用クライアント
  internal/deploy/                 # Niwari アダプタ → unitdeploy socket クライアント
  internal/server/deploy.go        # Niwari の画面/API・認可・承認・監査
  internal/server/templates/deploy.html
  internal/store/store.go          # deploy_requests テーブル
  deploy/unitdeploy/
    unitdeploy.service             # systemd --user unit 例
    unitdeploy.toml.example        # unitdeploy 設定例
    services/niwari.toml.example   # サービス別マニフェスト例（Niwari）
    services/otari.toml.example    # サービス別マニフェスト例（Otari Quadlet）
    niwari-env.dropin.conf         # Niwari 用 gateway.env 切替 drop-in 例
    README.md                      # このファイル
```

### ホスト上の状態ファイル

既定では `~/.local/share/unitdeploy/`（0700）に置きます。

| パス | 権限 | 内容 |
|---|---|---|
| `master.key` | 0600 | SecretStore 用 AES-256 鍵（初回起動で生成） |
| `secrets.dat` | 0600 | AES-256-GCM 暗号文（値の平文は入らない） |
| `jobs/<job>.json` | 0600 | ジョブ状態（サービス、unit/action、ブランチ、実行者、結果、コミット） |
| `jobs/<job>.log` | 0600 | 実行情報。秘密情報の値は書込み前に `***` へ伏字 |
| `generations/<service>.json` | 0600 | 成功世代の `current` / `previous` / 履歴（最大10件） |
| `audit.jsonl` | 0600 | 監査ログ（deploy/rollback/unit/secret操作/拒否） |
| `rendered/<service>.env` | 0600 | デプロイ時に単位を注入する EnvironmentFile（マニフェストで指定） |

Unix socket は既定で `$XDG_RUNTIME_DIR/unitdeploy/unitdeploy.sock`（ディレクトリ 0700、ソケット 0600）。TCP リスナーはありません。

## API（固定メニュー）

すべて JSON over HTTP on Unix socket。ヘッダー `X-Unitdeploy-Caller` と `X-Unitdeploy-Token` で呼び出し元を認証し、同じ UID の接続かも `SO_PEERCRED` で検査します。任意コマンド・未許可 unit・未許可 action を指定する API はありません。

| メソッド/パス | 必要ケーパビリティ | 内容 |
|---|---|---|
| `GET /v1/healthz` | （同一UIDのみ） | 死活確認 |
| `GET /v1/services` | `jobs.read` | マニフェストの非秘密メタデータ（unit、許可 units、許可 operations 含む） |
| `POST /v1/deploy` | `deploy` | `{service, branch, actor}` で非同期デプロイ開始。202/409 |
| `POST /v1/rollback` | `rollback` | `{service, actor}` で前成功世代へ非同期ロールバック |
| `POST /v1/unit` | `unit.control` | `{service, action, unit?, actor}` で許可された unit に固定操作。`action` は `restart` / `start` / `stop` / `status` のみ |
| `GET /v1/jobs?service=&limit=` | `jobs.read` | ジョブ一覧（新しい順） |
| `GET /v1/jobs/{id}` | `jobs.read` | ジョブ状態（unit status の Output 含む） |
| `GET /v1/jobs/{id}/logs` | `jobs.read` | 伏字済みログ（text/plain） |
| `GET /v1/audit?limit=` | `audit.read` | 監査ログ（新しい順） |
| `GET /v1/secrets` | `secrets.admin` | 秘密情報のメタデータのみ（値なし） |
| `POST /v1/secrets` | 新規: `secrets.admin` / 更新: `secrets.use` + その秘密の `update` ACL / ACL変更: `secrets.admin` | `{name, value, permissions?}` を作成・更新 |
| `GET /v1/secrets/{name}` | `secrets.use` + その秘密の `read` ACL | 値を返す |
| `DELETE /v1/secrets/{name}` | `secrets.use` + その秘密の `delete` ACL | 削除 |

### 固定 unit 操作（restart / start / stop / status）

- `POST /v1/unit` はマニフェストの `operations` に列挙された action だけを受け付けます。
- 対象 unit は省略時はマニフェストの `unit`、明示する場合は `units`（`unit` を含む有効 unit リスト）に含まれるものだけ受け付けます。
- 実行は `systemctl --user restart <unit>` / `start` / `stop`、status は `systemctl --user status --no-pager <unit>` に固定され、追加引数は渡せません。
- `status` は `systemctl` の終了コード 3（inactive/stopped）も正常な status 結果として扱い、出力をジョブの `output` とログに残します。
- unit 操作も非同期ジョブ（`operation: "unit"`, `unit`, `action`）として永続化・監査され、同じサービス/リポジトリロックでデプロイと排他されます。
- CLI 例:
  ```bash
  ./bin/unitdeploy unit --config ~/.config/unitdeploy/unitdeploy.toml \
    --service niwari --action status --actor operator
  ./bin/unitdeploy unit --config ~/.config/unitdeploy/unitdeploy.toml \
    --service niwari --action restart
  ./bin/unitdeploy status --config ~/.config/unitdeploy/unitdeploy.toml <job_id>
  ./bin/unitdeploy logs   --config ~/.config/unitdeploy/unitdeploy.toml <job_id>
  ```

### マニフェスト（サービス別、ホスト側に配置）

`~/.config/unitdeploy/services/<name>.toml`。ファイル名と `name` は一致必須です。API から変更できません。

| フィールド | 必須 | 内容 |
|---|---|---|
| `name` | ✓ | `^[a-z][a-z0-9-]{0,31}$` |
| `repo` | ✓ | 対象 git リポジトリの絶対パス（`~/` 展開可） |
| `target_branch` | ✓ | fast-forward マージ先（通常 `main`） |
| `build` | ✓ | 固定 argv 配列（例: `["go","build","-o","bin/niwari","./cmd/niwari"]`）。シェルではない |
| `unit` | ✓ | デプロイ時に再起動する主 unit（任意の systemd **user** `.service` unit） |
| `units` | | 直接操作を許可する追加 unit の配列（`unit` と合わせて有効 unit リストになる） |
| `operations` | | 直接操作を許可する action の配列。`restart` / `start` / `stop` / `status` の部分集合。未指定なら直接操作はすべて拒否（デプロイ内の再起動は除く） |
| `health_url` | ✓ | ヘルスチェック URL（http/https、URL内資格情報禁止） |
| `rollback` | ✓ | 現状 `"git"` のみ（前コミットに `git reset --hard` して再ビルド・再起動・再ヘルスチェック） |
| `description` | | 表示用説明 |
| `daemon_reload` | | 再起動前に `systemctl --user daemon-reload`（Quadlet変更時など） |
| `health_method` | | `GET`（既定）または `HEAD` |
| `health_timeout` | | 既定 `30s` |
| `health_interval` | | 既定 `500ms` |
| `build_timeout` | | 既定 `10m` |
| `restart_timeout` | | 既定 `60s` |
| `env_file` | 秘密参照時必須 | 注入先 EnvironmentFile の絶対パス（`~/` 展開可）。0600 で原子的に書換え |
| `[env]` | | 非秘密の静的な環境変数（1行値のみ） |
| `[[secret]]` | | `env = "ENV_NAME"` と `name = "store内の秘密名"` |

例は `deploy/unitdeploy/services/niwari.toml.example` と `deploy/unitdeploy/services/otari.toml.example` を参照してください。`env_file` と `[[secret]]` を書かなければ、既存の `niwari.service` の `EnvironmentFile=gateway.env` をそのまま使ってデプロイできます（秘密情報移行前の段階導入）。

### デプロイの流れ

1. サービス・対象リポジトリのロック取得（サービス単位＋リポジトリ単位。同時実行は 409 と実行中ジョブID）
2. 入力検証: サービス存在、ブランチ名（正規表現＋`git check-ref-format --branch`）、`target_branch` と同一でない、秘密参照が存在
3. 作業ツリーがクリーンで `target_branch` 上であることを確認
4. ソースブランチが存在し、`HEAD` がその祖先（fast-forward 可能）であることを `git merge-base --is-ancestor` で確認
5. `git merge --ff-only --no-edit <source>`。ff できなければ失敗として停止（リポジトリは変更しない）
6. `build` argv を固定カレントディレクトリで実行。ビルド環境は許可リスト方式で、**秘密情報や caller トークンは渡さない**
7. マニフェストの秘密参照を SecretStore から解決し、`env_file` を 0600 で原子的に生成（値はログ・API・監査に出さない）
8. `daemon_reload` が真なら `systemctl --user daemon-reload`、続いて `systemctl --user restart <unit>`
9. `health_url` を 2xx が返るまでポーリング
10. 成功時に世代を記録。失敗時は:
    - 検証/マージ失敗: サービス未変更で `failed`
    - ビルド/注入失敗: リポジトリを前コミットへ戻して `failed`（サービスは再起動しない）
    - 再起動/ヘルスチェック失敗: 前コミットへ戻して再ビルド・再注入・再起動・再ヘルスチェック。成功なら `rolled_back`、ロールバックも失敗なら `failed`
11. ジョブ状態・ログと監査ログを永続化。実行は非同期で、HTTP 呼び出し元クライアント（Niwari 等）が切断・再起動しても継続する

手動 `rollback(service)` は保存済みの `previous` 世代へ同じ手順で戻します。ロールバック失敗時は元の世代へ復元を試みます。

## 権限モデル

### 汎用コア（Unix socket 呼び出し元）

呼び出し元は `unitdeploy.toml` の `[[caller]]` で名前・トークンファイル（0600）・ケーパビリティを定義します。任意のクライアントを追加できます。

| ケーパビリティ | 意味 |
|---|---|
| `deploy` | `POST /v1/deploy` |
| `rollback` | `POST /v1/rollback` |
| `unit.control` | `POST /v1/unit`（マニフェスト許可の unit/action のみ） |
| `jobs.read` | services / jobs / logs の閲覧 |
| `secrets.admin` | 秘密の作成、一覧、ACL変更 |
| `secrets.use` | 既存秘密の read/update/delete（さらに per-secret ACL が必要） |
| `audit.read` | audit 閲覧 |

定義例:
- `operator`（ホスト CLI）: `deploy`, `rollback`, `unit.control`, `jobs.read`, `secrets.admin`, `secrets.use`, `audit.read`
- `niwari`（Niwari アダプタ）: `deploy`, `rollback`, `jobs.read` のみ。秘密ケーパビリティも `unit.control` も付与しない（必要なら別クライアント/明示設定で追加可能だが、Niwari UI は現状 deploy/rollback/承認のみ）

### 秘密情報

秘密情報は **グローバルなケーパビリティ** と **秘密ごとの ACL** の二重で制御します。

- 秘密ごとの ACL: `principal -> [read, update, delete]` の部分集合
- 新規作成: `secrets.admin` が必要。作成者が `permissions` を省略すると全権限を得る
- 更新: `secrets.use` + その秘密の `update`
- 参照: `secrets.use` + その秘密の `read`
- 削除: `secrets.use` + その秘密の `delete`
- パーミッション自体の変更: `secrets.admin`
- 一覧 `GET /v1/secrets` はメタデータ（名前・ACL・更新時刻）のみで値は返さない
- 監査ログ: `secret_create` / `secret_update` / `secret_read` / `secret_delete` / `secret_list`、拒否は `denied`。呼び出し元・時刻・秘密名・結果のみで、**値はログに出さない**
- ジョブログと監査ログは書込み前に SecretStore 内の全値（長い順）を `***` に置換
- 値の暗号化: AES-256-GCM（`master.key` は 0600）。`secrets.dat` に平文は入らない
- 注入: デプロイの再起動直前だけ、マニフェストの `[[secret]]` を `env_file` に 0600 で原子的に書込む。ビルド環境には渡さない
- 秘密管理 API は Niwari アダプタには開放しない（ケーパビリティなし）

### Niwari アダプタ側（画面/API）

| 操作 | member / エージェント | admin（人間） |
|---|---|---|
| `/niwari/deploy` 閲覧 | 自分の申請のみ | 全申請・サービス・ジョブ・サービス情報 |
| デプロイ申請 `POST /niwari/deploy/requests` | ○（CSRF必須） | ○ |
| 直接デプロイ `POST /niwari/deploy` | ✗ 403 | ○（CSRF必須） |
| 申請承認/却下 `.../approve` `.../reject` | ✗ 403 | ○（CSRF必須） |
| ロールバック `POST /niwari/deploy/rollback` | ✗ 403 | ○（CSRF必須） |
| ジョブ状態/ログ `GET /niwari/deploy/api/jobs/*` | ✗ 403 | ○ |
| 自分の申請と紐づくジョブ状態 `GET /niwari/deploy/api/requests/{id}` | ○（自分のみ。他人は404） | ○（全件） |
| 秘密情報の値 | ✗ 経路なし | ✗ 経路なし |
| 汎用 unit 操作 | Niwari UI には未公開（core API/CLI は上記権限モデル通り） | 同左 |

- 承認は DB 上で `pending → approving → approved` へ原子的に遷移させ、二重承認を防ぎます。unitdeploy 呼び出しが失敗したら `pending` に戻します。
- Niwari が unitdeploy へ送るのは、管理者セッションで認可されたハンドラからだけです。メンバー/エージェントのリクエストは `deploy_requests` テーブルに貯まり、管理者の承認操作が同じ `deploy` を呼びます。
- 監査ログ（Niwari 側 SQLite）: `deploy_start`, `deploy_start_failed`, `deploy_rollback`, `deploy_rollback_failed`, `deploy_request_create`, `deploy_request_approve`, `deploy_request_approve_failed`, `deploy_request_reject`。

### 既存の Niwari 認証情報の調査結果と移行提案

調査した既存の置き場所（**値は表示・変更していません**）:

| 場所 | 権限 | 内容 |
|---|---|---|
| `~/.config/niwari/gateway.env` | 0600 | `niwari.service` の `EnvironmentFile`。`NIWARI_LLM_API_KEY`, `NIWARI_OTARI_MASTER_KEY`, `NIWARI_OTARI_SIGNIN_PASSWORD` などの秘密と、DB/BaseURL 等の設定が同居。`deploy/otari-model-sync.py` も読む |
| `~/.config/niwari/services.toml` | 0600 | コンテナサービス定義。`env` にサービスの秘密、proxyの `password_env` は gateway.env の変数名を参照 |
| `~/.config/niwari/niwari-admin.txt`, `otari-admin.txt` | 0600 | 初期管理者/Operator の控え（サービスは読まない） |
| `~/.local/share/niwari/master.key` | 0600 | gateway.db 内の認証情報を暗号化する鍵（`NIWARI_MASTER_KEY` の指す先） |
| `~/.local/share/niwari/gateway.db` | 0600 | セッション、暗号化されたバックエンド秘密、ユーザー毎LLMキー |
| Podman volume `otari` | Podman管理 | Otari のプロバイダーAPIキー・DB |

移行方針（**既存ファイル・unit を壊さない段階移行**）:

1. **現状維持期間**: unitdeploy は `gateway.env` / `services.toml` / systemd unit を自動では読まず、変更もしません。まず `niwari.toml` から `env_file` と `[[secret]]` を外した状態で導入手順を進めれば、既存の `EnvironmentFile=gateway.env` のままデプロイ連携だけを有効化できます。
2. **秘密ストアへの取込み（任意・後日）**: `~/.config/niwari/gateway.env` を新しい暗号化ストアへコピーします。元ファイルは変更しません。
   ```bash
   # まず変数名だけ確認（値は表示されない）
   ./bin/unitdeploy secret import-env --config ~/.config/unitdeploy/unitdeploy.toml \
     --file ~/.config/niwari/gateway.env --prefix niwari/ --dry-run
   # 新しいストアへ取込み（0600、暗号化。gateway.env は触らない）
   ./bin/unitdeploy secret import-env --config ~/.config/unitdeploy/unitdeploy.toml \
     --file ~/.config/niwari/gateway.env --prefix niwari/
   ```
   `import-env` は単純な1行 `KEY=VALUE`（`export `・引用符・コメント対応）のみ扱います。複数行値・変数展開は未対応なので、必要なら `secret set` で個別に設定してください。
3. **マニフェスト整備**: `deploy/unitdeploy/services/niwari.toml.example` のように `env_file = "~/.local/share/unitdeploy/rendered/niwari.env"`、非秘密は `[env]`、gateway.env 由来の各変数を `[[secret]]` で参照します。`NIWARI_DEPLOY_SOCKET` / `NIWARI_DEPLOY_TOKEN_FILE` は非秘密として `[env]` に置きます。
4. **切替（drop-in）**: 既存 `niwari.service` は残したまま、drop-in で `EnvironmentFile` を置き換えます（例: `deploy/unitdeploy/niwari-env.dropin.conf` を `~/.config/systemd/user/niwari.service.d/10-deployer-env.conf` に配置）。
   ```bash
   systemctl --user daemon-reload
   # 次回のデプロイ/再起動から rendered/niwari.env が使われる
   ```
   実際にデプロイ（または `systemctl --user restart niwari.service`）して `/healthz` とログを確認します。問題があれば drop-in を削除して `daemon-reload` すれば元の `gateway.env` に戻せます。検証後に `gateway.env` の秘密を整理できます（ただし下記の注意）。
5. **注意（既存連携）**: `deploy/otari-model-sync.py` は現在 `gateway.env` を直接読んで `NIWARI_LLM_MODELS` を書き換えます。完全移行後は、モデル同期の更新先を unitdeploy の秘密ストア（`secret set ... niwari/NIWARI_LLM_MODELS` + 再デプロイ）へ切り替えるか、同期スクリプト側の対応が必要です。移行完了まで `gateway.env` を削除しないでください。`services.toml` のコンテナ `env` は Niwari が管理する別レイヤーで、unitdeploy は触りません。

## 脅威モデル（エージェントが暴れた時に何が守れるか）

前提: エージェント（Muse 等）は Niwari のメンバーアカウントでログインし、コンテナ内で動き、`~/src` 配下のワークスペースだけを書き換えられる。将来的に Tailscale ACL でエージェントの到達先を Niwari だけに絞る予定。ホスト UNIX ユーザー（`operator`）自体は信頼境界の内側。汎用コアは特定クライアントの認証方式に依存しません。

### 守れるもの

| 攻撃/操作 | 結果 |
|---|---|
| エージェントが任意コマンドや任意 systemd 操作を API で実行 | 不可。API は `service`/`branch`/`action`/許可 unit のみ受け付け、コマンド・unit・action はホストのマニフェスト許可リスト固定 |
| 許可外 unit への start/stop/restart/status | 不可。`units`/`unit` に含まれない unit は 400。マニフェストの `operations` にない action も 400 |
| 権限のないクライアントが unit 操作 | 不可。`unit.control` ケーパビリティが必要（Niwari アダプタの呼び出し元には既定で付与しない） |
| エージェントが直接デプロイ/ロールバック | 不可（member は 403）。申請のみ可能で、人間の admin 承認が必要 |
| エージェントが秘密情報を読む（API/UI/ログ経由） | 不可。Niwari のどのロールにも秘密参照 API はなく、unitdeploy の `niwari` 呼び出し元にも秘密ケーパビリティなし。ジョブログ・監査ログは値を伏字 |
| エージェントが他人の申請・ジョブ・ログを見る | 不可（自分の申請とジョブ状態のみ。他人は404/403） |
| エージェントが `main` 以外へ無理やりマージ/履歴改変 | unitdeploy はクリーンな作業ツリーと `target_branch` 上でのみ、`--ff-only` マージを実行。ff 不可・dirty・別ブランチは失敗。ブランチ名は正規表現＋git検証でオプション注入等を拒否 |
| エージェントがサービスを再起動ループさせる | 同時デプロイ/unit操作はサービス/リポジトリ単位で排他。ただし member は申請を大量作成できる（下記の制限） |
| エージェントが `gateway.env` を読む | コンテナにはホーム直下がマウントされない前提（Niwari の既存檻）。unitdeploy の socket/token/state もホーム配下でコンテナには見えない |
| エージェントが秘密ストアの平文をディスクから読む | `secrets.dat` は暗号化。平文秘密は `master.key` とホストユーザー権限の内側（下記参照） |

### 守れないもの・残るリスク

- **ホスト UNIX ユーザー権限の奪取**: unitdeploy・Niwari・ビルドは同じ `operator` で動きます。ホスト上で `operator` として任意コードを実行できた場合、`master.key`・`secrets.dat`・トークンファイル・`gateway.env` を読めます。汎用コアはコンテナ境界の外側の信頼された実行体です。
- **ビルドの任意コード実行**: マニフェストはホスト側 0600 の信頼設定ですが、`build` コマンドがリポジトリ内のスクリプト（`make` 等）を呼ぶと、エージェントが編集したコードがホスト権限で実行されます。サンプルは直接 `go build` を呼ぶ形にしています。ビルドのサンドボックス化は未実装です。
- **承認後のコード内容**: ff 可能で管理者が承認したブランチは、そのままビルド・配置されます。コードレビューやコミット署名検証はしません。エージェントが編集したワークツリーをそのままブランチにすることは可能なので、管理者の承認が最後の人間ゲートです。
- **Niwari プロセス/管理者セッションの侵害**: 管理者 Cookie や Niwari プロセスを乗っ取れば直接デプロイ可能です。エージェントのメンバー権限とは分離していますが、admin 権限の漏洩は境界を越えます。また汎用コアの別 caller トークンが漏れれば、そのケーパビリティの範囲で操作されます。
- **秘密情報の利用時**: 注入された秘密は対象サービスプロセスから当然読めます。Niwari のユーザーコンテナへ渡す秘密（ユーザー毎LLMキー等）は既存の Niwari の責務で、unitdeploy はホスト unit の EnvironmentFile だけを扱います。
- **秘密値の残留**: `rendered/<service>.env`（0600）は次回デプロイまで旧値/現値を持つ。秘密更新だけで自動再描画・再起動はしません。`secret delete` 後も次回デプロイまではファイルに残るため、必要なら手動で再デプロイ/ファイル削除してください。
- **Tailscale ACL 未設定**: 本作業では ACL を変更していません。ACL でエージェントの到達先を Niwari だけに絞るまでは、到達可能な端末から member ログイン/申請は可能です（承認なしのデプロイは不可）。
- **監査ログの完全性**: `audit.jsonl` は追記型でローテーション・署名・WORM 保護はありません。ホストユーザー権限で改変可能です。

## 導入手順

以下はユーザーが niwari-host 上で行う手順です（本作業では実行していません）。

### 1. ビルド

```bash
cd ~/src/niwari
make build   # bin/niwari と bin/unitdeploy をビルド
./bin/unitdeploy --help
```

個別にビルドする場合:

```bash
go build -o bin/unitdeploy ./cmd/unitdeploy
go build -o bin/niwari ./cmd/niwari
```

### 2. 設定・トークン・ディレクトリ

```bash
umask 077
mkdir -p ~/.config/unitdeploy/services ~/.local/share/unitdeploy
openssl rand -base64 32 > ~/.config/unitdeploy/operator.token
openssl rand -base64 32 > ~/.config/unitdeploy/niwari.token
chmod 600 ~/.config/unitdeploy/*.token

cp deploy/unitdeploy/unitdeploy.toml.example ~/.config/unitdeploy/unitdeploy.toml
# UID が 1000 でない場合や socket を変える場合は unitdeploy.toml の socket を調整
chmod 600 ~/.config/unitdeploy/unitdeploy.toml
```

`niwari.token` は Niwari プロセスから読める必要があるため、所有者のみ読める 0600 にします。`operator.token` はホスト CLI 用です。Niwari 以外のクライアントを追加する場合も `[[caller]]` とトークンファイルを追加し、必要最小限のケーパビリティだけを付与します。

### 3. サービス別マニフェスト

```bash
cp deploy/unitdeploy/services/niwari.toml.example ~/.config/unitdeploy/services/niwari.toml
cp deploy/unitdeploy/services/otari.toml.example  ~/.config/unitdeploy/services/otari.toml
```

- `repo` / `unit` / `health_url` / `build` / `units` / `operations` を niwari-host の実際の値に合わせる。
- **まず既存の `gateway.env` を変えずに試す場合**: `niwari.toml` の `env_file` 行と `[[secret]]` ブロック、`[env]` のうち不要なものを削除し、unit は既存の `niwari.service`（`EnvironmentFile=%h/.config/niwari/gateway.env`）のままにする。
- 秘密ストアへ移行する場合は、手順5の import を先に済ませてから `[[secret]]` を有効にする。
- 任意の systemd user unit を管理する場合も同じマニフェスト形式で、`unit`（主 unit）、`units`（追加許可 unit）、`operations`（許可 action）を明示する。`operations` を空にすると直接の start/stop/restart/status は一切拒否される。
- `otari.toml.example` の `health_url` は Otari が 2xx を返すパスに調整してください。`deploy/otari.container` のイメージが `latest` の場合、Podman の `pull` は旧イメージを自動で戻せない点に注意（下記制限）。

### 4. systemd user service 設置

```bash
mkdir -p ~/.config/systemd/user
ln -sf ~/src/niwari/deploy/unitdeploy/unitdeploy.service \
       ~/.config/systemd/user/unitdeploy.service
systemctl --user daemon-reload
systemctl --user enable --now unitdeploy.service
systemctl --user status unitdeploy.service
ls -l "$XDG_RUNTIME_DIR/unitdeploy/unitdeploy.sock"   # 0600
```

起動時に `unitdeploy.toml`・マニフェスト・トークンファイル権限を検証します。エラー時は `journalctl --user -u unitdeploy.service` を確認してください。サービス名確認はホスト CLI から:

```bash
./bin/unitdeploy services --config ~/.config/unitdeploy/unitdeploy.toml
```

### 5. 秘密情報の登録（移行する場合）

値はシェル履歴に残さないようファイルまたは標準入力から渡します。

```bash
# 個別登録（標準入力から。末尾改行は取り除かれます）
printf '%s' "$VALUE" | ./bin/unitdeploy secret set \
  --config ~/.config/unitdeploy/unitdeploy.toml niwari/NIWARI_OTARI_MASTER_KEY

# gateway.env から一括取込み（まず dry-run で変数名だけ確認）
./bin/unitdeploy secret import-env \
  --config ~/.config/unitdeploy/unitdeploy.toml \
  --file ~/.config/niwari/gateway.env --prefix niwari/ --dry-run
./bin/unitdeploy secret import-env \
  --config ~/.config/unitdeploy/unitdeploy.toml \
  --file ~/.config/niwari/gateway.env --prefix niwari/

# メタデータ確認（値は表示されない）
./bin/unitdeploy secret list --config ~/.config/unitdeploy/unitdeploy.toml
```

別の principal に権限を分ける例: `secret set --grant alice=read,bob=update ... <name>`（作成者は `operator` で、permissions を指定すると指定した ACL が設定されます。必要なら `operator` 自身も `--grant operator=read,update,delete` に含めてください）。

### 6. Niwari アダプタ側の連携設定

1. 先に Niwari の変更（`deploy-integration` ブランチ）をレビューして `main` にマージし、`bin/niwari` を再ビルド・Niwari を通常再起動して新機能入りバイナリを稼働させます（本作業では未マージ）。
2. `~/.config/niwari/gateway.env` に追記（値は秘密ではない）:
   ```dotenv
   NIWARI_DEPLOY_SOCKET=/run/user/1000/unitdeploy/unitdeploy.sock
   NIWARI_DEPLOY_TOKEN_FILE=/home/you/.config/unitdeploy/niwari.token
   NIWARI_DEPLOY_CALLER=niwari
   NIWARI_DEPLOY_TIMEOUT=15s
   ```
   既存の `gateway.env` はそのまま残します。`systemctl --user restart niwari.service` で反映します。
3. ログイン後の `/niwari/deploy` が表示され、管理者に直接デプロイ/承認フォーム、メンバーに申請フォームが見えることを確認します。

### 7. 承認フローの例（curl）

```bash
BASE=https://niwari.example.ts.net:8443

# メンバー/エージェント: ログインしてCSRFトークンを取得
curl -fsS -c jar -d 'username=muse&password=…' "$BASE/niwari/login" -o /dev/null
CSRF=$(curl -fsS -b jar "$BASE/niwari/home" | sed -n 's/.*name="csrf-token" content="\([^"]*\)".*/\1/p')

# 申請（JSON）
curl -fsS -b jar -H "X-CSRF-Token: $CSRF" -H 'Content-Type: application/json' \
  -d '{"service":"niwari","branch":"feature/my-change","reason":"fix"}' \
  "$BASE/niwari/deploy/requests"

# 自分の申請とジョブ状態を確認
curl -fsS -b jar "$BASE/niwari/deploy/api/requests"
curl -fsS -b jar "$BASE/niwari/deploy/api/requests/<drq_id>"

# 管理者: ログインし直して承認（フォームまたは JSON、CSRF必須）
curl -fsS -c admin.jar -d 'username=admin&password=…' "$BASE/niwari/login" -o /dev/null
ACSRF=$(curl -fsS -b admin.jar "$BASE/niwari/deploy" | sed -n 's/.*name="csrf" value="\([^"]*\)".*/\1/p' | head -n1)
curl -fsS -b admin.jar -H "X-CSRF-Token: $ACSRF" -X POST \
  "$BASE/niwari/deploy/requests/<drq_id>/approve" -o /dev/null -w '%{http_code}\n'

# 管理者: 直接デプロイ / 状態 / ログ / ロールバック
curl -fsS -b admin.jar -H "X-CSRF-Token: $ACSRF" -H 'Content-Type: application/json' \
  -d '{"service":"niwari","branch":"feature/my-change"}' "$BASE/niwari/deploy"
curl -fsS -b admin.jar "$BASE/niwari/deploy/api/jobs/<job_id>"
curl -fsS -b admin.jar "$BASE/niwari/deploy/api/jobs/<job_id>/logs"
curl -fsS -b admin.jar -H "X-CSRF-Token: $ACSRF" -H 'Content-Type: application/json' \
  -d '{"service":"niwari"}' "$BASE/niwari/deploy/rollback"
```

ホスト CLI から直接操作する場合:

```bash
./bin/unitdeploy deploy --config ~/.config/unitdeploy/unitdeploy.toml \
  --service niwari --branch feature/my-change --actor operator
./bin/unitdeploy unit --config ~/.config/unitdeploy/unitdeploy.toml \
  --service niwari --action status --actor operator
./bin/unitdeploy status --config ~/.config/unitdeploy/unitdeploy.toml <job_id>
./bin/unitdeploy logs   --config ~/.config/unitdeploy/unitdeploy.toml <job_id>
./bin/unitdeploy audit  --config ~/.config/unitdeploy/unitdeploy.toml --limit 50
```

## テスト

テストはすべてホスト上で実行し、実サービス・実システムユニット・実秘密情報には触れません（一時 git リポジトリ、偽 `systemctl`、httptest、偽 Unix socket サーバーを使用）。

- 汎用コア（`internal/deployer` / `internal/deployer/client` / `cmd/unitdeploy`）:
  - マニフェスト検証（unit/units/operations 許可リスト含む）、ブランチ検証、env パース/描画/0600
  - ff マージ成功、非ff拒否とHEAD不変、ビルド失敗時の復元、再起動失敗の自動ロールバック、ヘルスチェック失敗の自動ロールバック
  - 同時デプロイ排他（サービス/リポジトリロック）、HTTPサーバー再起動を跨ぐジョブ継続、ジョブ永続化、手動ロールバックと世代履歴
  - 固定 unit 操作: `restart`/`start`/`stop`/`status`、許可外 unit/action の拒否、`unit.control` なしの拒否、status exit 3 の正常扱い、監査
  - 秘密ストアの暗号化・ACL（read/update/delete）・監査・伏字・注入、ソケット/認証/ケーパビリティ、client Unix プロトコル
- Niwari アダプタ（`internal/deploy` / `internal/server` / `internal/store` / `internal/config`）:
  - デプロイ設定の既定無効/検証、unitdeploy クライアントの Unix プロトコルとトークンファイル権限、`deploy_requests` ライフサイクル
  - member 申請→admin 承認→ジョブ画面/API/ログ/直接デプロイ/ロールバック/却下/CSRF/権限境界/監査、承認失敗時の pending 復帰、無効時404、サンプルマニフェスト読込
- 実行コマンド: `go vet ./...`、`go test ./...`、`go test -race ./...`、`make lint`（golangci-lint）

## 既知の制限

- **単一ホスト・単一UNIXユーザー前提**。リモートエージェントや複数ホストへの配布は未対応。Unix socket の Peer UID 検査＋トークン認証で、同一ユーザー内の呼び出し元をアプリケーションケーパビリティで分けています。
- **Niwari UI の unit 操作**: 汎用コアは `restart`/`start`/`stop`/`status` と許可制を実装済みですが、Niwari アダプタの画面/API は現状 deploy/rollback/承認フローのみで、汎用 unit 操作はホスト CLI / コア API から利用します（Niwari から使う場合はアダプタ拡張と `unit.control` 付与が必要）。
- **ビルドはホストユーザー権限で実行**。サンドボックスなし。マニフェストの `build` がリポジトリ内スクリプトを実行する設計にすると、エージェント編集コードがホスト権限で実行されます。直接ツールチェーンを呼ぶコマンドを推奨。
- **コミット署名・レビュー検証なし**。ff 可能なローカルブランチなら対象。管理人の承認・ブランチ運用がレビュー境界です。
- **秘密ストアの鍵が同一ホストに同居**。`master.key` はファイル（0600）で、HSM/KMS や OS シークレットサービスは使いません。ホストユーザー侵害で全秘密が復号可能。
- **秘密値の露出経路**: `read` ACL を持つホスト CLI は値を表示できます。デプロイ時の `rendered/*.env` は 0600 ですがサービス/ホストユーザーは読めます。秘密削除・更新は自動で既存 rendered ファイルを書き換えません（次回デプロイ時）。秘密の履歴・バージョン管理・自動ローテーションなし。
- **秘密ログの伏字は現在の SecretStore 値に対する行単位置換**。任意の未知の秘密や、ローテーション中の旧値、ビルド/サービスが出力するその他の機密は守れません。
- **ロールバックは git の前成功世代のみ**。世代履歴は最大10。ビルド成果物・外部イメージ・DBマイグレーション・注入済み秘密の旧値は戻せません。Otari の `latest` イメージは `podman pull` で旧ダイジェストへ戻らないため、必要ならタグ/ダイジェスト固定を。
- **Niwari 自身の再起動と unitdeploy 再起動の違い**: Niwari の再起動はジョブに影響しませんが、unitdeploy 自体が実行中に再起動するとジョブは `interrupted` になります（自動再開・ロールバックはしません）。
- **ジョブログは容量上限なし**、監査ログはローテーション・署名なし。
- **承認UIはポーリング/再読み込み**。自動更新・通知（メール等）はありません。
- **Niwari 側の変更は未マージ**（worktree/branch）。既存 `gateway.env` の完全移行は、`otari-model-sync.py` の書換先変更が別途必要です。`services.toml` のコンテナ環境や Otari のボリューム内秘密は unitdeploy の秘密ストア管理外です。
- **Tailscale ACL は未変更**。エージェントを Niwari 経由に限定する ACL 設定はユーザー側の後続作業です。
