package server

import (
	"fmt"
	"net/http"
	"net/url"
	"strconv"
	"strings"
)

// languageCookieName stores the language chosen from the UI. It is separate
// from the session so the login and setup pages can be localized too.
const languageCookieName = "niwari_lang"

const defaultLanguage = "ja"

// translations holds every string the gateway renders itself. Keys that are
// missing fall back to Japanese, which keeps newly added strings usable
// before the English catalog is filled in.
var translations = map[string]map[string]string{
	"ja": {
		// Shared layout
		"base.language":    "言語",
		"base.nav.label":   "メインナビゲーション",
		"base.nav.home":    "サービス",
		"base.nav.files":   "ファイル",
		"base.nav.deploy":  "デプロイ",
		"base.nav.admin":   "管理画面",
		"base.nav.logout":  "ログアウト",
		"base.viewas":      "管理者として %s のコンテナを表示中です。",
		"base.viewas.exit": "終了",
		"base.lang.ja":     "日本語",
		"base.lang.en":     "English",
		"admin.nav.label":  "管理ナビゲーション",
		"admin.nav.users":  "ユーザー",
		"admin.nav.roles":  "ロール",
		"admin.nav.audit":  "監査ログ",

		// Login
		"login.title":               "ログイン - Niwari",
		"login.heading":             "ログイン",
		"login.username":            "ユーザー名",
		"login.password":            "パスワード",
		"login.submit":              "ログイン",
		"login.note_before":         "アカウントは管理者が作成します。初期設定URLをお持ちの場合は ",
		"login.note_link":           "こちら",
		"login.note_after":          " からパスワードを設定してください。",
		"login.setup_link":          "パスワードを設定",
		"login.or":                  "または",
		"login.passkey":             "パスキーでログイン",
		"login.passkey.working":     "パスキーを確認しています…",
		"login.passkey.unsupported": "このブラウザはパスキーに対応していません。",

		// Password setup
		"setup.title":          "パスワード設定 - Niwari",
		"setup.heading":        "パスワード設定",
		"setup.intro":          "%s のパスワードを設定してください。このリンクは一度だけ使えます。",
		"setup.new_password":   "新しいパスワード",
		"setup.confirm":        "確認",
		"setup.submit":         "パスワードを設定",
		"setup.error.password": "パスワードが要件を満たしていません",

		// Home
		"home.title":                    "Home - Niwari",
		"home.budget.heading":           "今月のLLM使用状況",
		"home.budget.used":              "使用料",
		"home.budget.limit":             "上限",
		"home.budget.remaining":         "残り",
		"home.budget.reset":             "（%sにリセット）",
		"home.heading":                  "サービスを選択",
		"home.intro":                    "各サービスはあなた専用のコンテナとVolumeを使用します。初回起動には時間がかかる場合があります。",
		"home.default":                  "既定",
		"home.open":                     "%sを開く",
		"home.empty":                    "利用できるサービスがありません。管理者に確認してください。",
		"home.transfer.heading":         "ファイル転送",
		"home.transfer.open":            "ファイル転送を開く",
		"home.passkey.heading":          "パスキー",
		"home.passkey.intro":            "パスワードに加えて、生体認証やデバイスのロック解除でログインできます。",
		"home.passkey.empty":            "登録済みのパスキーはありません。",
		"home.passkey.add":              "パスキーを追加",
		"home.passkey.name":             "表示名",
		"home.passkey.name_placeholder": "例: ノートPCの指紋",
		"home.passkey.password":         "現在のパスワード",
		"home.passkey.password_note":    "本人確認のため、現在のパスワードを入力してください。",
		"home.passkey.created":          "作成日",
		"home.passkey.last_used":        "最終使用",
		"home.passkey.never":            "未使用",
		"home.passkey.delete":           "削除",
		"home.passkey.delete_confirm":   "このパスキーを削除します。パスキーでログインできなくなります。よろしいですか？",
		"home.passkey.working":          "処理中…",
		"home.passkey.unsupported":      "このブラウザはパスキーに対応していません。",
		"home.passkey.registered":       "パスキーを登録しました",
		"home.passkey.deleted":          "パスキーを削除しました",

		// Transfer page
		"transfer.title":          "ファイル転送 - Niwari",
		"transfer.heading":        "ファイル転送",
		"transfer.refresh":        "再読み込み",
		"transfer.upload":         "アップロード",
		"transfer.loading":        "読み込み中…",
		"transfer.empty":          "ファイルはありません",
		"transfer.col.name":       "名前",
		"transfer.col.size":       "サイズ",
		"transfer.col.modified":   "更新日時",
		"transfer.download":       "ダウンロード",
		"transfer.download_named": "%sをダウンロード",
		"transfer.delete":         "削除",
		"transfer.delete_named":   "%sを削除",
		"transfer.delete.heading": "ファイルを削除",
		"transfer.delete.confirm": "「%s」を削除します。よろしいですか？",
		"transfer.delete.cancel":  "キャンセル",
		"transfer.delete.submit":  "削除",
		"transfer.uploading":      "アップロード中: %s",
		"transfer.uploaded":       "アップロードしました: %s",
		"transfer.uploaded_many":  "%d件をアップロードしました",
		"transfer.deleted":        "削除しました: %s",
		"transfer.failed":         "操作に失敗しました",

		// Error page
		"error.title":   "エラー - Niwari",
		"error.heading": "エラー",
		"error.home":    "ホームへ",

		// Roles and states
		"role.admin":          "Admin",
		"role.member":         "Member",
		"status.active":       "有効",
		"status.invited":      "招待",
		"status.disabled":     "無効",
		"status.running":      "稼働中",
		"status.stopped":      "停止中",
		"status.failed":       "失敗",
		"status.provisioning": "準備中",
		"status.missing":      "未作成",
		"status.ready":        "準備完了",

		// Permissions
		"perm.group.deploy":      "デプロイ",
		"perm.group.logs":        "ログ",
		"perm.group.transfer":    "ファイル転送",
		"perm.group.shell":       "シェル",
		"perm.group.instance":    "インスタンス",
		"perm.group.user":        "ユーザー",
		"perm.group.role":        "ロール",
		"perm.group.secret":      "秘密情報",
		"perm.group.service":     "サービス",
		"perm.deploy.request":    "デプロイ申請",
		"perm.deploy.approve":    "デプロイ承認",
		"perm.deploy.execute":    "直接デプロイ",
		"perm.deploy.rollback":   "ロールバック",
		"perm.logs.view":         "ログ閲覧",
		"perm.transfer.list":     "ファイル一覧",
		"perm.transfer.upload":   "アップロード",
		"perm.transfer.download": "ダウンロード",
		"perm.transfer.delete":   "ファイル削除",
		"perm.shell.exec":        "シェル実行",
		"perm.instance.start":    "インスタンス起動",
		"perm.instance.stop":     "インスタンス停止",
		"perm.instance.delete":   "インスタンス削除",
		"perm.instance.access":   "代理アクセス",
		"perm.user.read":         "ユーザー閲覧",
		"perm.user.manage":       "ユーザー管理",
		"perm.role.manage":       "ロール管理",
		"perm.secret.read":       "秘密情報の参照",
		"perm.secret.update":     "秘密情報の更新",
		"perm.secret.delete":     "秘密情報の削除",
		"perm.service.open":      "サービス利用",
		"perm.inherit":           "継承",
		"perm.allow":             "許可",
		"perm.deny":              "拒否",
		"perm.granted":           "有効",
		"perm.not_granted":       "無効",
		"perm.roles_grant":       "ロールで許可",

		// Roles
		"roles.title":                 "ロール - Niwari",
		"roles.heading":               "ロール",
		"roles.sub":                   "ロールは操作単位のパーミッションの集合です。ユーザーは既定ロールに加えて複数のロールを持ち、個別の許可・拒否で上書きできます。",
		"roles.back":                  "← ロール一覧",
		"roles.back_admin":            "← 管理画面",
		"roles.reload":                "再読み込み",
		"roles.kind.builtin":          "既定",
		"roles.kind.custom":           "カスタム",
		"roles.immutable":             "変更不可",
		"roles.builtin.admin.heading": "組み込み管理者ロール",
		"roles.builtin.admin.body":    "管理者ロールは常に全パーミッションを持ちます。新しいパーミッションも自動で含まれるため、誤って管理権限を失うことはありません。",
		"roles.detail.heading":        "ロール",
		"roles.col.name":              "名前",
		"roles.col.kind":              "種別",
		"roles.col.description":       "説明",
		"roles.col.permissions":       "パーミッション",
		"roles.col.members":           "メンバー",
		"roles.permissions.heading":   "パーミッション",
		"roles.permission_count":      "パーミッション %d",
		"roles.member_count":          "メンバー %d",
		"roles.members.heading":       "このロールを持つユーザー",
		"roles.members.empty":         "割り当てられたユーザーはいません",
		"roles.delete.heading":        "ロールを削除",
		"roles.delete.confirm":        "このロールを削除すると、割り当てられた全ユーザーから外れます。よろしいですか？",
		"roles.delete.action":         "ロールを削除",
		"roles.list.heading":          "ロール一覧",
		"roles.count":                 "全 %d 件",
		"roles.open":                  "開く",
		"roles.open_named":            "%sを開く",
		"roles.empty":                 "ロールはありません",
		"roles.create.heading":        "ロールを作成",
		"roles.create.submit":         "作成",
		"roles.save":                  "保存",

		// Admin page
		"admin.title":                    "管理画面 - Niwari",
		"admin.heading":                  "管理画面",
		"admin.sub":                      "ユーザー一覧から全体を俯瞰し、「詳細」で各ユーザーのインスタンス・使用状況・操作を確認します。",
		"admin.reload":                   "再読み込み",
		"admin.summary":                  "ユーザー %d · 稼働中 %d · 停止 %d",
		"admin.create.heading":           "ユーザー作成",
		"admin.create.sub":               "初期設定URLを発行して、本人にパスワードを設定してもらいます。",
		"admin.create.username":          "ユーザー名",
		"admin.create.role":              "権限",
		"admin.create.submit":            "作成",
		"admin.setup.heading":            "初期設定URL",
		"admin.setup.sub":                "このURLはパスワード同等です。コピーして本人に渡してください。再表示はできません。",
		"admin.setup.once":               "1回限り",
		"admin.setup.copy":               "コピー",
		"admin.users.heading":            "ユーザー",
		"admin.users.sub":                "全アカウントの状態、インスタンス、LLM使用料をひとつの行にまとめています。",
		"admin.users.count":              "全 %d 件",
		"admin.users.detail":             "詳細",
		"admin.users.detail_named":       "%s の詳細",
		"admin.col.username":             "ユーザー名",
		"admin.col.role":                 "権限",
		"admin.col.status":               "状態",
		"admin.col.last_login":           "最終ログイン",
		"admin.col.actions":              "操作",
		"admin.action.setup":             "設定URL",
		"admin.action.enable":            "有効化",
		"admin.action.disable":           "無効化",
		"admin.users.delete_heading":     "ユーザーを削除",
		"admin.users.delete_confirm":     "「%s」のアカウントを完全に削除します。インスタンス、Volume、LLMキー、パスキー、セッションも削除され、元に戻せません。",
		"admin.users.delete_type":        "確認のため、削除するユーザー名を入力してください",
		"admin.users.delete_cancel":      "キャンセル",
		"admin.users.delete_submit":      "アカウントを削除",
		"admin.users.empty":              "ユーザーはいません",
		"admin.usage.col.instances":      "インスタンス",
		"admin.usage.col.last_activity":  "最終アクセス",
		"admin.usage.col.llm":            "LLM使用状況",
		"admin.usage.used":               "使用料",
		"admin.usage.limit":              "上限",
		"admin.usage.remaining":          "残り",
		"admin.usage.resets":             "%s にリセット",
		"admin.usage.not_provisioned":    "キー未発行",
		"admin.usage.key_inactive":       "キー停止中",
		"admin.usage.not_enforced":       "予算情報なし",
		"admin.usage.unavailable":        "取得できません",
		"admin.usage.key":                "キー",
		"admin.usage.configured_limit":   "設定上限 $%.2f (%s)",
		"admin.usage.note":               "Otariはキーごとのトークン消費数を公開していません。使用料と予算はOtariから取得できた場合のみ表示し、取得できない場合は「取得できません」と表示します。",
		"admin.col.service":              "サービス",
		"admin.col.last_access":          "最終アクセス",
		"admin.action.open":              "開く",
		"admin.action.start":             "起動",
		"admin.action.stop":              "停止",
		"admin.action.delete":            "削除",
		"admin.instances.delete_confirm": "Volumeも削除されます。よろしいですか？",
		"admin.audit.heading":            "監査ログ",
		"admin.audit.sub":                "管理操作の履歴を新しい順に表示します。",
		"admin.audit.count":              "直近 %d 件",
		"admin.col.time":                 "日時",
		"admin.col.actor":                "実行者",
		"admin.col.action":               "操作",
		"admin.col.target":               "対象",
		"admin.audit.empty":              "ログはありません",

		// Admin user detail page
		"admin.user.title":             "ユーザー詳細 - Niwari",
		"admin.user.back":              "← ユーザー一覧",
		"admin.user.account.heading":   "アカウント",
		"admin.user.account.sub":       "状態、最終ログイン、LLM予算を確認できます。",
		"admin.user.instances.heading": "インスタンス",
		"admin.user.instances.sub":     "このユーザーのコンテナを起動・停止・閲覧できます。",
		"admin.user.instances.empty":   "インスタンスはまだありません",
		"admin.user.actions.heading":   "操作",
		"admin.user.actions.sub":       "このアカウントに対する管理操作を行います。",
		"admin.user.audit.heading":     "このユーザーの監査ログ",
		"admin.user.audit.sub":         "このアカウントに関わる操作を新しい順に表示します。",

		"admin.roles.heading":                   "ロール",
		"admin.roles.sub":                       "既定ロールとカスタムロールのパーミッションを管理します。",
		"admin.roles.open":                      "ロール管理",
		"admin.user.permissions.heading":        "パーミッション",
		"admin.user.permissions.sub":            "既定ロール、追加ロール、ユーザー個別の許可・拒否を一か所で設定します。",
		"admin.user.permissions.effective":      "有効 %d",
		"admin.user.permissions.default_role":   "既定ロール",
		"admin.user.permissions.extra_roles":    "追加ロール",
		"admin.user.permissions.no_roles":       "追加ロールはまだありません",
		"admin.user.permissions.matrix.heading": "ユーザー個別の上書き",
		"admin.user.permissions.col.permission": "パーミッション",
		"admin.user.permissions.col.roles":      "ロール",
		"admin.user.permissions.col.override":   "上書き",
		"admin.user.permissions.col.effective":  "結果",
		"admin.user.permissions.save":           "パーミッションを保存",

		// Audit action labels
		"audit.action.role_create":               "ロール作成",
		"audit.action.role_update":               "ロール更新",
		"audit.action.role_delete":               "ロール削除",
		"audit.action.user_permissions_update":   "パーミッション変更",
		"audit.action.user_create":               "ユーザー作成",
		"audit.action.user_setup_url":            "設定URL発行",
		"audit.action.user_disable":              "ユーザー無効化",
		"audit.action.user_enable":               "ユーザー有効化",
		"audit.action.user_delete":               "ユーザー削除",
		"audit.action.instance_start":            "インスタンス起動",
		"audit.action.instance_stop":             "インスタンス停止",
		"audit.action.instance_delete":           "インスタンス削除",
		"audit.action.admin_instance_access":     "代理アクセス開始",
		"audit.action.admin_instance_access_end": "代理アクセス終了",
		"audit.action.csrf_reject":               "CSRF拒否",
		"audit.action.login":                     "ログイン",
		"audit.action.logout":                    "ログアウト",
		"audit.action.password_setup":            "パスワード設定",
		"audit.action.root_switch":               "既定サービス変更",
		"audit.action.passkey_registered":        "パスキー登録",
		"audit.action.passkey_deleted":           "パスキー削除",
		"audit.action.passkey_login":             "パスキーログイン",
		"audit.action.shell_exec":                "シェル実行",
		"audit.action.transfer_upload":           "転送アップロード",
		"audit.action.transfer_download":         "転送ダウンロード",
		"audit.action.transfer_list":             "転送ファイル一覧",
		"audit.action.transfer_delete":           "転送ファイル削除",

		// Admin operation messages
		"admin.error.invalid_username":   "ユーザー名は3〜32文字の英数字・ピリオド・アンダースコア・ハイフンで入力してください",
		"admin.error.invalid_role":       "権限が無効です",
		"admin.error.create_user_id":     "ユーザーIDを作成できませんでした",
		"admin.error.username_exists":    "そのユーザー名は既に存在します",
		"admin.error.create_user":        "ユーザーを作成できませんでした",
		"admin.error.create_setup_url":   "設定URLを作成できませんでした",
		"admin.flash.user_created":       "ユーザーを作成しました",
		"admin.error.user_not_found":     "ユーザーが見つかりません",
		"admin.error.disabled_setup":     "無効なユーザーには設定URLを発行できません。先に有効化してください",
		"admin.flash.setup_reissued":     "設定URLを再発行しました",
		"admin.error.self_disable":       "自分自身を無効化することはできません",
		"admin.error.disable_user":       "ユーザーを無効化できませんでした",
		"admin.flash.user_disabled":      "ユーザーを無効化しました",
		"admin.flash.user_enabled":       "ユーザーを有効化しました",
		"admin.flash.user_invited":       "ユーザーをinvited状態に戻しました。初期設定URLを発行してください",
		"admin.error.enable_user":        "ユーザーを有効化できませんでした",
		"admin.error.self_delete":        "自分自身のアカウントは削除できません",
		"admin.error.last_admin":         "最後の管理者アカウントは削除できません。別の管理者を作成してください",
		"admin.error.delete_user":        "ユーザーを削除できませんでした: %v",
		"admin.flash.user_deleted":       "ユーザーを削除しました",
		"admin.error.start_failed":       "起動に失敗しました: %v",
		"admin.flash.instance_started":   "インスタンスを起動しました",
		"admin.error.stop_failed":        "停止に失敗しました: %v",
		"admin.flash.instance_stopped":   "インスタンスを停止しました",
		"admin.error.delete_failed":      "削除に失敗しました: %v",
		"admin.flash.instance_deleted":   "インスタンスとVolumeを削除しました",
		"admin.error.instance_not_found": "インスタンスが見つかりません",
		"admin.error.inactive_target":    "無効なユーザーのコンテナにはアクセスできません",
		"admin.error.service_not_found":  "サービスが見つかりません",
		"admin.error.access_start":       "コンテナへのアクセスを開始できませんでした",
		"admin.error.access_end":         "コンテナへのアクセスを終了できませんでした",

		"admin.error.invalid_role_name":        "ロール名は2〜32文字の英小文字・数字・ハイフン・アンダースコアで、英小文字で始めてください",
		"admin.error.invalid_role_description": "説明は200文字以内の1行で入力してください",
		"admin.error.invalid_permission":       "パーミッションが無効です",
		"admin.error.create_role":              "ロールを作成できませんでした",
		"admin.error.role_exists":              "そのロール名は既に存在します",
		"admin.error.role_not_found":           "ロールが見つかりません",
		"admin.error.role_immutable":           "組み込み管理者ロールは変更できません",
		"admin.error.update_role":              "ロールを更新できませんでした",
		"admin.error.delete_role":              "ロールを削除できませんでした",
		"admin.error.role_builtin_delete":      "既定ロールは削除できません",
		"admin.error.permission_update":        "パーミッションを更新できませんでした",
		"admin.error.last_manager":             "最後のロール管理者を外すことはできません。別の管理者に role.manage を付与してください",
		"admin.error.self_lockout":             "自分自身のロール管理権限を外すことはできません",
		"admin.flash.role_created":             "ロールを作成しました",
		"admin.flash.role_updated":             "ロールを更新しました",
		"admin.flash.role_deleted":             "ロールを削除しました",
		"admin.flash.permissions_updated":      "パーミッションを更新しました",

		// Gateway errors
		"error.invalid_request":             "不正なリクエストです",
		"error.too_many_attempts":           "試行回数が多すぎます。しばらく待ってください。",
		"error.invalid_credentials":         "ユーザー名またはパスワードが違います",
		"error.session_create":              "セッションを作成できませんでした",
		"error.setup_token_missing":         "設定トークンがありません",
		"error.setup_invalid":               "設定URLが無効または期限切れです",
		"error.password_mismatch":           "パスワードが一致しません",
		"error.admin_required":              "管理者権限が必要です",
		"error.permission_denied":           "この操作に必要なパーミッションがありません",
		"error.csrf_invalid":                "CSRFトークンが無効です",
		"error.default_root":                "既定サービスを変更できませんでした",
		"error.service_start":               "%sを起動できませんでした。管理者にお問い合わせください。",
		"error.service_forbidden":           "%sにアクセスする権限がありません。",
		"error.passkey_generic":             "パスキーの処理に失敗しました。もう一度お試しください。",
		"error.passkey_ceremony":            "パスキーの手続きが無効または期限切れです。もう一度お試しください。",
		"error.passkey_login":               "パスキーでログインできませんでした",
		"error.passkey_exists":              "このパスキーは既に登録されています",
		"error.passkey_not_found":           "パスキーが見つかりません",
		"error.shell_command_required":      "コマンドを指定してください",
		"error.shell_instance_required":     "対象のインスタンスを指定してください",
		"error.shell_instance_not_found":    "インスタンスが見つかりません",
		"error.shell_timeout":               "コマンドがタイムアウトしました",
		"error.shell_failed":                "コマンドを実行できませんでした",
		"error.transfer_name_invalid":       "転送ファイル名が無効です",
		"error.transfer_too_large":          "ファイルサイズの上限（100MB）を超えています",
		"error.transfer_instance_required":  "対象のインスタンスを指定してください",
		"error.transfer_instance_not_found": "インスタンスが見つかりません",
		"error.transfer_not_found":          "ファイルが見つかりません",
		"error.transfer_failed":             "転送操作を実行できませんでした",

		// Deployment page
		"deploy.title":                               "デプロイ - Niwari",
		"deploy.heading":                             "デプロイ",
		"deploy.sub":                                 "ホスト側のデプロイエージェントに、ブランチのfast-forwardマージ・ビルド・再起動・ヘルスチェックを依頼します。",
		"deploy.reload":                              "再読み込み",
		"deploy.col.service":                         "サービス",
		"deploy.col.branch":                          "ブランチ",
		"deploy.col.operation":                       "操作",
		"deploy.col.actor":                           "実行者",
		"deploy.col.step":                            "ステップ",
		"deploy.col.created":                         "作成日時",
		"deploy.col.finished":                        "終了日時",
		"deploy.col.requester":                       "申請者",
		"deploy.col.status":                          "状態",
		"deploy.col.job":                             "ジョブ",
		"deploy.col.actions":                         "操作",
		"deploy.start":                               "デプロイ開始",
		"deploy.rollback":                            "前世代へロールバック",
		"deploy.rollback.heading":                    "ロールバック",
		"deploy.rollback.confirm":                    "前世代へロールバックします。よろしいですか？",
		"deploy.approve":                             "承認",
		"deploy.reject":                              "却下",
		"deploy.admin.heading":                       "管理者: 直接デプロイ",
		"deploy.admin.sub":                           "管理者だけが実行できます。対象サービスとソースブランチを指定すると、マニフェストの対象ブランチへfast-forwardマージします。",
		"deploy.request.heading":                     "デプロイ申請",
		"deploy.request.sub":                         "エージェントやメンバーはここから申請し、管理者の承認後に実行されます。",
		"deploy.request.reason":                      "理由（任意）",
		"deploy.request.submit":                      "申請する",
		"deploy.requests.heading":                    "デプロイ申請一覧",
		"deploy.requests.sub":                        "申請と承認状態を表示します。",
		"deploy.requests.count":                      "全 %d 件",
		"deploy.requests.empty":                      "デプロイ申請はありません。",
		"deploy.jobs.heading":                        "最近のジョブ",
		"deploy.jobs.sub":                            "ジョブはホスト側で非同期に実行され、Niwariの再起動後も結果を保持します。",
		"deploy.jobs.empty":                          "ジョブはありません。",
		"deploy.job.heading":                         "ジョブ詳細",
		"deploy.job.commit_before":                   "変更前コミット",
		"deploy.job.commit_after":                    "変更後コミット",
		"deploy.job.rollback_commit":                 "ロールバック先コミット",
		"deploy.job.error":                           "エラー",
		"deploy.job.logs":                            "ログ",
		"deploy.job.back":                            "デプロイ画面へ戻る",
		"deploy.flash.deploy_started":                "デプロイを開始しました",
		"deploy.flash.request_created":               "デプロイを申請しました",
		"deploy.flash.request_approved":              "申請を承認し、デプロイを開始しました",
		"deploy.flash.request_rejected":              "申請を却下しました",
		"deploy.flash.rollback_started":              "ロールバックを開始しました",
		"deploy.error.unavailable":                   "デプロイエージェントに接続できません",
		"deploy.error.invalid_input":                 "サービス名またはブランチ名が無効です",
		"deploy.error.invalid_reason":                "理由は500文字以内の1行で入力してください",
		"deploy.error.start_failed":                  "デプロイを開始できませんでした",
		"deploy.error.rollback_failed":               "ロールバックを開始できませんでした",
		"deploy.error.request_failed":                "デプロイ申請を処理できませんでした",
		"deploy.error.request_not_found":             "デプロイ申請が見つかりません",
		"deploy.error.request_not_pending":           "このデプロイ申請は承認待ちではありません",
		"deploy.error.approve_failed":                "申請を承認できませんでした",
		"deploy.error.reject_failed":                 "申請を却下できませんでした",
		"audit.action.deploy_start":                  "デプロイ開始",
		"audit.action.deploy_start_failed":           "デプロイ開始失敗",
		"audit.action.deploy_rollback":               "ロールバック開始",
		"audit.action.deploy_rollback_failed":        "ロールバック開始失敗",
		"audit.action.deploy_request_create":         "デプロイ申請",
		"audit.action.deploy_request_approve":        "デプロイ申請承認",
		"audit.action.deploy_request_approve_failed": "デプロイ申請承認失敗",
		"audit.action.deploy_request_reject":         "デプロイ申請却下",

		// Injected control panel
		"panel.home":        "サービス選択",
		"panel.admin":       "管理画面",
		"panel.logout":      "ログアウト",
		"panel.exit_viewas": "%s を終了",
	},
	"en": {
		// Shared layout
		"base.language":    "Language",
		"base.nav.label":   "Main navigation",
		"base.nav.home":    "Services",
		"base.nav.files":   "Files",
		"base.nav.deploy":  "Deploy",
		"base.nav.admin":   "Admin",
		"base.nav.logout":  "Log out",
		"base.viewas":      "Viewing %s's container as an administrator.",
		"base.viewas.exit": "Exit",
		"base.lang.ja":     "日本語",
		"base.lang.en":     "English",
		"admin.nav.label":  "Admin navigation",
		"admin.nav.users":  "Users",
		"admin.nav.roles":  "Roles",
		"admin.nav.audit":  "Audit log",

		// Login
		"login.title":               "Log in - Niwari",
		"login.heading":             "Log in",
		"login.username":            "Username",
		"login.password":            "Password",
		"login.submit":              "Log in",
		"login.note_before":         "Accounts are created by an administrator. If you have a setup URL, ",
		"login.note_link":           "set your password here",
		"login.note_after":          ".",
		"login.setup_link":          "Set up password",
		"login.or":                  "or",
		"login.passkey":             "Log in with a passkey",
		"login.passkey.working":     "Waiting for your passkey…",
		"login.passkey.unsupported": "This browser does not support passkeys.",

		// Password setup
		"setup.title":          "Set password - Niwari",
		"setup.heading":        "Set password",
		"setup.intro":          "Set a password for %s. This link can be used only once.",
		"setup.new_password":   "New password",
		"setup.confirm":        "Confirm",
		"setup.submit":         "Set password",
		"setup.error.password": "The password does not meet the requirements",

		// Home
		"home.title":                    "Home - Niwari",
		"home.budget.heading":           "LLM usage this month",
		"home.budget.used":              "Used",
		"home.budget.limit":             "Limit",
		"home.budget.remaining":         "Remaining",
		"home.budget.reset":             " (resets at %s)",
		"home.heading":                  "Choose a service",
		"home.intro":                    "Each service uses a container and volume dedicated to you. The first launch may take a while.",
		"home.default":                  "Default",
		"home.open":                     "Open %s",
		"home.empty":                    "No services are available. Contact an administrator.",
		"home.transfer.heading":         "File transfer",
		"home.transfer.open":            "Open file transfer",
		"home.passkey.heading":          "Passkeys",
		"home.passkey.intro":            "Log in with biometrics or your device unlock as an alternative to a password.",
		"home.passkey.empty":            "No passkeys are registered.",
		"home.passkey.add":              "Add a passkey",
		"home.passkey.name":             "Display name",
		"home.passkey.name_placeholder": "e.g. Fingerprint on my laptop",
		"home.passkey.password":         "Current password",
		"home.passkey.password_note":    "Enter your current password to confirm it is you.",
		"home.passkey.created":          "Created",
		"home.passkey.last_used":        "Last used",
		"home.passkey.never":            "Never",
		"home.passkey.delete":           "Delete",
		"home.passkey.delete_confirm":   "Delete this passkey? You will no longer be able to sign in with it.",
		"home.passkey.working":          "Working…",
		"home.passkey.unsupported":      "This browser does not support passkeys.",
		"home.passkey.registered":       "Passkey registered",
		"home.passkey.deleted":          "Passkey deleted",

		// Transfer page
		"transfer.title":          "File transfer - Niwari",
		"transfer.heading":        "File transfer",
		"transfer.refresh":        "Reload",
		"transfer.upload":         "Upload",
		"transfer.loading":        "Loading…",
		"transfer.empty":          "No files.",
		"transfer.col.name":       "Name",
		"transfer.col.size":       "Size",
		"transfer.col.modified":   "Modified",
		"transfer.download":       "Download",
		"transfer.download_named": "Download %s",
		"transfer.delete":         "Delete",
		"transfer.delete_named":   "Delete %s",
		"transfer.delete.heading": "Delete file",
		"transfer.delete.confirm": "Delete '%s'?",
		"transfer.delete.cancel":  "Cancel",
		"transfer.delete.submit":  "Delete",
		"transfer.uploading":      "Uploading: %s",
		"transfer.uploaded":       "Uploaded: %s",
		"transfer.uploaded_many":  "Uploaded %d files.",
		"transfer.deleted":        "Deleted: %s",
		"transfer.failed":         "The operation failed.",

		// Error page
		"error.title":   "Error - Niwari",
		"error.heading": "Error",
		"error.home":    "Back to home",

		// Roles and states
		"role.admin":          "Admin",
		"role.member":         "Member",
		"status.active":       "Active",
		"status.invited":      "Invited",
		"status.disabled":     "Disabled",
		"status.running":      "Running",
		"status.stopped":      "Stopped",
		"status.failed":       "Failed",
		"status.provisioning": "Provisioning",
		"status.missing":      "Not created",
		"status.ready":        "Ready",

		// Permissions
		"perm.group.deploy":      "Deploy",
		"perm.group.logs":        "Logs",
		"perm.group.transfer":    "File transfer",
		"perm.group.shell":       "Shell",
		"perm.group.instance":    "Instances",
		"perm.group.user":        "Users",
		"perm.group.role":        "Roles",
		"perm.group.secret":      "Secrets",
		"perm.group.service":     "Services",
		"perm.deploy.request":    "Request deploy",
		"perm.deploy.approve":    "Approve deploy",
		"perm.deploy.execute":    "Deploy directly",
		"perm.deploy.rollback":   "Roll back",
		"perm.logs.view":         "View logs",
		"perm.transfer.list":     "List files",
		"perm.transfer.upload":   "Upload files",
		"perm.transfer.download": "Download files",
		"perm.transfer.delete":   "Delete files",
		"perm.shell.exec":        "Run shell commands",
		"perm.instance.start":    "Start instances",
		"perm.instance.stop":     "Stop instances",
		"perm.instance.delete":   "Delete instances",
		"perm.instance.access":   "View as another user",
		"perm.user.read":         "View users",
		"perm.user.manage":       "Manage users",
		"perm.role.manage":       "Manage roles",
		"perm.secret.read":       "Read secrets",
		"perm.secret.update":     "Update secrets",
		"perm.secret.delete":     "Delete secrets",
		"perm.service.open":      "Use services",
		"perm.inherit":           "Inherit",
		"perm.allow":             "Allow",
		"perm.deny":              "Deny",
		"perm.granted":           "Allowed",
		"perm.not_granted":       "Denied",
		"perm.roles_grant":       "Granted by role",

		// Roles
		"roles.title":                 "Roles - Niwari",
		"roles.heading":               "Roles",
		"roles.sub":                   "A role is a set of operation-level permissions. Users hold their default role plus any number of additional roles, with per-user allows and denies on top.",
		"roles.back":                  "← Roles",
		"roles.back_admin":            "← Admin",
		"roles.reload":                "Reload",
		"roles.kind.builtin":          "Built-in",
		"roles.kind.custom":           "Custom",
		"roles.immutable":             "Read-only",
		"roles.builtin.admin.heading": "Built-in administrator role",
		"roles.builtin.admin.body":    "The administrator role always holds every permission. Permissions added in the future are included automatically, so administrative access cannot be lost by accident.",
		"roles.detail.heading":        "Role",
		"roles.col.name":              "Name",
		"roles.col.kind":              "Kind",
		"roles.col.description":       "Description",
		"roles.col.permissions":       "Permissions",
		"roles.col.members":           "Members",
		"roles.permissions.heading":   "Permissions",
		"roles.permission_count":      "Permissions %d",
		"roles.member_count":          "Members %d",
		"roles.members.heading":       "Users with this role",
		"roles.members.empty":         "No users are assigned.",
		"roles.delete.heading":        "Delete role",
		"roles.delete.confirm":        "Deleting this role removes it from every assigned user. Continue?",
		"roles.delete.action":         "Delete role",
		"roles.list.heading":          "Roles",
		"roles.count":                 "%d total",
		"roles.open":                  "Open",
		"roles.open_named":            "Open %s",
		"roles.empty":                 "No roles.",
		"roles.create.heading":        "Create role",
		"roles.create.submit":         "Create",
		"roles.save":                  "Save",

		// Admin page
		"admin.title":                    "Admin - Niwari",
		"admin.heading":                  "Admin",
		"admin.sub":                      "Scan the account list for an overview; Details opens each user's instances, usage, and actions.",
		"admin.reload":                   "Reload",
		"admin.summary":                  "Users %d · Running %d · Stopped %d",
		"admin.create.heading":           "Create user",
		"admin.create.sub":               "Issue a setup URL so the user can set their own password.",
		"admin.create.username":          "Username",
		"admin.create.role":              "Role",
		"admin.create.submit":            "Create",
		"admin.setup.heading":            "Setup URL",
		"admin.setup.sub":                "This URL is equivalent to a password. Copy it and give it to the user; it cannot be shown again.",
		"admin.setup.once":               "One-time",
		"admin.setup.copy":               "Copy",
		"admin.users.heading":            "Users",
		"admin.users.sub":                "Each row folds the account's status, instances, and LLM spend into one line.",
		"admin.users.count":              "%d total",
		"admin.users.detail":             "Details",
		"admin.users.detail_named":       "Details for %s",
		"admin.col.username":             "Username",
		"admin.col.role":                 "Role",
		"admin.col.status":               "Status",
		"admin.col.last_login":           "Last login",
		"admin.col.actions":              "Actions",
		"admin.action.setup":             "Setup URL",
		"admin.action.enable":            "Enable",
		"admin.action.disable":           "Disable",
		"admin.users.delete_heading":     "Delete user",
		"admin.users.delete_confirm":     "Permanently delete the account '%s'. Its instance, volume, LLM key, passkeys, and sessions will also be deleted. This cannot be undone.",
		"admin.users.delete_type":        "Type the username to confirm",
		"admin.users.delete_cancel":      "Cancel",
		"admin.users.delete_submit":      "Delete account",
		"admin.users.empty":              "No users.",
		"admin.usage.col.instances":      "Instances",
		"admin.usage.col.last_activity":  "Last activity",
		"admin.usage.col.llm":            "LLM usage",
		"admin.usage.used":               "Used",
		"admin.usage.limit":              "Limit",
		"admin.usage.remaining":          "Remaining",
		"admin.usage.resets":             "Resets %s",
		"admin.usage.not_provisioned":    "Key not issued",
		"admin.usage.key_inactive":       "Key inactive",
		"admin.usage.not_enforced":       "No budget reported",
		"admin.usage.unavailable":        "Unavailable",
		"admin.usage.key":                "Key",
		"admin.usage.configured_limit":   "Configured limit $%.2f (%s)",
		"admin.usage.note":               "Otari does not expose per-key token counts. Usage and budget appear only when Otari reports them; otherwise the cell shows \"Unavailable\".",
		"admin.col.service":              "Service",
		"admin.col.last_access":          "Last access",
		"admin.action.open":              "Open",
		"admin.action.start":             "Start",
		"admin.action.stop":              "Stop",
		"admin.action.delete":            "Delete",
		"admin.instances.delete_confirm": "This also deletes the volume. Continue?",
		"admin.audit.heading":            "Audit log",
		"admin.audit.sub":                "Show administrative actions, newest first.",
		"admin.audit.count":              "Last %d",
		"admin.col.time":                 "Time",
		"admin.col.actor":                "Actor",
		"admin.col.action":               "Action",
		"admin.col.target":               "Target",
		"admin.audit.empty":              "No log entries.",

		// Admin user detail page
		"admin.user.title":             "User - Niwari",
		"admin.user.back":              "← Users",
		"admin.user.account.heading":   "Account",
		"admin.user.account.sub":       "Status, last login, and the LLM budget.",
		"admin.user.instances.heading": "Instances",
		"admin.user.instances.sub":     "Start, stop, and open this user's containers.",
		"admin.user.instances.empty":   "No instances yet.",
		"admin.user.actions.heading":   "Actions",
		"admin.user.actions.sub":       "Administrative actions for this account.",
		"admin.user.audit.heading":     "Audit trail",
		"admin.user.audit.sub":         "Actions involving this account, newest first.",

		"admin.roles.heading":                   "Roles",
		"admin.roles.sub":                       "Manage the permissions of built-in and custom roles.",
		"admin.roles.open":                      "Manage roles",
		"admin.user.permissions.heading":        "Permissions",
		"admin.user.permissions.sub":            "Set the default role, additional roles, and per-user allows and denies in one place.",
		"admin.user.permissions.effective":      "%d effective",
		"admin.user.permissions.default_role":   "Default role",
		"admin.user.permissions.extra_roles":    "Additional roles",
		"admin.user.permissions.no_roles":       "No additional roles exist yet.",
		"admin.user.permissions.matrix.heading": "Per-user overrides",
		"admin.user.permissions.col.permission": "Permission",
		"admin.user.permissions.col.roles":      "Roles",
		"admin.user.permissions.col.override":   "Override",
		"admin.user.permissions.col.effective":  "Result",
		"admin.user.permissions.save":           "Save permissions",

		// Audit action labels
		"audit.action.role_create":               "Create role",
		"audit.action.role_update":               "Update role",
		"audit.action.role_delete":               "Delete role",
		"audit.action.user_permissions_update":   "Change permissions",
		"audit.action.user_create":               "Create user",
		"audit.action.user_setup_url":            "Issue setup URL",
		"audit.action.user_disable":              "Disable user",
		"audit.action.user_enable":               "Enable user",
		"audit.action.user_delete":               "Delete user",
		"audit.action.instance_start":            "Start instance",
		"audit.action.instance_stop":             "Stop instance",
		"audit.action.instance_delete":           "Delete instance",
		"audit.action.admin_instance_access":     "Start view-as",
		"audit.action.admin_instance_access_end": "End view-as",
		"audit.action.csrf_reject":               "CSRF rejected",
		"audit.action.login":                     "Signed in",
		"audit.action.logout":                    "Signed out",
		"audit.action.password_setup":            "Password set",
		"audit.action.root_switch":               "Changed default service",
		"audit.action.passkey_registered":        "Register passkey",
		"audit.action.passkey_deleted":           "Delete passkey",
		"audit.action.passkey_login":             "Passkey sign-in",
		"audit.action.shell_exec":                "Run shell command",
		"audit.action.transfer_upload":           "Transfer upload",
		"audit.action.transfer_download":         "Transfer download",
		"audit.action.transfer_list":             "List transfer files",
		"audit.action.transfer_delete":           "Delete transfer file",

		// Admin operation messages
		"admin.error.invalid_username":   "Username must be 3–32 characters using letters, numbers, dots, underscores, or hyphens",
		"admin.error.invalid_role":       "Invalid role.",
		"admin.error.create_user_id":     "Could not create a user ID.",
		"admin.error.username_exists":    "That username already exists.",
		"admin.error.create_user":        "Could not create the user.",
		"admin.error.create_setup_url":   "Could not create the setup URL.",
		"admin.flash.user_created":       "User created.",
		"admin.error.user_not_found":     "User not found.",
		"admin.error.disabled_setup":     "Cannot issue a setup URL for a disabled user. Enable the user first.",
		"admin.flash.setup_reissued":     "Setup URL reissued.",
		"admin.error.self_disable":       "You cannot disable yourself.",
		"admin.error.disable_user":       "Could not disable the user.",
		"admin.flash.user_disabled":      "User disabled.",
		"admin.flash.user_enabled":       "User enabled.",
		"admin.flash.user_invited":       "User returned to invited status. Issue a setup URL.",
		"admin.error.enable_user":        "Could not enable the user.",
		"admin.error.self_delete":        "You cannot delete your own account.",
		"admin.error.last_admin":         "The last administrator account cannot be deleted. Create another administrator first.",
		"admin.error.delete_user":        "Could not delete the user: %v",
		"admin.flash.user_deleted":       "User deleted.",
		"admin.error.start_failed":       "Failed to start: %v",
		"admin.flash.instance_started":   "Instance started.",
		"admin.error.stop_failed":        "Failed to stop: %v",
		"admin.flash.instance_stopped":   "Instance stopped.",
		"admin.error.delete_failed":      "Failed to delete: %v",
		"admin.flash.instance_deleted":   "Instance and volume deleted.",
		"admin.error.instance_not_found": "Instance not found.",
		"admin.error.inactive_target":    "Cannot access a disabled user's container.",
		"admin.error.service_not_found":  "Service not found.",
		"admin.error.access_start":       "Could not start accessing the container.",
		"admin.error.access_end":         "Could not stop accessing the container.",

		"admin.error.invalid_role_name":        "Role names must be 2–32 characters of lowercase letters, digits, hyphens, or underscores, starting with a letter.",
		"admin.error.invalid_role_description": "Description must be a single line of at most 200 characters.",
		"admin.error.invalid_permission":       "Invalid permission.",
		"admin.error.create_role":              "Could not create the role.",
		"admin.error.role_exists":              "That role name already exists.",
		"admin.error.role_not_found":           "Role not found.",
		"admin.error.role_immutable":           "The built-in administrator role cannot be changed.",
		"admin.error.update_role":              "Could not update the role.",
		"admin.error.delete_role":              "Could not delete the role.",
		"admin.error.role_builtin_delete":      "Built-in roles cannot be deleted.",
		"admin.error.permission_update":        "Could not update permissions.",
		"admin.error.last_manager":             "This would remove the last role manager. Grant role.manage to another administrator first.",
		"admin.error.self_lockout":             "You cannot remove your own role management permission.",
		"admin.flash.role_created":             "Role created.",
		"admin.flash.role_updated":             "Role updated.",
		"admin.flash.role_deleted":             "Role deleted.",
		"admin.flash.permissions_updated":      "Permissions updated.",

		// Gateway errors
		"error.invalid_request":             "Invalid request.",
		"error.too_many_attempts":           "Too many attempts. Please wait a while.",
		"error.invalid_credentials":         "Invalid username or password.",
		"error.session_create":              "Could not create a session.",
		"error.setup_token_missing":         "Setup token is missing.",
		"error.setup_invalid":               "The setup URL is invalid or has expired.",
		"error.password_mismatch":           "Passwords do not match.",
		"error.admin_required":              "Administrator privileges are required.",
		"error.permission_denied":           "You do not have the permission required for this operation.",
		"error.csrf_invalid":                "Invalid CSRF token.",
		"error.default_root":                "Could not change the default service.",
		"error.service_start":               "Could not start %s. Contact an administrator.",
		"error.service_forbidden":           "You do not have access to %s.",
		"error.passkey_generic":             "The passkey operation failed. Please try again.",
		"error.passkey_ceremony":            "The passkey ceremony is invalid or has expired. Please try again.",
		"error.passkey_login":               "Could not sign in with the passkey.",
		"error.passkey_exists":              "This passkey is already registered.",
		"error.passkey_not_found":           "Passkey not found.",
		"error.shell_command_required":      "A command is required.",
		"error.shell_instance_required":     "Select an instance.",
		"error.shell_instance_not_found":    "Instance not found.",
		"error.shell_timeout":               "The command timed out.",
		"error.shell_failed":                "Could not run the command.",
		"error.transfer_name_invalid":       "Invalid transfer file name.",
		"error.transfer_too_large":          "The file exceeds the 100MB transfer limit.",
		"error.transfer_instance_required":  "Select an instance.",
		"error.transfer_instance_not_found": "Instance not found.",
		"error.transfer_not_found":          "File not found.",
		"error.transfer_failed":             "Could not complete the transfer.",

		// Deployment page
		"deploy.title":                               "Deploy - Niwari",
		"deploy.heading":                             "Deploy",
		"deploy.sub":                                 "Ask the host-side deploy agent to fast-forward a branch, build, restart the unit, and check health.",
		"deploy.reload":                              "Reload",
		"deploy.col.service":                         "Service",
		"deploy.col.branch":                          "Branch",
		"deploy.col.operation":                       "Operation",
		"deploy.col.actor":                           "Actor",
		"deploy.col.step":                            "Step",
		"deploy.col.created":                         "Created",
		"deploy.col.finished":                        "Finished",
		"deploy.col.requester":                       "Requester",
		"deploy.col.status":                          "Status",
		"deploy.col.job":                             "Job",
		"deploy.col.actions":                         "Actions",
		"deploy.start":                               "Start deploy",
		"deploy.rollback":                            "Roll back to previous generation",
		"deploy.rollback.heading":                    "Rollback",
		"deploy.rollback.confirm":                    "Roll back to the previous generation?",
		"deploy.approve":                             "Approve",
		"deploy.reject":                              "Reject",
		"deploy.admin.heading":                       "Administrator: direct deploy",
		"deploy.admin.sub":                           "Administrators only. Choose a service and source branch to fast-forward into the manifest's target branch.",
		"deploy.request.heading":                     "Deployment request",
		"deploy.request.sub":                         "Agents and members request a deploy here; it runs only after administrator approval.",
		"deploy.request.reason":                      "Reason (optional)",
		"deploy.request.submit":                      "Submit request",
		"deploy.requests.heading":                    "Deployment requests",
		"deploy.requests.sub":                        "Requests and their approval state.",
		"deploy.requests.count":                      "%d total",
		"deploy.requests.empty":                      "No deployment requests.",
		"deploy.jobs.heading":                        "Recent jobs",
		"deploy.jobs.sub":                            "Jobs run asynchronously on the host and survive Niwari restarts.",
		"deploy.jobs.empty":                          "No jobs.",
		"deploy.job.heading":                         "Job detail",
		"deploy.job.commit_before":                   "Commit before",
		"deploy.job.commit_after":                    "Commit after",
		"deploy.job.rollback_commit":                 "Rollback target commit",
		"deploy.job.error":                           "Error",
		"deploy.job.logs":                            "Logs",
		"deploy.job.back":                            "Back to deploy page",
		"deploy.flash.deploy_started":                "Deployment started.",
		"deploy.flash.request_created":               "Deployment requested.",
		"deploy.flash.request_approved":              "Request approved and deployment started.",
		"deploy.flash.request_rejected":              "Request rejected.",
		"deploy.flash.rollback_started":              "Rollback started.",
		"deploy.error.unavailable":                   "Cannot reach the deploy agent",
		"deploy.error.invalid_input":                 "Invalid service or branch name.",
		"deploy.error.invalid_reason":                "Reason must be a single line of at most 500 characters.",
		"deploy.error.start_failed":                  "Could not start the deployment",
		"deploy.error.rollback_failed":               "Could not start the rollback",
		"deploy.error.request_failed":                "Could not process the deployment request",
		"deploy.error.request_not_found":             "Deployment request not found.",
		"deploy.error.request_not_pending":           "This deployment request is no longer pending.",
		"deploy.error.approve_failed":                "Could not approve the request",
		"deploy.error.reject_failed":                 "Could not reject the request",
		"audit.action.deploy_start":                  "Start deploy",
		"audit.action.deploy_start_failed":           "Deploy start failed",
		"audit.action.deploy_rollback":               "Start rollback",
		"audit.action.deploy_rollback_failed":        "Rollback start failed",
		"audit.action.deploy_request_create":         "Request deploy",
		"audit.action.deploy_request_approve":        "Approve deploy request",
		"audit.action.deploy_request_approve_failed": "Approve deploy request failed",
		"audit.action.deploy_request_reject":         "Reject deploy request",

		// Injected control panel
		"panel.home":        "Services",
		"panel.admin":       "Admin",
		"panel.logout":      "Log out",
		"panel.exit_viewas": "Exit %s",
	},
}

// translate looks a key up in the requested language and falls back to the
// default catalog when it is missing. args are applied with fmt.Sprintf.
func translate(lang, key string, args ...any) string {
	message, ok := translations[lang][key]
	if !ok {
		message, ok = translations[defaultLanguage][key]
	}
	if !ok {
		return key
	}
	if len(args) == 0 {
		return message
	}
	return fmt.Sprintf(message, args...)
}

// normalizeLanguage maps an arbitrary language tag or cookie value to one of
// the supported language codes.
func normalizeLanguage(value string) string {
	value = strings.ToLower(strings.TrimSpace(value))
	if value == "" {
		return ""
	}
	if idx := strings.IndexAny(value, "-_"); idx >= 0 {
		value = value[:idx]
	}
	switch value {
	case "ja", "jp":
		return "ja"
	case "en":
		return "en"
	}
	return ""
}

// languageFrom picks the effective language for a request: an explicit
// choice in the cookie wins, then the browser's Accept-Language header, then
// Japanese.
func languageFrom(r *http.Request) string {
	if cookie, err := r.Cookie(languageCookieName); err == nil {
		if lang := normalizeLanguage(cookie.Value); lang != "" {
			return lang
		}
	}
	if lang := languageFromAcceptHeader(r.Header.Get("Accept-Language")); lang != "" {
		return lang
	}
	return defaultLanguage
}

// languageFromAcceptHeader parses enough of Accept-Language to support the
// two catalogs: it respects q-values and prefers the first tag on a tie.
func languageFromAcceptHeader(header string) string {
	best := ""
	bestQ := -1.0
	for _, part := range strings.Split(header, ",") {
		fields := strings.Split(strings.TrimSpace(part), ";")
		lang := normalizeLanguage(fields[0])
		if lang == "" {
			continue
		}
		q := 1.0
		for _, param := range fields[1:] {
			param = strings.TrimSpace(param)
			if !strings.HasPrefix(param, "q=") {
				continue
			}
			if parsed, err := strconv.ParseFloat(strings.TrimPrefix(param, "q="), 64); err == nil {
				q = parsed
			}
		}
		if q <= 0 {
			continue
		}
		if q > bestQ {
			best, bestQ = lang, q
		}
	}
	return best
}

// tr is the request-scoped translation helper for handlers.
func (s *Server) tr(r *http.Request, key string, args ...any) string {
	return translate(languageFrom(r), key, args...)
}

func (s *Server) setLanguageCookie(w http.ResponseWriter, lang string) {
	http.SetCookie(w, &http.Cookie{
		Name: languageCookieName, Value: lang, Path: "/", MaxAge: 365 * 24 * 60 * 60,
		HttpOnly: true, Secure: s.cfg.CookieSecure, SameSite: http.SameSiteLaxMode,
	})
}

// handleLanguage persists an explicit language choice and sends the browser
// back to the page it came from.
func (s *Server) handleLanguage(w http.ResponseWriter, r *http.Request) {
	lang := normalizeLanguage(r.URL.Query().Get("lang"))
	if lang == "" {
		lang = defaultLanguage
	}
	s.setLanguageCookie(w, lang)
	http.Redirect(w, r, languageReturnPath(r.URL.Query().Get("next")), http.StatusSeeOther)
}

// languageReturnPath only accepts gateway-local absolute paths, so the
// language switch cannot be used as an open redirect.
func languageReturnPath(next string) string {
	if next == "" {
		return "/niwari/home"
	}
	parsed, err := url.Parse(next)
	if err != nil || parsed.Scheme != "" || parsed.Host != "" || strings.ContainsAny(parsed.Path, "\\") {
		return "/niwari/home"
	}
	for _, segment := range strings.Split(parsed.Path, "/") {
		if segment == ".." || segment == "." {
			return "/niwari/home"
		}
	}
	if parsed.Path != "/niwari" && !strings.HasPrefix(parsed.Path, "/niwari/") {
		return "/niwari/home"
	}
	return parsed.RequestURI()
}

// languageNextPath is the page to return to after switching language. GET
// pages return to themselves; responses rendered for a POST fall back to the
// referring gateway page so the browser does not try to repeat the POST with
// GET.
func languageNextPath(r *http.Request) string {
	if r.Method == http.MethodGet || r.Method == http.MethodHead {
		if isGatewayPage(r.URL.Path) {
			return r.URL.RequestURI()
		}
	}
	if referer, err := url.Parse(r.Referer()); err == nil && referer.Scheme == "" && referer.Host == "" && isGatewayPage(referer.Path) {
		return referer.RequestURI()
	}
	switch {
	case strings.HasPrefix(r.URL.Path, "/niwari/admin"):
		return "/niwari/admin"
	case r.URL.Path == "/niwari/login":
		return "/niwari/login"
	case r.URL.Path == "/niwari/setup":
		return "/niwari/setup"
	default:
		return "/niwari/home"
	}
}

// T translates a key in the page's language. Templates call it as
// {{.T "key"}}.
func (d viewData) T(key string) string {
	return translate(d.Lang, key)
}

// TF is T with fmt.Sprintf arguments: {{.TF "admin.users.count" (len .Users)}}.
func (d viewData) TF(key string, args ...any) string {
	return translate(d.Lang, key, args...)
}
