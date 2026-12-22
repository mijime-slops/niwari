# Quint specifications

Models abstract Niwari's security-sensitive state transitions; they omit cryptography, SQL, HTTP, Podman, and Tailscale.

## `auth.qnt`

States: `absent`, `invited`, `active`, `disabled`; one active setup token per user, one-time token consumption, password setup/login, session revocation on logout/password reset/disable, admin-only user management, and re-enabling without a password returns to `invited`.

Invariants: active users have a password; sessions belong to active users; disabled users have no sessions nor unused setup tokens; a used setup token implies a password was set.

## `instances.qnt`

Models one instance slot per user (implementation generalizes to one per user+service; model fixes service `opencode`). States: `missing`, `provisioning`, `running`, `stopping`, `stopped`, `failed`; models active connection counts, idle timer, idle/admin stop, failure, and deletion.

Invariants: active connections require a running instance; non-running instances have no connections; connections reset the idle timer; each user owns exactly one slot (service fixed to `opencode` in the model).

## `deploy.qnt`

Models deploy request approval and the deployer job pipeline. States: requests `none`, `pending`, `approving`, `approved`, `rejected`; jobs `none`, `queued`, `merged`, `tested`, `built`, `injected`, `restarted`, `healthy`, `rolling_back`, `rolled_back`, `succeeded`, `failed`. Models admin claim/reject/release, merge/test/build/inject/restart/health stages, failed-stage restoration to the pre-deploy commit, automatic rollback on restart/health failure, explicit rollback to the previous generation, per-service and per-repo job locks, and idle-only self-update.

Invariants: no deploy job runs or merges without an approved request; only one active job per service or repository; main matches the recorded generation whenever a service is idle; successful generations come only from health-passed commits; self-update runs only with no active jobs.

## `secret-proxy.qnt`

Models route matching, approvals, and secret storage/RBAC. States: per-user secrets `absent`, `enabled`, `disabled` with monotonic versions and admin-registration provenance; approval slots `none`, `waiting`, `approved`, `rejected`, `timed_out`, `canceled`, `injected`, `blocked`. Models default-deny and passthrough auditing, approval modes `none`/`once`/`always`, pending decisions/timeouts/cancellations, reloading the current secret after approval, disabled/missing secret denial, and grant invalidation on overwrite/disable/enable/delete. One approval slot keeps bounded verification tractable; tests cover sequential decisions with fresh runs.

Invariants: only route-matched requests inject; approval-required requests inject only after approval; disabled secrets never inject; injected data is the current enabled version; once grants imply an approved once request; stored values and audit records never expose secret values.

## Verification scope

`quint verify` is bounded to the given step count; it does not prove arbitrary infinite executions or the Go implementation. Go is tested with unit, HTTP integration, and Rapid property-based tests; Podman and Tailscale need deployment-level smoke tests.
