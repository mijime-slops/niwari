# Quint specifications

Models abstract Niwari's security-sensitive state transitions; they omit cryptography, SQL, HTTP, Podman, and Tailscale.

## `auth.qnt`

States: `absent`, `invited`, `active`, `disabled`; one active setup token per user, one-time token consumption, password setup/login, session revocation on logout/password reset/disable, admin-only user management, and re-enabling without a password returns to `invited`.

Invariants: active users have a password; sessions belong to active users; disabled users have no sessions nor unused setup tokens; a used setup token implies a password was set.

## `instances.qnt`

Models one instance slot per user (implementation generalizes to one per user+service; model fixes service `opencode`). States: `missing`, `provisioning`, `running`, `stopping`, `stopped`, `failed`; models active connection counts, idle timer, idle/admin stop, failure, and deletion.

Invariants: active connections require a running instance; non-running instances have no connections; connections reset the idle timer; each user owns exactly one slot (service fixed to `opencode` in the model).

## Verification scope

`quint verify` is bounded to the given step count; it does not prove arbitrary infinite executions or the Go implementation. Go is tested with unit, HTTP integration, and Rapid property-based tests; Podman and Tailscale need deployment-level smoke tests.
