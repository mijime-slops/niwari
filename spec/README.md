# Quint specifications

These models abstract the security-sensitive state transitions of the Go implementation. They deliberately omit cryptography, SQL, HTTP, Podman and Tailscale.

## `auth.qnt`

Models:

- user states: `absent`, `invited`, `active`, `disabled`
- one active setup token per user
- one-time token consumption
- password setup and login
- session revocation on logout, password reset and disable
- admin-only user management
- re-enabling a user without a password returns them to `invited`

Main invariants:

- active users always have a password
- sessions belong to active users
- disabled users have no sessions
- disabled users cannot hold an unused setup token
- a used setup token implies a password was set

## `instances.qnt`

Models:

- one instance per user
- `missing`, `provisioning`, `running`, `stopping`, `stopped`, `failed`
- active connection counts
- idle timer progression
- idle stop, admin stop, failure and deletion

Main invariants:

- active connections require a running instance
- non-running instances have no active connections
- active connections reset the idle timer
- each user owns exactly one OpenCode instance slot

## Verification scope

`quint verify` is bounded model checking. A successful run proves the invariants for all executions up to the specified step count, not for arbitrary infinite executions and not for the Go implementation itself.

The Go implementation is tested separately with unit tests, HTTP integration tests and Rapid property-based tests. Podman and Tailscale require deployment-level smoke tests.
