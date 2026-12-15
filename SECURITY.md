# Security Policy

## Reporting a vulnerability

Please do not open a public issue for security problems. Report them privately
through GitHub Security Advisories ("Report a vulnerability") for this
repository.

Include:

- a short description of the issue and its security impact
- affected commit or version and the relevant configuration
- reproduction steps or a proof of concept, if available
- any suggested mitigation

Do not include real credentials, tokens, private keys, or personal data in the
report. Use redacted or synthetic examples.

Reports are handled on a best-effort basis. You will receive an
acknowledgement when the report is reviewed, and coordinated disclosure can be
arranged after a fix is available.

## Scope

In scope:

- authentication, session, CSRF, passkey, and permission-bypass issues
- container isolation or host-filesystem escape through Niwari-managed mounts
  and runtime configuration
- transfer API path traversal, unintended file exposure, or missing
  authorization
- deployment approval bypass, unitdeploy fixed-menu escape, or secret exposure
  through Niwari/deploy screens, APIs, audit logs, or job logs
- secret redaction failures in proxied JSON responses

Out of scope (documented trust assumptions):

- compromise of the host Unix user that runs Niwari, Podman, and `unitdeploy`
- kernel-level container escapes in rootless Podman (containers share the host
  kernel)
- Tailscale ACL or tailnet exposure mistakes, or direct internet exposure of
  the gateway
- vulnerabilities in upstream service images (OpenCode, DeepSeek Harness,
  Hermes Agent, Otari) that do not involve a Niwari boundary
- missing hardening that is already listed under "Limitations" or "Security
  assumptions" in the README

See the README's "Security assumptions" and "Limitations" sections for the
intended deployment model.
