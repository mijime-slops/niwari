# Deployment

## Otari

Otari is managed with Podman Quadlet. The source of truth is
[`otari.container`](otari.container).

The installed unit is a symlink:

```text
~/.config/containers/systemd/otari.container
  -> ~/src/niwari/deploy/otari.container
```

Apply changes with:

```bash
systemctl --user daemon-reload
systemctl --user restart otari.service
```

Provider credentials, models, pricing, and API keys are managed in the Otari
dashboard and stored in the persistent `otari` Podman volume. They are not
stored in this file.

## Niwari

Niwari runs as a user systemd service. The unit definition is
[`niwari.service`](niwari.service), installed through a symlink at
`~/.config/systemd/user/niwari.service`.

Runtime configuration, including the database path, Tailscale URL, and LLM
gateway credentials, is kept outside the repository at:

```text
~/.config/niwari/gateway.env
```

That file must be readable only by the user. Apply unit changes with:

```bash
systemctl --user daemon-reload
systemctl --user restart niwari.service
```
