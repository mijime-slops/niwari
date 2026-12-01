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

When `NIWARI_OTARI_MASTER_KEY` is set (the default `auto` key mode), Niwari
mints a separate Otari user, budget, and API key for every Niwari user on first
use, and stores the encrypted key in the gateway database. The master key stays
in `gateway.env`; it is never handed to a container. `NIWARI_LLM_API_KEY` is
only needed for the shared mode or the explicit shared fallback. Restrict the
models users may call on the Otari dashboard's Hosted providers page; the
optional `NIWARI_OTARI_ALLOWED_MODELS` pushes a key-level allow-list instead,
which does not apply to models served only through a hosted provider instance.

To reach the Otari dashboard itself through Niwari, set
`NIWARI_OTARI_PROXY_ADDR=127.0.0.1:8081` in `gateway.env` and expose it with a
second serve port:

```bash
tailscale serve --bg --https=8444 127.0.0.1:8081
```

Only Niwari administrators get through. With `NIWARI_OTARI_SIGNIN_EMAIL`
and `NIWARI_OTARI_SIGNIN_PASSWORD` set to the operator account, Niwari also
signs the administrator in server-side and hands the dashboard session over on
the same response, so no Otari login form appears; without them the dashboard
keeps its own sign-in. The dashboard is a SPA with absolute paths, so it is
proxied on a dedicated port instead of a sub-path.

## Niwari

Niwari runs as a user systemd service. The unit definition is
[`niwari.service`](niwari.service), installed through a symlink at
`~/.config/systemd/user/niwari.service`.

Runtime configuration, including the database path, Tailscale URL, service
images, optional shared directory, and LLM gateway credentials, is kept outside
the repository at:

```text
~/.config/niwari/gateway.env
```

That file must be readable only by the user. Apply unit changes with:

```bash
systemctl --user daemon-reload
systemctl --user restart niwari.service
```

## Model sync timer

The `otari-model-sync` user units keep the OpenCode Go contributor models
allowed without manual dashboard work. They are installed as symlinks, like
the other units:

```text
~/.config/systemd/user/otari-model-sync.service
~/.config/systemd/user/otari-model-sync.timer
  -> ~/src/niwari/deploy/otari-model-sync.*
```

`deploy/otari-model-sync.py` runs daily at 00:00 (±10 min, `Persistent=true`
so a missed run catches up on the next boot) and:

- enables every roster model whose id contains `contributor` on the
  OpenCode Go hosted provider, filling in a price where `require_pricing`
  would block enabling (`-free` suffix -> $0/$0, otherwise -> $0.10/$0.20;
  a price already set is never touched). Free-tier ids such as
  `beam-free` are deliberately not managed: the upstream
  OpenAI-compatible endpoint refuses them (410/400), so they do not work
  through Otari;
- switches serving off for ids listed in `NIWARI_MODEL_SYNC_EXCLUDE`
  (gateway.env, comma-separated; currently `muse-spark-1.2-contributor`);
- rewrites `NIWARI_LLM_MODELS` in gateway.env as the operator's
  non-matching models plus the managed set, restarting `niwari.service`
  only when the list changed. A run with nothing to do writes nothing.

Apply unit changes with:

```bash
systemctl --user daemon-reload
systemctl --user enable --now otari-model-sync.timer
```

Check runs with `journalctl --user -u otari-model-sync.service`, or plan a
one-off with `python3 deploy/otari-model-sync.py --dry-run`. New upstream
free/contributor models are picked up on the next run; retire an unwanted
one by adding it to the exclude list. The provider name defaults to
"OpenCode Go" and can be overridden with `NIWARI_MODEL_SYNC_PROVIDER`.

## DeepSeek Harness image

Niwari starts one dsh container per user. Build the local image before enabling
the service:

```bash
cd ~/src/niwari
podman build -f deploy/dsh.Containerfile -t localhost/dsh-web:local .
```

The Containerfile builds the [shiguredo
fork](https://github.com/shiguredo/deepseek-harness) from source at the
`DSH_FORK_COMMIT` pinned in the file, not the npm package. To follow the fork,
update that commit and rebuild; the build takes several minutes and the image
is about 4.5GB.

Set `NIWARI_DSH_IMAGE` in `gateway.env` if a different image is used. Set
`NIWARI_SHARED_DIR` only after creating the host directory; it is mounted
read-only at `/mnt/shared` in every user container.

The image carries mise instead of language toolchains. Repositories under
`/data/workspace` install their pinned versions into the instance volume on
first use:

```bash
cd /data/workspace/src/niwari
mise install
```
