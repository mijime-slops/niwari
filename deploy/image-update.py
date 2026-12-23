#!/usr/bin/env python3
"""Refresh the Otari, OpenCode and dsh images on the gateway host.

Run weekly by image-update.timer, or by hand:

    deploy/image-update.py --dry-run
    deploy/image-update.py --service opencode
    deploy/image-update.py --rollback dsh

Otari is pulled from docker.io/mzdotai/otari:latest and restarted after a
separate-container health check. OpenCode and dsh are derived local images
(localhost/opencode-dev:local and localhost/dsh-web:local); a candidate is
built under a temporary tag, started in an isolated preflight container, and
only then promoted to the stable tag. Niwari never restarts running user
containers; stopped containers pick up the new image on their next cold start.

Pins (in ~/.config/niwari/image-update.env, or the process environment):
  OTARI_PIN    image reference/digest; empty follows upstream latest
  OPENCODE_PIN release version or base image reference; empty follows latest
  DSH_PIN      full 40-character fork commit; empty follows fork HEAD

Every run writes a line-oriented log plus JSONL summary under
~/.local/state/niwari-image-update/ and exits non-zero if any update failed.
After the service updates it also prunes stale updater tags, unused OpenCode
base image tags, and dangling images (set IMAGE_UPDATE_PRUNE=0 to disable).
"""

import argparse
import json
import os
import re
import secrets
import shlex
import shutil
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.request
import uuid
from collections import deque
from datetime import datetime
from pathlib import Path

DEFAULT_ENV_FILE = "~/.config/niwari/image-update.env"
DEFAULT_STATE_DIR = os.environ.get(
    "IMAGE_UPDATE_STATE_DIR", "~/.local/state/niwari-image-update"
)

OTARI_STABLE = "docker.io/mzdotai/otari:latest"
OTARI_DEFAULT_HEALTH = "http://127.0.0.1:8000/api/v1/health"
OPENCODE_STABLE = "localhost/opencode-dev:local"
DSH_STABLE = "localhost/dsh-web:local"
DEFAULT_DSH_REPO = "https://github.com/shiguredo/deepseek-harness.git"
DEFAULT_DSH_COMMIT = "75539d934ed5330a946b964264b77f323f5f5695"
OPENCODE_REPO_API = "https://api.github.com/repos/anomalyco/opencode/releases/latest"
OPENCODE_BASE_PREFIX = "ghcr.io/anomalyco/opencode:"
MANAGED_TAG_PREFIXES = (
    "localhost/otari-release:",
    "localhost/opencode-dev:release-",
    "localhost/opencode-dev:candidate-",
    "localhost/dsh-web:release-",
    "localhost/dsh-web:candidate-",
)

# A representative dsh provider patch for the preflight container. It mirrors
# the shape rendered by services.toml without touching the live config or its
# secrets.
DSH_PREFLIGHT_PATCH = """[
  {
    "id": "llm-pi-ai",
    "config": {
      "providers": {
        "niwari": {
          "displayName": "Niwari / Otari",
          "api": "openai-completions",
          "baseURL": "http://127.0.0.1:1/v1",
          "apiKeyEnv": "NIWARI_LLM_API_KEY",
          "headers": { "x-opencode-session": "ses_niwari_preflight" },
          "models": [
            { "id": "preflight-model", "name": "preflight-model", "contextWindow": 200000, "maxTokens": 32768 }
          ]
        }
      }
    }
  },
  { "id": "agent-default-model", "config": { "provider": "niwari", "model": "preflight-model" } }
]
"""


class UpdateError(Exception):
    def __init__(self, message, rolled_back=False):
        super().__init__(message)
        self.rolled_back = rolled_back


class Run:
    def __init__(self, state_dir, dry_run):
        self.state_dir = Path(os.path.expanduser(state_dir))
        self.dry_run = dry_run
        self.log_path = self.state_dir / "updates.log"
        self.runs_path = self.state_dir / "runs.jsonl"
        self.state_path = self.state_dir / "state.json"
        self.records = []
        self._log_ready = False

    def _ensure_dir(self):
        if self.dry_run or self._log_ready:
            return
        self.state_dir.mkdir(parents=True, exist_ok=True)
        os.chmod(self.state_dir, 0o700)
        self._log_ready = True

    def log(self, level, message, service=""):
        stamp = datetime.now().astimezone().isoformat(timespec="seconds")
        prefix = f"{stamp} [{level}]"
        if service:
            prefix += f" [{service}]"
        line = f"{prefix} {message}"
        print(line, flush=True)
        if self.dry_run:
            return
        self._ensure_dir()
        with open(self.log_path, "a", encoding="utf-8") as fh:
            fh.write(line + "\n")
        os.chmod(self.log_path, 0o600)

    def info(self, message, service=""):
        self.log("INFO", message, service)

    def warn(self, message, service=""):
        self.log("WARN", message, service)

    def error(self, message, service=""):
        self.log("ERROR", message, service)

    def record(self, service, status, message, **extra):
        entry = {
            "time": datetime.now().astimezone().isoformat(timespec="seconds"),
            "service": service,
            "status": status,
            "message": message,
        }
        entry.update(extra)
        self.records.append(entry)
        return entry

    def finish(self):
        if self.dry_run:
            return
        self._ensure_dir()
        failed = any(r["status"] in ("failed", "rolled_back") for r in self.records)
        summary = {
            "time": datetime.now().astimezone().isoformat(timespec="seconds"),
            "ok": not failed,
            "results": self.records,
        }
        with open(self.runs_path, "a", encoding="utf-8") as fh:
            fh.write(json.dumps(summary, ensure_ascii=False) + "\n")
        os.chmod(self.runs_path, 0o600)
        tmp = self.state_path.with_suffix(".json.tmp")
        last = self.state_dir / "last-run.json"
        with open(tmp, "w", encoding="utf-8") as fh:
            json.dump(summary, fh, ensure_ascii=False, indent=2)
            fh.write("\n")
        os.chmod(tmp, 0o600)
        os.replace(tmp, last)


def parse_env_file(path):
    values = {}
    try:
        with open(os.path.expanduser(path), encoding="utf-8") as fh:
            for raw in fh:
                line = raw.strip()
                if not line or line.startswith("#") or "=" not in line:
                    continue
                key, _, value = line.partition("=")
                value = value.strip()
                if len(value) >= 2 and value[0] == value[-1] and value[0] in "\"'":
                    value = value[1:-1]
                values[key.strip()] = value
    except FileNotFoundError:
        pass
    return values


class Config:
    def __init__(self, env_file):
        self.file = parse_env_file(env_file)

    def get(self, name, default=""):
        if os.environ.get(name, "") != "":
            return os.environ[name]
        return self.file.get(name, default)

    @property
    def podman(self):
        return self.get("PODMAN_BIN", "podman")

    @property
    def systemctl(self):
        return self.get("SYSTEMCTL_BIN", "systemctl")

    @property
    def otari_health(self):
        return self.get("OTARI_HEALTH_URL", OTARI_DEFAULT_HEALTH)

    @property
    def health_timeout(self):
        return int(self.get("IMAGE_UPDATE_HEALTH_TIMEOUT", "60"))

    @property
    def build_timeout(self):
        return int(self.get("IMAGE_UPDATE_BUILD_TIMEOUT", "3600"))

    @property
    def pull_timeout(self):
        return int(self.get("IMAGE_UPDATE_PULL_TIMEOUT", "1800"))

    @property
    def dsh_repo(self):
        return self.get("DSH_FORK_REPO", DEFAULT_DSH_REPO)


def run_cmd(args, timeout=300, check=True, cwd=None):
    try:
        proc = subprocess.run(
            args, capture_output=True, text=True, timeout=timeout, cwd=cwd
        )
    except FileNotFoundError as exc:
        raise UpdateError(f"command not found: {args[0]}") from exc
    except subprocess.TimeoutExpired as exc:
        raise UpdateError(f"command timed out after {timeout}s: {' '.join(args)}") from exc
    if check and proc.returncode != 0:
        detail = (proc.stderr or proc.stdout or "").strip()
        if len(detail) > 1200:
            detail = detail[-1200:]
        raise UpdateError(
            f"command failed ({proc.returncode}): {' '.join(args)}"
            + (f": {detail}" if detail else "")
        )
    return proc


def run_build(run, cfg, service, args):
    run.info("building candidate: " + " ".join(shlex.quote(a) for a in args), service)
    build_log = run.state_dir / f"build-{service}.log"
    if run.dry_run:
        return
    run._ensure_dir()
    with open(build_log, "wb") as fh:
        try:
            proc = subprocess.run(
                args,
                stdout=fh,
                stderr=subprocess.STDOUT,
                timeout=cfg.build_timeout,
            )
        except FileNotFoundError as exc:
            raise UpdateError(f"command not found: {args[0]}") from exc
        except subprocess.TimeoutExpired as exc:
            raise UpdateError(
                f"build timed out after {cfg.build_timeout}s (see {build_log})"
            ) from exc
    os.chmod(build_log, 0o600)
    if proc.returncode != 0:
        tail = ""
        try:
            with open(build_log, encoding="utf-8", errors="replace") as fh:
                tail = "\n".join(deque(fh, maxlen=30))
        except OSError:
            pass
        detail = tail.strip()
        if len(detail) > 2000:
            detail = detail[-2000:]
        raise UpdateError(
            f"build failed (exit {proc.returncode}, log: {build_log})"
            + (f": {detail}" if detail else "")
        )


def podman(run, cfg, args, timeout=300, check=True):
    return run_cmd([cfg.podman] + args, timeout=timeout, check=check)


def get_image_id(run, cfg, ref, missing_ok=False):
    proc = podman(
        run,
        cfg,
        ["image", "inspect", "--format", "{{.Id}}", ref],
        timeout=60,
        check=False,
    )
    if proc.returncode != 0:
        if missing_ok:
            return None
        detail = (proc.stderr or proc.stdout or "").strip()
        raise UpdateError(f"image {ref} is not available: {detail}")
    value = proc.stdout.strip()
    return normalize_image_id(value) if value else None


def normalize_image_id(value):
    return value.strip().removeprefix("sha256:")


def tag_image(run, cfg, source, target):
    podman(run, cfg, ["tag", source, target], timeout=60)


def remove_tag(run, cfg, ref):
    proc = podman(run, cfg, ["rmi", ref], timeout=60, check=False)
    return proc.returncode == 0


def pull_image(run, cfg, ref):
    run.info(f"pulling {ref}")
    podman(run, cfg, ["pull", ref], timeout=cfg.pull_timeout)


def free_port():
    import socket

    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


def http_ok(url, method="GET", auth=None, timeout=3):
    req = urllib.request.Request(url, method=method)
    if auth:
        import base64

        token = base64.b64encode(f"{auth[0]}:{auth[1]}".encode()).decode()
        req.add_header("Authorization", "Basic " + token)
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    try:
        with opener.open(req, timeout=timeout) as resp:
            return 200 <= resp.status < 300
    except (urllib.error.HTTPError, urllib.error.URLError, OSError):
        return False


def wait_http(url, timeout, method="GET", auth=None, interval=1.0):
    deadline = time.monotonic() + timeout
    last = "no response"
    while True:
        try:
            req = urllib.request.Request(url, method=method)
            if auth:
                import base64

                token = base64.b64encode(f"{auth[0]}:{auth[1]}".encode()).decode()
                req.add_header("Authorization", "Basic " + token)
            opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
            with opener.open(req, timeout=5) as resp:
                if 200 <= resp.status < 300:
                    return
                last = f"HTTP {resp.status}"
        except urllib.error.HTTPError as exc:
            last = f"HTTP {exc.code}"
        except (urllib.error.URLError, OSError) as exc:
            last = str(exc)
        if time.monotonic() >= deadline:
            raise UpdateError(f"health check timed out for {url}: {last}")
        time.sleep(interval)


def container_logs(run, cfg, name):
    proc = podman(run, cfg, ["logs", "--tail", "80", name], timeout=30, check=False)
    if proc.returncode != 0:
        return ""
    return ((proc.stdout or "") + (proc.stderr or "")).strip()


def cleanup_temp_container(run, cfg, name, volume):
    podman(run, cfg, ["rm", "-f", name], timeout=60, check=False)
    if volume:
        podman(run, cfg, ["volume", "rm", "-f", volume], timeout=60, check=False)


def preflight_otari(run, cfg, image):
    name = f"niwari-image-update-otari-{uuid.uuid4().hex[:8]}"
    volume = name + "-data"
    port = free_port()
    try:
        podman(
            run,
            cfg,
            [
                "run",
                "-d",
                "--name",
                name,
                "--publish",
                f"127.0.0.1:{port}:8000",
                "--volume",
                f"{volume}:/data",
                image,
            ],
            timeout=120,
        )
        wait_http(f"http://127.0.0.1:{port}/api/v1/health", cfg.health_timeout)
        if not http_ok(f"http://127.0.0.1:{port}/"):
            raise UpdateError("preflight Otari dashboard root did not return 2xx")
    except UpdateError as exc:
        logs = container_logs(run, cfg, name)
        if logs:
            run.warn("preflight container logs:\n" + logs[-3000:], "otari")
        raise UpdateError(f"preflight failed for {image}: {exc}") from exc
    finally:
        cleanup_temp_container(run, cfg, name, volume)


def preflight_opencode(run, cfg, image):
    name = f"niwari-image-update-opencode-{uuid.uuid4().hex[:8]}"
    volume = name + "-data"
    port = free_port()
    password = secrets.token_urlsafe(24)
    try:
        podman(
            run,
            cfg,
            [
                "run",
                "-d",
                "--name",
                name,
                "--publish",
                f"127.0.0.1:{port}:4096",
                "--volume",
                f"{volume}:/data:U",
                "--user",
                "1000:1000",
                "--read-only",
                "--tmpfs",
                "/tmp:rw,exec,nosuid,size=1g",
                "--cap-drop",
                "ALL",
                "--security-opt",
                "no-new-privileges",
                "--env",
                "HOME=/data",
                "--env",
                "XDG_CONFIG_HOME=/data/.config",
                "--env",
                "XDG_DATA_HOME=/data/.local/share",
                "--env",
                "XDG_STATE_HOME=/data/.local/state",
                "--env",
                "XDG_CACHE_HOME=/data/.cache",
                "--env",
                f"OPENCODE_PASSWORD={password}",
                image,
                "serve",
                "--hostname",
                "0.0.0.0",
                "--port",
                "4096",
            ],
            timeout=120,
        )
        wait_http(
            f"http://127.0.0.1:{port}/api/info",
            max(cfg.health_timeout, 90),
            auth=("opencode", password),
        )
    except UpdateError as exc:
        logs = container_logs(run, cfg, name)
        if logs:
            run.warn("preflight container logs:\n" + logs[-3000:], "opencode")
        raise UpdateError(f"preflight failed for {image}: {exc}") from exc
    finally:
        cleanup_temp_container(run, cfg, name, volume)


DSH_LAUNCH = (
    'mkdir -p /data/tmp /data/workspace; cd /data/workspace; '
    'ip="$(ip -4 -o addr show scope global | awk \'{split($4,a,"/"); print a[1]; exit}\')"; '
    '[ -n "$ip" ] || exit 1; '
    'exec dsh --profile web --patch /config/dsh-provider.patch.yml --no-open '
    '--host "$ip" --port "$NIWARI_PORT" --public-url "$NIWARI_PUBLIC_URL" '
    '--trusted-host "$NIWARI_TRUSTED_HOST"'
)


def preflight_dsh(run, cfg, image):
    name = f"niwari-image-update-dsh-{uuid.uuid4().hex[:8]}"
    volume = name + "-data"
    port = free_port()
    tmpdir = tempfile.mkdtemp(prefix="niwari-dsh-preflight-")
    patch_path = os.path.join(tmpdir, "dsh-provider.patch.yml")
    try:
        with open(patch_path, "w", encoding="utf-8") as fh:
            fh.write(DSH_PREFLIGHT_PATCH)
        os.chmod(patch_path, 0o600)
        podman(
            run,
            cfg,
            [
                "run",
                "-d",
                "--name",
                name,
                "--publish",
                f"127.0.0.1:{port}:3080",
                "--volume",
                f"{volume}:/data:U",
                "--volume",
                f"{patch_path}:/config/dsh-provider.patch.yml:ro",
                "--user",
                "1000:1000",
                "--userns=keep-id",
                "--read-only",
                "--tmpfs",
                "/tmp:rw,noexec,nosuid,size=1g",
                "--cap-drop",
                "ALL",
                "--security-opt",
                "no-new-privileges",
                "--env",
                "HOME=/data",
                "--env",
                "XDG_CONFIG_HOME=/data/.config",
                "--env",
                "XDG_DATA_HOME=/data/.local/share",
                "--env",
                "XDG_STATE_HOME=/data/.local/state",
                "--env",
                "XDG_CACHE_HOME=/data/.cache",
                "--env",
                "DSH_HOME=/data",
                "--env",
                "TMPDIR=/data/tmp",
                "--env",
                "NIWARI_LLM_API_KEY=preflight-placeholder",
                "--env",
                "NIWARI_PORT=3080",
                "--env",
                f"NIWARI_PUBLIC_URL=http://127.0.0.1:{port}/dsh/",
                "--env",
                f"NIWARI_TRUSTED_HOST=127.0.0.1:{port}",
                image,
                "/bin/sh",
                "-c",
                DSH_LAUNCH,
            ],
            timeout=120,
        )
        wait_http(
            f"http://127.0.0.1:{port}/manifest.webmanifest",
            max(cfg.health_timeout, 90),
            method="HEAD",
        )
        logs = container_logs(run, cfg, name)
        if "dsh web:" not in logs:
            raise UpdateError("dsh startup token line (dsh web:) was not printed")
    except UpdateError as exc:
        logs = container_logs(run, cfg, name)
        if logs:
            run.warn("preflight container logs:\n" + logs[-3000:], "dsh")
        raise UpdateError(f"preflight failed for {image}: {exc}") from exc
    finally:
        cleanup_temp_container(run, cfg, name, volume)
        shutil.rmtree(tmpdir, ignore_errors=True)


def restart_unit(run, cfg, unit):
    env = dict(os.environ)
    env.setdefault("DBUS_SESSION_BUS_ADDRESS", "unix:path=/run/user/%d/bus" % os.getuid())
    try:
        proc = subprocess.run(
            [cfg.systemctl, "--user", "restart", unit],
            capture_output=True,
            text=True,
            timeout=120,
            env=env,
        )
    except (FileNotFoundError, subprocess.TimeoutExpired) as exc:
        raise UpdateError(f"systemctl --user restart {unit}: {exc}") from exc
    if proc.returncode != 0:
        detail = (proc.stderr or proc.stdout or "").strip()
        raise UpdateError(f"systemctl --user restart {unit} failed: {detail}")
    run.info(f"restarted {unit}")


def load_state(run):
    if not run.state_path.exists():
        return {"version": 1, "services": {}}
    try:
        with open(run.state_path, encoding="utf-8") as fh:
            state = json.load(fh)
    except (OSError, json.JSONDecodeError) as exc:
        raise UpdateError(f"cannot read state file {run.state_path}: {exc}") from exc
    if not isinstance(state, dict) or not isinstance(state.get("services"), dict):
        raise UpdateError(f"unexpected state file format: {run.state_path}")
    return state


def save_state(run, state):
    if run.dry_run:
        return
    run._ensure_dir()
    tmp = run.state_path.with_suffix(".json.tmp")
    with open(tmp, "w", encoding="utf-8") as fh:
        json.dump(state, fh, ensure_ascii=False, indent=2)
        fh.write("\n")
    os.chmod(tmp, 0o600)
    os.replace(tmp, run.state_path)


def now_iso():
    return datetime.now().astimezone().isoformat(timespec="seconds")


def prune_tags(run, cfg, service, state, keep_tags):
    entry = state["services"].setdefault(service, {})
    retained = entry.get("retained_tags") or []
    remaining = []
    for tag in retained:
        if tag in keep_tags:
            remaining.append(tag)
            continue
        if remove_tag(run, cfg, tag):
            run.info(f"pruned old image tag {tag}", service)
        else:
            # Keep it if Podman reported the image still in use; retry on a
            # later run once any old container referencing it is gone.
            remaining.append(tag)
    entry["retained_tags"] = list(dict.fromkeys(list(keep_tags) + remaining))


def snapshot_tag(run, cfg, service, state, image_id, tag):
    if not image_id or not tag:
        return
    tag_image(run, cfg, image_id, tag)
    entry = state["services"].setdefault(service, {})
    retained = entry.setdefault("retained_tags", [])
    if tag not in retained:
        retained.append(tag)


def build_previous(current, old_id, fallback_source, old_tag):
    if not old_id:
        return None
    if current and current.get("image_id") == old_id:
        previous = dict(current)
        previous["tag"] = old_tag
        return previous
    return {
        "image_id": old_id,
        "version": current.get("version") if current else "previous",
        "source": current.get("source") if current else fallback_source,
        "tag": old_tag,
        "updated_at": current.get("updated_at") if current else now_iso(),
    }


def state_keep_tags(entry):
    tags = set()
    for key in ("current", "previous"):
        item = entry.get(key)
        if item and item.get("tag"):
            tags.add(item["tag"])
    return tags


def list_image_tags(run, cfg):
    proc = podman(
        run, cfg, ["images", "--format", "{{.Repository}}:{{.Tag}}"], timeout=60
    )
    tags = []
    for line in (proc.stdout or "").splitlines():
        tag = line.strip()
        if not tag or "<none>" in tag:
            continue
        tags.append(tag)
    return sorted(set(tags))


def count_dangling_images(run, cfg):
    proc = podman(
        run,
        cfg,
        ["images", "--filter", "dangling=true", "--format", "{{.ID}}"],
        timeout=60,
    )
    return len([line for line in (proc.stdout or "").splitlines() if line.strip()])


def cleanup_images(run, cfg, state):
    """Remove stale updater tags, unused OpenCode bases and dangling images.

    Current and previous release tags are preserved for rollback. Stable
    :local tags and all containers/volumes are never touched here.
    """
    keep_tags = set()
    keep_bases = set()
    for entry in state.get("services", {}).values():
        for key in ("current", "previous"):
            item = entry.get(key)
            if not item:
                continue
            if item.get("tag"):
                keep_tags.add(item["tag"])
            source = str(item.get("source") or "")
            if source.startswith(OPENCODE_BASE_PREFIX):
                keep_bases.add(source)

    tags = list_image_tags(run, cfg)
    stale = []
    for tag in tags:
        if tag in keep_tags:
            continue
        if any(tag.startswith(prefix) for prefix in MANAGED_TAG_PREFIXES):
            stale.append(tag)
        elif (
            keep_bases
            and tag.startswith(OPENCODE_BASE_PREFIX)
            and tag not in keep_bases
        ):
            stale.append(tag)
    dangling_before = count_dangling_images(run, cfg)

    if run.dry_run:
        if stale:
            run.info("would prune old tags: " + ", ".join(stale))
        run.info(
            f"would prune dangling images ({dangling_before} currently dangling)"
        )
        return {
            "status": "planned",
            "pruned_tags": len(stale),
            "dangling_before": dangling_before,
        }

    removed = []
    for tag in stale:
        if remove_tag(run, cfg, tag):
            removed.append(tag)
            run.info(f"pruned old image tag {tag}")
        else:
            run.warn(f"could not remove old image tag {tag} (still in use?)")

    if removed:
        removed_set = set(removed)
        for entry in state.get("services", {}).values():
            retained = entry.get("retained_tags")
            if retained:
                entry["retained_tags"] = [
                    tag for tag in retained if tag not in removed_set
                ]

    proc = podman(
        run, cfg, ["image", "prune", "-f"], timeout=300, check=False
    )
    if proc.returncode != 0:
        detail = ((proc.stderr or "") + (proc.stdout or "")).strip()
        raise UpdateError(
            f"podman image prune failed: {detail[-1200:]}"
        ) from None
    dangling_after = count_dangling_images(run, cfg)
    save_state(run, state)
    run.info(
        f"cleanup: removed {len(removed)} old tags; "
        f"dangling images {dangling_before} -> {dangling_after}"
    )
    return {
        "status": "cleaned",
        "pruned_tags": len(removed),
        "dangling_before": dangling_before,
        "dangling_after": dangling_after,
    }


def update_otari(run, cfg, state):
    service = "otari"
    pin = cfg.get("OTARI_PIN").strip()
    if pin.startswith("sha256:"):
        desired = f"docker.io/mzdotai/otari@{pin}"
    elif re.fullmatch(r"[0-9a-fA-F]{64}", pin):
        desired = f"docker.io/mzdotai/otari@sha256:{pin.lower()}"
    else:
        desired = pin or OTARI_STABLE
    entry = state["services"].get(service, {})
    old_current = entry.get("current")
    old_id = get_image_id(run, cfg, OTARI_STABLE, missing_ok=True)
    if run.dry_run:
        run.info(
            f"would pull {desired}, preflight and restart otari.service "
            f"(current image {old_id or 'none'})",
            service,
        )
        return {"status": "planned", "from": old_id, "to": None}

    old_tag = f"localhost/otari-release:{old_id[:12]}" if old_id else None
    if old_id:
        snapshot_tag(run, cfg, service, state, old_id, old_tag)

    if desired != OTARI_STABLE:
        pull_image(run, cfg, desired)
        pinned_id = get_image_id(run, cfg, desired)
        tag_image(run, cfg, pinned_id, OTARI_STABLE)
    else:
        pull_image(run, cfg, OTARI_STABLE)
    new_id = get_image_id(run, cfg, OTARI_STABLE)
    new_tag = f"localhost/otari-release:{new_id[:12]}"
    snapshot_tag(run, cfg, service, state, new_id, new_tag)

    if new_id == old_id:
        # Keep state useful for a later manual rollback even when adopting
        # the image that was already installed before the updater existed.
        if old_current is None or old_current.get("image_id") != new_id:
            entry["current"] = {
                "image_id": new_id,
                "version": pin or "latest",
                "source": desired,
                "tag": new_tag,
                "updated_at": now_iso(),
            }
        prune_tags(run, cfg, service, state, state_keep_tags(entry))
        save_state(run, state)
        run.info(f"unchanged: {OTARI_STABLE} is already {new_id[:12]}", service)
        return {"status": "unchanged", "from": old_id, "to": new_id}

    try:
        preflight_otari(run, cfg, new_tag)
    except UpdateError:
        if old_id:
            tag_image(run, cfg, old_id, OTARI_STABLE)
            run.warn(f"restored {OTARI_STABLE} tag to {old_id[:12]}", service)
        else:
            remove_tag(run, cfg, OTARI_STABLE)
        remove_tag(run, cfg, new_tag)
        raise

    new_current = {
        "image_id": new_id,
        "version": pin or "latest",
        "source": desired,
        "tag": new_tag,
        "updated_at": now_iso(),
    }
    try:
        restart_unit(run, cfg, "otari.service")
        wait_http(cfg.otari_health, cfg.health_timeout)
    except UpdateError as exc:
        if not old_id:
            raise UpdateError(f"{exc}; no previous Otari image to roll back to") from exc
        tag_image(run, cfg, old_id, OTARI_STABLE)
        try:
            restart_unit(run, cfg, "otari.service")
            wait_http(cfg.otari_health, cfg.health_timeout)
        except UpdateError as rollback_exc:
            raise UpdateError(
                f"{exc}; rollback to {old_id[:12]} also failed: {rollback_exc}"
            ) from rollback_exc
        raise UpdateError(
            f"{exc}; rolled back otari.service to {old_id[:12]}", rolled_back=True
        ) from exc

    state["services"].setdefault(service, {})
    state["services"][service]["current"] = new_current
    state["services"][service]["previous"] = build_previous(
        old_current, old_id, OTARI_STABLE, old_tag
    )
    prune_tags(
        run,
        cfg,
        service,
        state,
        state_keep_tags(state["services"][service]),
    )
    save_state(run, state)
    run.info(f"updated: {old_id[:12] if old_id else 'none'} -> {new_id[:12]}", service)
    return {"status": "updated", "from": old_id, "to": new_id, "version": new_current["version"]}


def resolve_opencode(cfg):
    pin = cfg.get("OPENCODE_PIN").strip()
    if pin:
        if "/" in pin or "@" in pin or ":" in pin:
            base = pin
            if "@" in pin:
                version = pin.split("@", 1)[1]
            else:
                version = pin.rsplit(":", 1)[-1]
            return version, base
        version = pin[1:] if pin.startswith("v") else pin
        return version, f"ghcr.io/anomalyco/opencode:{version}"

    headers = {
        "Accept": "application/vnd.github+json",
        "User-Agent": "niwari-image-update",
    }
    token = cfg.get("GITHUB_TOKEN")
    if token:
        headers["Authorization"] = "Bearer " + token
    req = urllib.request.Request(OPENCODE_REPO_API, headers=headers)
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    try:
        with opener.open(req, timeout=30) as resp:
            payload = json.loads(resp.read().decode())
    except (urllib.error.HTTPError, urllib.error.URLError, OSError, json.JSONDecodeError) as exc:
        raise UpdateError(f"resolve OpenCode latest release: {exc}") from exc
    tag = str(payload.get("tag_name") or "").strip()
    if not tag:
        raise UpdateError("OpenCode release response has no tag_name")
    version = tag[1:] if tag.startswith("v") else tag
    return version, f"ghcr.io/anomalyco/opencode:{version}"


def update_local_image(run, cfg, state, service, stable, version, source, build_args, preflight):
    entry = state["services"].get(service, {})
    old_current = entry.get("current")
    old_id = get_image_id(run, cfg, stable, missing_ok=True)
    if run.dry_run:
        run.info(
            f"would build {source} as a candidate, preflight it and promote to {stable} "
            f"(current image {old_id or 'none'})",
            service,
        )
        return {"status": "planned", "from": old_id, "to": None, "version": version}

    if (
        not run.dry_run
        and old_id
        and old_current
        and old_current.get("version") == version
        and old_current.get("source") == source
        and old_current.get("image_id") == old_id
    ):
        run.info(f"unchanged: {version} is already installed as {old_id[:12]}", service)
        return {"status": "unchanged", "from": old_id, "to": old_id, "version": version}

    candidate = f"{stable.rsplit(':', 1)[0]}:candidate-{uuid.uuid4().hex[:10]}"
    try:
        run_build(
            run,
            cfg,
            service,
            [
                cfg.podman,
                "build",
                "-f",
                os.path.join(build_args["context"], "deploy", build_args["file"]),
            ]
            + sum([["--build-arg", f"{k}={v}"] for k, v in build_args["args"].items()], [])
            + ["-t", candidate, build_args["context"]],
        )
        new_id = get_image_id(run, cfg, candidate)
        preflight(run, cfg, candidate)
    except UpdateError:
        remove_tag(run, cfg, candidate)
        raise

    if old_id == new_id:
        remove_tag(run, cfg, candidate)
        if old_current is None or old_current.get("image_id") != new_id:
            entry["current"] = {
                "image_id": new_id,
                "version": version,
                "source": source,
                "tag": f"{stable.rsplit(':', 1)[0]}:release-{new_id[:12]}",
                "updated_at": now_iso(),
            }
        prune_tags(run, cfg, service, state, state_keep_tags(entry))
        save_state(run, state)
        run.info(f"unchanged: rebuilt image is identical ({new_id[:12]})", service)
        return {"status": "unchanged", "from": old_id, "to": new_id, "version": version}

    new_tag = f"{stable.rsplit(':', 1)[0]}:release-{new_id[:12]}"
    old_tag = f"{stable.rsplit(':', 1)[0]}:release-{old_id[:12]}" if old_id else None
    if old_id:
        snapshot_tag(run, cfg, service, state, old_id, old_tag)
    snapshot_tag(run, cfg, service, state, new_id, new_tag)
    tag_image(run, cfg, new_id, stable)
    if candidate != new_tag:
        remove_tag(run, cfg, candidate)

    new_current = {
        "image_id": new_id,
        "version": version,
        "source": source,
        "tag": new_tag,
        "updated_at": now_iso(),
    }
    previous = build_previous(old_current, old_id, stable, old_tag)
    state["services"].setdefault(service, {})
    state["services"][service]["current"] = new_current
    state["services"][service]["previous"] = previous
    prune_tags(
        run,
        cfg,
        service,
        state,
        state_keep_tags(state["services"][service]),
    )
    save_state(run, state)
    run.info(
        f"updated: {old_id[:12] if old_id else 'none'} -> {new_id[:12]} "
        f"({version}); running containers keep their current image, "
        "next cold start uses the new one",
        service,
    )
    return {"status": "updated", "from": old_id, "to": new_id, "version": version}


def update_opencode(run, cfg, state):
    service = "opencode"
    version, base = resolve_opencode(cfg)
    repo_root = str(Path(__file__).resolve().parent.parent)
    return update_local_image(
        run,
        cfg,
        state,
        service,
        OPENCODE_STABLE,
        version,
        base,
        {
            "file": "opencode-dev.Containerfile",
            "args": {"OPENCODE_BASE": base},
            "context": repo_root,
        },
        preflight_opencode,
    )


def resolve_dsh(cfg):
    pin = cfg.get("DSH_PIN").strip()
    if pin:
        if not re.fullmatch(r"[0-9a-fA-F]{40}", pin):
            raise UpdateError("DSH_PIN must be a full 40-character git commit")
        return pin.lower(), pin.lower()
    proc = run_cmd(["git", "ls-remote", cfg.dsh_repo, "HEAD"], timeout=60)
    line = proc.stdout.strip().splitlines()
    if not line or len(line[0].split()) < 1:
        raise UpdateError(f"could not resolve HEAD from {cfg.dsh_repo}")
    commit = line[0].split()[0].lower()
    if not re.fullmatch(r"[0-9a-f]{40}", commit):
        raise UpdateError(f"unexpected git ls-remote output: {proc.stdout[:200]}")
    return commit, commit


def update_dsh(run, cfg, state):
    service = "dsh"
    version, commit = resolve_dsh(cfg)
    repo_root = str(Path(__file__).resolve().parent.parent)
    # The Containerfile defaults to this same repository; pass the repo too
    # so DSH_FORK_REPO in the updater env can redirect a manual test build.
    build_args = {"DSH_FORK_COMMIT": commit}
    if cfg.dsh_repo != DEFAULT_DSH_REPO:
        build_args["DSH_FORK_REPO"] = cfg.dsh_repo
    return update_local_image(
        run,
        cfg,
        state,
        service,
        DSH_STABLE,
        commit,
        f"{cfg.dsh_repo}@{commit}",
        {
            "file": "dsh.Containerfile",
            "args": build_args,
            "context": repo_root,
        },
        preflight_dsh,
    )


def rollback_service(run, cfg, state, service):
    stable = {"otari": OTARI_STABLE, "opencode": OPENCODE_STABLE, "dsh": DSH_STABLE}[service]
    entry = state["services"].get(service, {})
    current = entry.get("current")
    previous = entry.get("previous")
    if not previous or not previous.get("image_id"):
        raise UpdateError("no previous image recorded for rollback", service)
    if run.dry_run:
        run.info(
            f"would restore {stable} from {current.get('image_id', 'none')[:12]} "
            f"to {previous['image_id'][:12]}",
            service,
        )
        return {"status": "planned", "from": current.get("image_id") if current else None,
                "to": previous["image_id"], "version": previous.get("version")}

    target = previous.get("tag") or previous["image_id"]
    if get_image_id(run, cfg, target, missing_ok=True) is None:
        raise UpdateError(f"previous image {target} is no longer available", service)
    old_id = current.get("image_id") if current else None
    tag_image(run, cfg, target, stable)

    if service == "otari":
        try:
            restart_unit(run, cfg, "otari.service")
            wait_http(cfg.otari_health, cfg.health_timeout)
        except UpdateError as exc:
            if old_id:
                tag_image(run, cfg, old_id, stable)
                try:
                    restart_unit(run, cfg, "otari.service")
                    wait_http(cfg.otari_health, cfg.health_timeout)
                except UpdateError as restore_exc:
                    raise UpdateError(
                        f"rollback failed: {exc}; restoring previous state also failed: {restore_exc}"
                    ) from restore_exc
            raise UpdateError(f"rollback failed; restored previous image: {exc}") from exc

    state["services"][service]["current"] = previous
    state["services"][service]["previous"] = current
    save_state(run, state)
    run.info(
        f"rolled back {stable}: {old_id[:12] if old_id else 'none'} -> "
        f"{previous['image_id'][:12]}",
        service,
    )
    return {"status": "rolled_back", "from": old_id, "to": previous["image_id"],
            "version": previous.get("version")}


def main():
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument(
        "--env-file", default=DEFAULT_ENV_FILE,
        help="pin/config file (default: %(default)s)",
    )
    parser.add_argument(
        "--state-dir", default=DEFAULT_STATE_DIR,
        help="state and log directory (default: %(default)s)",
    )
    parser.add_argument(
        "--service", action="append", choices=["otari", "opencode", "dsh"],
        help="only update this service (repeatable; default: all)",
    )
    parser.add_argument(
        "--rollback", choices=["otari", "opencode", "dsh"],
        help="restore the recorded previous image for one service",
    )
    parser.add_argument(
        "--dry-run", action="store_true",
        help="resolve and print the plan without pulling, building or tagging",
    )
    parser.add_argument(
        "--force", action="store_true",
        help="rebuild local images even when the recorded version is unchanged",
    )
    args = parser.parse_args()

    cfg = Config(args.env_file)
    run = Run(args.state_dir, args.dry_run)
    try:
        state = load_state(run)
        if args.rollback:
            try:
                result = rollback_service(run, cfg, state, args.rollback)
                run.record(
                    args.rollback,
                    result["status"],
                    "rollback completed",
                    **{k: v for k, v in result.items() if k != "status"},
                )
            except UpdateError as exc:
                run.error(str(exc), args.rollback)
                run.record(args.rollback, "failed", str(exc))
                run.finish()
                return 1
            run.finish()
            return 0

        services = args.service or ["otari", "opencode", "dsh"]
        updaters = {"otari": update_otari, "opencode": update_opencode, "dsh": update_dsh}
        if args.force and "opencode" in services:
            # Force is implemented by clearing only the recorded version
            # comparison, never by deleting the current tag.
            state["services"].get("opencode", {}).get("current", {})["version"] = ""
        if args.force and "dsh" in services:
            state["services"].get("dsh", {}).get("current", {})["version"] = ""
        failed = False
        for service in services:
            try:
                result = updaters[service](run, cfg, state)
                run.record(
                    service,
                    result.get("status", "unknown"),
                    "ok",
                    **{k: v for k, v in result.items() if k != "status"},
                )
            except UpdateError as exc:
                failed = True
                status = "rolled_back" if exc.rolled_back else "failed"
                run.error(str(exc), service)
                run.record(service, status, str(exc))
            except Exception as exc:  # keep other services moving, still fail loudly
                failed = True
                run.error(f"unexpected error: {exc}", service)
                run.record(service, "failed", f"unexpected error: {exc}")
        if cfg.get("IMAGE_UPDATE_PRUNE", "1").strip().lower() not in (
            "0",
            "false",
            "no",
            "off",
        ):
            try:
                result = cleanup_images(run, cfg, state)
                run.record(
                    "cleanup",
                    result.get("status", "unknown"),
                    "ok",
                    **{k: v for k, v in result.items() if k != "status"},
                )
            except UpdateError as exc:
                failed = True
                run.error(str(exc), "cleanup")
                run.record("cleanup", "failed", str(exc))
        else:
            run.info("cleanup skipped (IMAGE_UPDATE_PRUNE is disabled)")
        run.finish()
        return 1 if failed else 0
    except UpdateError as exc:
        run.error(str(exc))
        run.record("updater", "failed", str(exc))
        run.finish()
        return 1


if __name__ == "__main__":
    sys.exit(main())
