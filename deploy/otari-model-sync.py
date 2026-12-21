#!/usr/bin/env python3
"""Sync OpenCode Go contributor models into Otari and gateway.env.

Run daily by otari-model-sync.timer, or by hand:

    python3 deploy/otari-model-sync.py --dry-run

The managed set is every roster model whose id contains "contributor",
minus NIWARI_MODEL_SYNC_EXCLUDE (comma-separated ids, read from gateway.env
alongside the other NIWARI_* settings). Free-tier ids are deliberately not
managed: the upstream OpenAI-compatible endpoint refuses them (410/400),
so they do not work through Otari. For each managed model the script:

  - fills in a price where require_pricing blocks enabling an unpriced
    model ("-free" suffix -> $0/$0, otherwise -> $0.10/$0.20) without ever
    touching a price that is already set;
  - turns serving on, and switches serving off for excluded ids;

then rewrites gateway.env's NIWARI_LLM_MODELS as the operator's
non-matching models plus the managed set (sorted), restarting
niwari.service only when the list changed. A run that finds nothing to do
writes nothing and restarts nothing.
"""

import argparse
import json
import os
import re
import stat
import subprocess
import sys
import urllib.error
import urllib.parse
import urllib.request

DEFAULT_PROVIDER = "OpenCode Go"
DEFAULT_ENV_FILE = os.path.join(os.path.expanduser("~"), ".config", "niwari", "gateway.env")
MANAGED = re.compile(r"contributor")
FREE_PRICE = (0.0, 0.0)
CONTRIBUTOR_PRICE = (0.10, 0.20)


def die(message):
    print("model sync: error: " + message, file=sys.stderr)
    sys.exit(1)


def parse_env_file(path):
    values = {}
    try:
        with open(path, encoding="utf-8") as fh:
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
        die("env file not found: " + path)
    return values


def api(base, key, method, path, body=None):
    url = base.rstrip("/") + path
    data = json.dumps(body).encode() if body is not None else None
    req = urllib.request.Request(url, data=data, method=method)
    req.add_header("Authorization", "Bearer " + key)
    req.add_header("Accept", "application/json")
    if data is not None:
        req.add_header("Content-Type", "application/json")
    try:
        with urllib.request.urlopen(req, timeout=30) as resp:
            payload = resp.read()
    except urllib.error.HTTPError as err:
        detail = err.read().decode(errors="replace")[:300]
        die("otari %s %s -> %s: %s" % (method, url, err.code, detail))
    except urllib.error.URLError as err:
        die("otari %s %s: %s" % (method, url, err.reason))
    return json.loads(payload) if payload else {}


def split_list(raw):
    return [part.strip() for part in raw.split(",") if part.strip()]


def is_managed(name):
    return bool(MANAGED.search(name))


def rewrite_env_line(path, key, value):
    with open(path, encoding="utf-8") as fh:
        lines = fh.readlines()
    out = []
    replaced = False
    for line in lines:
        if not line.lstrip().startswith("#") and line.strip().startswith(key + "="):
            out.append(key + "=" + value + "\n")
            replaced = True
        else:
            out.append(line)
    if not replaced:
        out.append(key + "=" + value + "\n")
    mode = stat.S_IMODE(os.stat(path).st_mode)
    tmp = path + ".tmp"
    with open(tmp, "w", encoding="utf-8") as fh:
        fh.writelines(out)
    os.chmod(tmp, mode)
    os.replace(tmp, path)


def restart_niwari():
    env = dict(os.environ)
    env.setdefault("DBUS_SESSION_BUS_ADDRESS", "unix:path=/run/user/%d/bus" % os.getuid())
    result = subprocess.run(["systemctl", "--user", "restart", "niwari.service"],
                            env=env, capture_output=True, text=True)
    if result.returncode != 0:
        die("systemctl restart niwari.service failed: " + result.stderr.strip())
    print("model sync: restarted niwari.service")


def main():
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--env-file", default=DEFAULT_ENV_FILE,
                        help="gateway env file (default: %(default)s)")
    parser.add_argument("--dry-run", action="store_true",
                        help="print the plan without writing anything")
    args = parser.parse_args()

    from_file = parse_env_file(args.env_file)

    def cfg(name, fallback=""):
        # A process env var (manual overrides) wins over the file.
        if os.environ.get(name, "") != "":
            return os.environ[name]
        return from_file.get(name, fallback)

    base = cfg("NIWARI_OTARI_ADMIN_URL") or cfg("NIWARI_LLM_BASE_URL")
    master = cfg("NIWARI_OTARI_MASTER_KEY")
    provider = cfg("NIWARI_MODEL_SYNC_PROVIDER", DEFAULT_PROVIDER)
    exclude = split_list(cfg("NIWARI_MODEL_SYNC_EXCLUDE"))
    current = split_list(cfg("NIWARI_LLM_MODELS"))
    default_model = cfg("NIWARI_LLM_MODEL")

    if not base:
        die("NIWARI_OTARI_ADMIN_URL (or NIWARI_LLM_BASE_URL) is not set")
    if not master:
        die("NIWARI_OTARI_MASTER_KEY is not set")

    roster = api(base, master, "GET",
                 "/hosted-providers/%s/models" % urllib.parse.quote(provider))
    rows = roster.get("data")
    if not isinstance(rows, list):
        die("unexpected roster response from otari: " + str(roster)[:200])

    managed_rows = sorted((row for row in rows
                           if is_managed(row["model"]) and row["model"] not in exclude),
                          key=lambda row: row["model"])
    managed_ids = [row["model"] for row in managed_rows]

    plan = []
    for row in managed_rows:
        if row.get("enabled"):
            continue
        price = None
        if row.get("input_price_per_million") is None:
            price = FREE_PRICE if row["model"].endswith("-free") else CONTRIBUTOR_PRICE
        plan.append(("enable", row, price))
    for row in rows:
        if is_managed(row["model"]) and row["model"] in exclude and row.get("enabled"):
            plan.append(("disable", row, None))

    new_list = [m for m in current if not is_managed(m)] + managed_ids
    env_changed = new_list != current

    if env_changed and default_model and default_model not in new_list:
        die("refusing to drop the default model %s from NIWARI_LLM_MODELS" % default_model)

    if not plan and not env_changed:
        print("model sync: no changes (managed: %s, excluded: %s)" %
              (", ".join(managed_ids) or "none", ", ".join(exclude) or "none"))
        return

    for action, row, price in plan:
        body = {"enabled": action == "enable"}
        note = ""
        if price is not None:
            body["input_price_per_million"] = price[0]
            body["output_price_per_million"] = price[1]
            note = " (price $%.2f/$%.2f)" % price
        print("model sync: %s%s %s on %s%s" %
              ("[dry-run] " if args.dry_run else "", action, row["model"], provider, note))
        if not args.dry_run:
            api(base, master, "PATCH",
                "/hosted-providers/%s/models/%s" % (urllib.parse.quote(provider), row["id"]),
                body)

    if not env_changed:
        if not args.dry_run:
            print("model sync: roster updated, gateway.env unchanged")
        return

    value = ",".join(new_list)
    print("model sync: %sNIWARI_LLM_MODELS -> %s" % ("[dry-run] " if args.dry_run else "", value))
    if args.dry_run:
        return
    rewrite_env_line(args.env_file, "NIWARI_LLM_MODELS", value)
    restart_niwari()


if __name__ == "__main__":
    main()
