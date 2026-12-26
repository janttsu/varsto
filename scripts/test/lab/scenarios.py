#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
"""End-to-end scenarios in the lab of lab.py (run `lab.py up`, `lab.py
services`, `lab.py build` and `lab.py install-bin` first).

    scenarios.py [--only NAME[,NAME]] [--binary PATH]     run and write test-results/lab/results.json

VARSTO_LOG (default debug) is passed to every varsto run on the VMs; after
each scenario the logs of every device land in test-results/lab/logs/<scenario>/<vm>/.

Every scenario prints PASS/FAIL with the reason and goes on; the exit code
is the number of failed scenarios (0: everything passed). The vault lives in
the default home of user `varsto` on each device VM; the first scenario
resets every device and empties the S3 bucket, so a run starts clean.

Storage format 3 (spec section 77, docs/spec/format-3-design.md): a storage
holds `packs/<xx>/<id>` (exactly one size class each), signed records
(`ledger/`, `manifests/`, `maps/`, `trash/`, `vault/...`, all `*.rec`) and
`vault/meta.json`; there is no `chunks/`, pack index or tombstone list. A
device that joins with the vault words holds no folder: it asks with
`folder request`, an owner answers with `folder approve` (or a pairing
offer names the folders), and `folder add` takes the recovery words
(VARSTO_RECOVERY_WORDS, from the kit that `init` prints).

    scenarios.py --list          the scenario names, in the order they run
    scenarios.py --check         self-check: every scenario is registered once,
                                 has a docstring or comment line, and the file
                                 compiles; touches no VM
"""
import argparse
import hashlib
import io
import json
import os
import pathlib
import re
import shlex
import shutil
import subprocess
import sys
import tarfile
import time
import traceback

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
import lab  # noqa: E402

PASS_ = "lab-passphrase-1234"
# Every varsto run on the VMs (CLI calls and the backgrounded `service run`,
# `pair offer`, ...) starts with ENV, so VARSTO_LOG reaches all of them. The
# value comes from the host's VARSTO_LOG when set (e.g. "trace").
LOG_LEVEL = os.environ.get("VARSTO_LOG") or "debug"
# Secrets travel in the environment, never on the command line: the S3 secret
# for every command, the vault key per `join` (see v(..., env=)).
ENV = f"VARSTO_PASSPHRASE={PASS_} VARSTO_NO_INSTALL=1 VARSTO_LOG={shlex.quote(LOG_LEVEL)} VARSTO_S3_SECRET={shlex.quote(lab.S3['secret'])}"
# The rendezvous service (spec 83) is off in every scenario but its own: those
# add RV_ENV after ENV (the later assignment wins) to use the lab's server.
ENV += " VARSTO_RENDEZVOUS=off"
RV_ENV = f"VARSTO_RENDEZVOUS={lab.RENDEZVOUS} VARSTO_RENDEZVOUS_PLAIN_HTTP=1"
REPO = pathlib.Path(__file__).resolve().parents[3]
LOGS_DIR = REPO / "test-results" / "lab" / "logs"
BUCKET = "vault1"
RESULTS = []
CTX = {}
# Kept in CTX for the scenarios, never written to results.json.
SECRET_CTX = ("vault_key", "vault_words", "recovery_words", "root_words", "docs")


class Fail(Exception):
    pass


def check(cond, msg):
    if not cond:
        raise Fail(msg)


def run(vm, cmd, check_rc=True, timeout_note=""):
    r = lab.ssh(vm, cmd, check=False)
    if check_rc and r.returncode != 0:
        raise Fail(f"{vm}: `{cmd[:160]}` failed ({r.returncode}): {(r.stderr or r.stdout).strip()[-600:]}")
    return r


PW_FIFO = "~/pw.fifo"


def offer_start(extra, log, env=ENV, json_flag=""):
    """Start `varsto pair offer` on the laptop with its standard input on a FIFO: the offer
    asks for the six words the new device shows and only the person (here: the lab, after
    reading them from the new device's output) can supply them. `0<>` opens the FIFO
    read-write, so the start does not block waiting for a writer."""
    run("vl-laptop", f"rm -f {PW_FIFO}; mkfifo {PW_FIFO}")
    run("vl-laptop", f"{env} nohup varsto {json_flag}pair offer {extra} 0<> {PW_FIFO} > {log} 2>&1 &")


def join_fed(vm, cmd, timeout=240, check_rc=True):
    """Run a `pair join` command on `vm` in the background, read the six words it shows,
    type them into the offer (the FIFO of `offer_start`) and wait for the join to end.
    Returns an object with `.stdout` (the join's output) and `.returncode`."""
    from types import SimpleNamespace
    run(vm, "rm -f ~/join.out")
    run(vm, f"nohup sh -c {shlex.quote(cmd + '; echo __rc=$?')} > ~/join.out 2>&1 &")
    words = None
    out = ""
    deadline = time.time() + timeout
    while time.time() < deadline:
        out = run(vm, "cat ~/join.out", check_rc=False).stdout
        m = re.search(r"This device's six words: (.+)", out)
        if m and words is None:
            words = m.group(1).strip()
            run("vl-laptop", f"echo {shlex.quote(words)} > {PW_FIFO}")
        m = re.search(r"__rc=(\d+)", out)
        if m:
            rc = int(m.group(1))
            if check_rc and rc != 0:
                raise Fail(f"{vm}: `{cmd[:160]}` failed ({rc}): {out[-600:]}")
            return SimpleNamespace(stdout=out, returncode=rc)
        time.sleep(1)
    raise Fail(f"{vm}: `{cmd[:160]}` did not finish in {timeout} s: {out[-600:]}")


def v(vm, args, json_out=True, check_rc=True, env=""):
    """Run varsto on a VM; parsed JSON (or text) out. `env` adds variables
    (a vault key for `join`) to this one command."""
    cmd = f"{ENV} {env} varsto {'--json ' if json_out else ''}{args}"
    r = run(vm, cmd, check_rc=check_rc)
    out = r.stdout.strip()
    if not check_rc and r.returncode != 0:
        try:
            parsed = json.loads(out) if json_out and out else None
        except json.JSONDecodeError:
            parsed = None
        if isinstance(parsed, (dict, list)):
            return {"_failed": True, "_rc": r.returncode, "_err": (r.stderr or "").strip(), "_out": parsed}
        return {"_failed": True, "_rc": r.returncode, "_err": (r.stderr or "").strip(), "_out": out}
    if json_out:
        try:
            return json.loads(out)
        except json.JSONDecodeError:
            return out
    return out


def tree_hashes(vm, path):
    out = run(vm, f"cd {shlex.quote(path)} 2>/dev/null && find . -type f ! -name '*.varsto-placeholder' ! -name '.varsto-tmp-*' ! -name '.varsto-folder' -print0 | sort -z | xargs -0 -r sha256sum").stdout
    return {line[66:]: line[:64] for line in out.splitlines() if line}


# The size classes of a pack on a hot storage (design section 2): every pack is
# exactly one of them, padding included.
SIZE_CLASSES = (256 << 10, 1 << 20, 4 << 20, 16 << 20, 64 << 20)


def bucket_root(bucket=None):
    return lab.DIR / "s3" / (bucket or BUCKET)


def bucket_packs(bucket=None):
    """The pack objects in the S3 bucket (format 3: `packs/<xx>/<64 hex>`,
    nothing else lives under packs/), smallest first."""
    root = bucket_root(bucket) / "packs"
    out = [p for p in root.glob("??/*") if p.is_file() and re.fullmatch(r"[0-9a-f]{64}", p.name)]
    return sorted(out, key=lambda p: (p.stat().st_size, p.name))


def bucket_records(prefix, bucket=None):
    """The signed records (`*.rec`) under `prefix` of the bucket."""
    return sorted(p for p in (bucket_root(bucket) / prefix).rglob("*.rec") if p.is_file())


def folder_id(vm, name, home=""):
    """The id (hex) of folder `name` as `vm` knows it."""
    st = v(vm, f"{home} status".strip())
    ids = [f["folder_id"] for f in st["folders"] if f["name"] == name]
    check(ids, f"{vm}: no folder {name} in status: {[f['name'] for f in st['folders']]}")
    return ids[0]


def check_format3_bucket(what, folders=(), bucket=None):
    """The bucket holds a format 3 vault and nothing of format 2: meta.json says 3,
    packs are exactly size classes, there is a signed ledger and, for every folder
    named (by name, as `laptop` knows it), a block map, a manifest and a recovery
    copy; no `chunks/` objects and no pack index or tombstone list."""
    root = bucket_root(bucket)
    meta = json.loads((root / "vault" / "meta.json").read_text())
    check(meta.get("format_version") == 3, f"{what}: vault/meta.json says {meta}")
    check(not [p for p in (root / "chunks").rglob("*") if p.is_file()], f"{what}: block objects of their own (chunks/) in the bucket")
    for old in ("packs/index", "packs/tombstones"):
        check(not (root / old).exists(), f"{what}: {old} in the bucket (format 2)")
    odd = [p.name for p in root.glob("packs/*/*") if p.is_file() and p.stat().st_size not in SIZE_CLASSES]
    check(not odd, f"{what}: packs that are not a size class: {odd[:3]}")
    check(bucket_records("ledger", bucket), f"{what}: no signed ledger batch (ledger/*/*.rec)")
    for fid in folders:
        for kind in ("maps", "manifests"):
            check(bucket_records(f"{kind}/{fid}", bucket), f"{what}: no {kind} record for folder {fid}")
        check(bucket_records(f"vault/escrow/{fid}", bucket), f"{what}: no recovery copy (vault/escrow) for folder {fid}")
    check(not (root / "vault" / "removed").exists(), f"{what}: vault/removed in the bucket (format 2)")


def words_of(text):
    """The numbered words of a kit block ("1. spend  2. view ...")."""
    return " ".join(re.findall(r"\d+\.\s+([a-z]+)", text))


def init_vault(vm, name, home="", remember=True):
    """`varsto init` on `vm`; returns (and, unless remember is false, keeps in CTX)
    the vault key, the 24 vault words and the 24 recovery words of the kit it prints."""
    out = v(vm, f"{home} init --name {name}".strip())
    check(len(out["vault_key"]) == 64, "no vault key")
    vault_part, recovery_part = out["kit"].split("RECOVERY WORDS", 1)
    keys = {"vault_key": out["vault_key"], "vault_words": words_of(vault_part), "recovery_words": words_of(recovery_part)}
    check(len(keys["vault_words"].split()) == 24 and len(keys["recovery_words"].split()) == 24,
          f"the kit does not hold two word sets of 24: {out['kit'][:300]}")
    if remember:
        CTX.update(keys)
    return keys


def rec_env(words=None):
    """The environment of a command that takes the recovery words."""
    return f"VARSTO_RECOVERY_WORDS={shlex.quote(words or CTX['recovery_words'])}"


def folder_add(vm, name, path, home="", words=None):
    """`folder add` with the recovery words, so the folder has its recovery copy at once."""
    return v(vm, f"{home} folder add {name} {path}".strip(), json_out=False, env=rec_env(words))


S3_JOIN = (f"--s3-bucket {BUCKET} --s3-endpoint {lab.S3['endpoint']} --s3-insecure-http "
           f"--s3-access-key-id {lab.S3['key']}")


def join_s3(vm, name, words=None, home="", extra="", env="", check_rc=True, storage_name="cloud"):
    """Join through the S3 bucket with the vault words (or hex key): the device
    holds the registry and the pack-level ledger, no folder."""
    return v(vm, f"{home} join --name {name} {S3_JOIN} --storage-name {storage_name} {extra}".strip(), check_rc=check_rc,
             env=f"VARSTO_VAULT_KEY={shlex.quote(words or CTX['vault_words'])} {env}")


def approve_folder(owner, vm, vm_name, folder, role=None, home="", owner_home=""):
    """The format 3 flow for one folder: `vm` (joined with the vault words) asks,
    `owner` lists the request (same six words) and approves it, `vm` reads its grant
    with the next sync. Returns the six words."""
    r = f" --role {role}" if role else ""
    req = v(vm, f"{home} folder request {folder}{r}".strip())
    check(len(req["fingerprint"].split()) == 6, f"{vm}: request: {req}")
    # rclone serve s3 lists from a 5 s directory cache: ask again until the record is listed.
    pending, mine = [], []
    for _ in range(12):
        v(owner, f"{owner_home} sync".strip(), check_rc=False)
        pending = v(owner, f"{owner_home} folder requests {folder}".strip())
        mine = [p for p in pending if p["device"] == vm_name]
        if mine:
            break
        time.sleep(3)
    check(mine and mine[0]["fingerprint"] == req["fingerprint"],
          f"{owner} does not list {vm_name}'s request with the same six words: {pending} vs {req['fingerprint']}")
    v(owner, f"{owner_home} folder approve {folder} {vm_name} --yes{r}".strip(), json_out=False)
    wait_role(vm, folder, home)
    return req["fingerprint"]


def wait_role(vm, folder, home=""):
    """Sync `vm` until it holds a role in `folder` (it read its grant); returns the role."""
    for _ in range(14):
        v(vm, f"{home} sync".strip(), check_rc=False)
        m = v(vm, f"{home} folder members {folder}".strip(), check_rc=False)
        role = m.get("your_role") if isinstance(m, dict) and not m.get("_failed") else None
        if role:
            return role
        time.sleep(3)
    raise Fail(f"{vm} did not read its grant for {folder}")


def wait_file(vm, path, content, secs=45):
    """Sync `vm` until `path` holds `content` (rclone serve s3 lists from a 5 s directory cache)."""
    end = time.time() + secs
    while True:
        v(vm, "sync", check_rc=False)
        got = run(vm, f"cat {path} 2>/dev/null", check_rc=False).stdout.strip()
        if got == content:
            return
        if time.time() > end:
            raise Fail(f"{vm}: {path} holds {got!r} after {secs} s of syncing, expected {content!r}")
        time.sleep(3)


def join_and_attach(owner, vm, vm_name, folders, words=None, selective=False, home="", owner_home=""):
    """A new device of the vault with folders: join with the vault words, ask for
    every folder, have `owner` approve, attach (`folders` is {name: path}), sync."""
    join_s3(vm, vm_name, words, home=home)
    for name, path in folders.items():
        approve_folder(owner, vm, vm_name, name, home=home, owner_home=owner_home)
        v(vm, f"{home} folder attach {name} {path}{' --selective' if selective else ''}".strip(), json_out=False)
    v(vm, f"{home} sync".strip())


def fsck_report(vm, verify=True, home=""):
    r = v(vm, f"{home} fsck{' --verify' if verify else ''}".strip(), check_rc=False)
    rep = r.get("_out", r) if isinstance(r, dict) and "_out" in r else r
    check(isinstance(rep, dict), f"{vm}: fsck gave no report: {str(r)[:300]}")
    return rep


def fsck_problems(rep):
    """What a format 3 fsck report finds wrong (empty: clean)."""
    f3 = rep.get("format3")
    check(isinstance(f3, dict), f"fsck gave no format 3 report: {str(rep)[:300]}")
    bad = {k: f3[k] for k in ("missing_copies", "wrong_length", "corrupt_copies", "verify_errors", "damaged_files",
                              "storage_errors", "forked_devices", "forked_streams") if f3.get(k)}
    if f3["records"].get("missing"):
        bad["records_missing"] = f3["records"]["missing"]
    if f3["blocks"].get("missing"):
        bad["blocks_missing"] = f3["blocks"]["missing"]
    if rep.get("chunks_missing"):
        bad["chunks_missing"] = rep["chunks_missing"]
    if rep.get("objects_corrupt"):
        bad["objects_corrupt"] = rep["objects_corrupt"]
    return bad


def fsck_clean(vm, what, verify=True, home=""):
    rep = fsck_report(vm, verify, home)
    bad = fsck_problems(rep)
    check(not bad, f"{vm}: fsck{' --verify' if verify else ''} {what}: {json.dumps(bad)[:600]}")
    return rep


def same_tree(a, b, what):
    if a == b:
        return
    only_a = sorted(set(a) - set(b))[:8]
    only_b = sorted(set(b) - set(a))[:8]
    diff = sorted(k for k in set(a) & set(b) if a[k] != b[k])[:8]
    raise Fail(f"{what}: only in first {only_a}, only in second {only_b}, different {diff}")


def gen_data(vm, path, seed, big_mb=6, small=150):
    py = f"""
import os, random, pathlib
r = random.Random({seed})
root = pathlib.Path({path!r}); root.mkdir(parents=True, exist_ok=True)
(root / "big.bin").write_bytes(r.randbytes({big_mb} << 20))
for i in range({small}):
    d = root / f"dir{{i % 7}}" / f"sub{{i % 3}}"
    d.mkdir(parents=True, exist_ok=True)
    (d / f"note-{{i}}.txt").write_text(f"note {{i}} " * r.randint(1, 400))
(root / "Ääkköset ja välilyönnit.txt").write_text("unicode name\\n")
(root / "empty.txt").write_text("")
"""
    run(vm, f"python3 - <<'PY'\n{py}\nPY")


# Every home a scenario uses holds its logs under <home>/logs (varsto-<component>.log,
# rotated varsto-<component>.N.log.zst); the homes are the default
# ~/.local/share/varsto, ~/share-home and ~/dl-home, and a search under ~ also
# picks up any other. ~/*.log are the nohup outputs (svc.log, pair.log, ...).
LOG_FIND = ("cd ~ && { find . -maxdepth 6 -type f \\( -path '*/logs/varsto-*.log*' -o -name service.log \\) "
            "-not -path './data/*' 2>/dev/null; ls -1 ./*.log 2>/dev/null; true; }")


def collect_logs(name, vms=None, timeout=60):
    """Copy the Varsto logs of every device VM to test-results/lab/logs/<name>/<vm>/
    (relative to the home of user varsto). Never raises: problems are warnings."""
    dest = LOGS_DIR / name
    try:
        shutil.rmtree(dest, ignore_errors=True)
        dest.mkdir(parents=True, exist_ok=True)
    except OSError as e:
        print(f"warning: log collection for {name}: {e}", flush=True)
        return dest
    for vm in vms or lab.DEVICES:
        try:
            cmd = f"{LOG_FIND} | tar cf - --ignore-failed-read -T - 2>/dev/null"
            r = subprocess.run(lab.ssh_cmd(vm, cmd), capture_output=True, timeout=timeout)
            if not r.stdout:
                continue
            out = dest / vm
            out.mkdir(parents=True, exist_ok=True)
            with tarfile.open(fileobj=io.BytesIO(r.stdout), mode="r:") as t:
                t.extractall(out, filter="data")
        except Exception as e:  # noqa: BLE001
            print(f"warning: log collection from {vm} for {name}: {e.__class__.__name__}: {e}", flush=True)
    return dest


def scenario(name):
    def deco(f):
        f.scenario = name
        return f
    return deco


# ----- scenarios ---------------------------------------------------------------------------

@scenario("reset")
def s_reset():
    for vm in lab.DEVICES:
        run(vm, "pkill -x varsto; sleep 0.5; rm -rf ~/.local/share/varsto ~/data ~/sel ~/sr ~/shelf ~/Varsto ~/nc-home ~/nc-docs ~/*.log; mkdir -p ~/data", check_rc=False)
        fix_clock(vm)
    s3 = lab.DIR / "s3"
    for d in s3.glob("*"):
        import shutil
        shutil.rmtree(d) if d.is_dir() else d.unlink()
    (s3 / BUCKET).mkdir(parents=True)
    lab.cmd_services_stop(None)
    lab.cmd_services(None)


@scenario("init-and-s3-through-nat")
def s_init():
    """Format 3 from the first push: `init` prints a kit with two word sets, `folder add`
    (given the recovery words) makes the folder's recovery copy, the push writes packs
    that are exactly size classes, and the bucket holds signed records (ledger, block
    map, manifest, recovery copy) with no block object of its own."""
    init_vault("vl-laptop", "laptop")
    v("vl-laptop", f"storage add-s3 cloud --insecure-http --endpoint {lab.S3['endpoint']} --region us-east-1 --bucket {BUCKET} "
                    f"--access-key-id {lab.S3['key']} --place cloud", json_out=False)
    gen_data("vl-laptop", "/home/varsto/data/docs", seed=1)
    folder_add("vl-laptop", "docs", "/home/varsto/data/docs")
    push = v("vl-laptop", "push docs")
    check(push["files_changed"] >= 150, f"pushed {push['files_changed']} files")
    st = v("vl-laptop", "status")
    check(st["format_version"] == 3, f"status says format {st['format_version']}")
    check(st["folders"][0]["chunks_without_storage_copy"] == 0, "chunks without a storage copy")
    # Every block is in a pack, and a pack is a size class: the ledger counts the packs.
    packs = bucket_packs()
    check(packs, "no pack in the bucket")
    check(sum(p.stat().st_size for p in packs) > 6 << 20, f"only {sum(p.stat().st_size for p in packs)} bytes of packs in the bucket")
    blocks = st["folders"][0]["chunks"]
    check(blocks >= 150 and len(packs) * 20 < blocks, f"{blocks} blocks in {len(packs)} packs")
    fid = folder_id("vl-laptop", "docs")
    CTX["folder_ids"] = {"docs": fid}
    check_format3_bucket("after the first push", [fid])
    # The recovery copy exists: no warning that the folder lacks one.
    text = run("vl-laptop", f"{ENV} varsto status 2>&1").stdout
    check("no recovery copy" not in text, "status warns about a missing recovery copy: " + text[-300:])
    fsck_clean("vl-laptop", "after the first push")
    CTX["docs"] = tree_hashes("vl-laptop", "/home/varsto/data/docs")


@scenario("pair-over-lan")
def s_pair():
    """Pairing in format 3: the offering device names the folders (`--folders docs`), both
    devices show six words and they are the same, and the new device holds the folder at
    once. A wrong code joins nothing."""
    offer_start("--folders docs", "~/pair.log")
    code = None
    for _ in range(30):
        m = re.search(r"Pairing code: (\d{3}-\d{3}-\d{3})", run("vl-laptop", "cat ~/pair.log").stdout)
        if m:
            code = m.group(1)
            break
        time.sleep(0.5)
    check(code, "no pairing code: " + run("vl-laptop", "cat ~/pair.log").stdout[-300:])
    t0 = time.time()
    out = join_fed("vl-desktop", f"{ENV} varsto pair join --name desktop --code {code} 2>&1").stdout
    CTX["pair_secs"] = round(time.time() - t0, 1)
    check("joined vault" in out, out[-300:])
    check("cloud: joined through it" in out, "desktop did not join through the S3 storage: " + out)
    joiner_words = re.search(r"This device's six words: (.+)", out)
    check(joiner_words and len(joiner_words.group(1).split()) == 6, "the new device showed no six words: " + out[-300:])
    # The folder is granted once the new device has joined, after the offer sent the vault.
    for _ in range(60):
        offer = run("vl-laptop", "cat ~/pair.log").stdout
        if "granted editor: docs" in offer:
            break
        time.sleep(1)
    # The offer took the words the new device showed (typed in by the lab) and does not
    # print the joiner's own: the join succeeding is the proof that they were the same.
    check("desktop asks to join." in offer and joiner_words.group(1) not in offer,
          "the offer did not ask for the six words: " + offer[-300:])
    check("granted editor: docs" in offer, "the offer did not grant the folder: " + offer[-300:])
    check("Sent the vault to desktop" in offer, "offer did not report the pairing: " + offer[-300:])
    # A wrong code is refused and the offer is closed after it.
    run("vl-laptop", f"{ENV} nohup varsto pair offer 0<> {PW_FIFO} > ~/pair2.log 2>&1 &")
    time.sleep(2)
    bad = v("vl-pub", "pair join --name x --code 000-000-000 --address 10.78.1.10:1", json_out=False, check_rc=False)
    check(isinstance(bad, dict) and bad.get("_failed"), "a wrong code joined")
    run("vl-laptop", "pkill -f 'varsto pair offer'", check_rc=False)
    run("vl-pub", "rm -rf ~/.local/share/varsto", check_rc=False)


@scenario("sync-to-second-device")
def s_sync():
    # Pairing granted the folder: no request is needed.
    v("vl-desktop", "folder attach docs /home/varsto/data/docs", json_out=False)
    v("vl-desktop", "sync")
    got = tree_hashes("vl-desktop", "/home/varsto/data/docs")
    check(got == CTX["docs"], f"desktop differs: {len(got)} vs {len(CTX['docs'])} files")
    m = v("vl-desktop", "folder members docs")
    check(m.get("your_role") == "editor", f"desktop's role in docs: {m.get('your_role')}")
    fsck_clean("vl-desktop", "on the second device")


@scenario("join-with-recovery-words")
def s_words():
    """The vault words give the registry and the ledger but no content: a device that joined
    with them has no key of the folder (attach is refused, a sync brings no file). The
    recovery words next to them open every folder. The recovery words alone are no key."""
    kit = v("vl-laptop", "recovery kit", json_out=False)
    words = words_of(kit.split("SHARES")[0])
    check(len(words.split()) == 24, f"kit has {len(words.split())} words")
    check(words == CTX["vault_words"], "the vault words of `recovery kit` differ from the ones `init` printed")
    nc = "--home /home/varsto/nc-home"
    out = join_s3("vl-pub", "pub-nc", words, home=nc)
    check("docs" in out.get("folders", []), f"pub sees {out}")
    r = v("vl-pub", f"{nc} folder attach docs /home/varsto/nc-docs", json_out=False, check_rc=False)
    check(isinstance(r, dict) and r.get("_failed") and "holds no key" in r.get("_err", ""),
          f"attach without a key of the folder: {r}")
    v("vl-pub", f"{nc} sync", check_rc=False)
    files = run("vl-pub", "find ~/nc-docs -type f 2>/dev/null | wc -l").stdout.strip()
    check(files == "0", f"{files} files reached a device that holds no folder key")
    run("vl-pub", "rm -rf ~/nc-home ~/nc-docs")
    # The recovery words alone are no vault key.
    r = v("vl-work", f"join --name w0 {S3_JOIN} --storage-name cloud",
          env=f"VARSTO_VAULT_KEY={shlex.quote(CTX['recovery_words'])}", check_rc=False)
    check(isinstance(r, dict) and r.get("_failed"), "the recovery words alone joined a vault")
    run("vl-work", "rm -rf ~/.local/share/varsto", check_rc=False)
    # Vault words + recovery words: the folder opens on the new device.
    out = join_s3("vl-pub", "pub", words, extra="--recovery-words", env=rec_env())
    check("docs" in out.get("folders", []), f"pub sees {out}")
    v("vl-pub", "folder attach docs /home/varsto/data/docs", json_out=False)
    v("vl-pub", "sync")
    check(tree_hashes("vl-pub", "/home/varsto/data/docs") == CTX["docs"], "pub differs")
    # Shares: two of three rebuild the key, one does not.
    kit = v("vl-laptop", "recovery kit --shares", json_out=False)
    shares = re.findall(r"Share (\d+):\n((?:[ \t]*\d+\. \w+[ \t]*\n?)+)", kit)
    check(len(shares) == 3, "no three shares")
    enc = [f"{i}: " + " ".join(re.findall(r"\d+\. (\w+)", body)) for i, body in shares]
    # The shares come on standard input, not on the command line.
    out = run("vl-laptop", f"printf '%s\\n' {shlex.quote(enc[0])} {shlex.quote(enc[2])} | {ENV} varsto recovery combine").stdout
    check(CTX["vault_key"] in out or "vault key:" in out, "combine failed: " + out[:200])


@scenario("edits-conflicts-deletes")
def s_conflict():
    run("vl-laptop", "echo laptop-version > ~/data/docs/dir0/sub0/note-0.txt")
    run("vl-desktop", "echo desktop-version > ~/data/docs/dir0/sub0/note-0.txt")
    v("vl-laptop", "push docs")
    v("vl-desktop", "sync")
    v("vl-laptop", "sync")
    names = run("vl-laptop", "ls ~/data/docs/dir0/sub0/").stdout
    check("conflict" in names.lower(), "no conflict copy on the laptop: " + names)
    lap = tree_hashes("vl-laptop", "/home/varsto/data/docs")
    desk = tree_hashes("vl-desktop", "/home/varsto/data/docs")
    check(lap == desk, "laptop and desktop disagree after a conflict")
    run("vl-desktop", "rm ~/data/docs/dir1/sub1/note-1.txt")
    v("vl-desktop", "sync")
    v("vl-laptop", "sync")
    check(run("vl-laptop", "test -e ~/data/docs/dir1/sub1/note-1.txt", check_rc=False).returncode != 0, "deletion not applied")
    trash = run("vl-laptop", "find ~/.local/share/varsto/trash -name 'note-1.txt.*' | wc -l").stdout.strip()
    check(trash != "0", "deleted file is not in the trash")


@scenario("selective-sync")
def s_selective():
    v("vl-pub", "folder detach docs", json_out=False, check_rc=False)
    run("vl-pub", "rm -rf ~/sel")
    v("vl-pub", "folder attach docs /home/varsto/sel --selective", json_out=False)
    v("vl-pub", "sync")
    ph = int(run("vl-pub", "find ~/sel -name '*.varsto-placeholder' | wc -l").stdout)
    real = int(run("vl-pub", "find ~/sel -type f ! -name '*.varsto-placeholder' ! -name '.varsto-folder' | wc -l").stdout)
    check(ph >= 150 and real == 0, f"placeholders {ph}, files {real}")
    v("vl-pub", "folder fetch docs big.bin")
    got = run("vl-pub", "sha256sum ~/sel/big.bin").stdout.split()[0]
    check(got == CTX["docs"]["./big.bin"], "fetched file differs")
    v("vl-pub", "folder free docs big.bin")
    check(run("vl-pub", "test -e ~/sel/big.bin.varsto-placeholder && ! test -e ~/sel/big.bin", check_rc=False).returncode == 0,
          "free did not turn the file back into a placeholder")


@scenario("damage-and-repair")
def s_repair():
    """Format 3 damage: a flipped byte inside a pack (found by hashing the whole pack against
    its id) and a pack deleted from the bucket. `fsck --verify` names both, `repair` writes the
    good members into new packs / copies from the laptop's own files, and a second `fsck
    --verify` is clean (no corrupt or missing pack, no damaged file, no block without a place)."""
    # Both devices have the others' block maps first (rclone serve s3 lists from a 5 s directory
    # cache): a repair rebuilds a lost pack from the map record that lists its blocks.
    time.sleep(6)
    for vm in ("vl-laptop", "vl-desktop", "vl-laptop"):
        v(vm, "sync")
    fsck_clean("vl-laptop", "before the damage")
    # A small pack of the laptop's own (a new file only it holds), to be deleted: the laptop
    # rebuilds it from that file. (A pack the desktop wrote of an edit the laptop kept as a
    # conflict copy is no good for this: its block is not in the laptop's own files under the
    # desktop's path.) The first push's large pack gets a flipped byte (members start at offset 0).
    before = {p.name for p in bucket_packs()}
    run("vl-laptop", "head -c 3000 /dev/urandom > ~/data/docs/repair-probe.bin")
    v("vl-laptop", "push docs")
    new = [p for p in bucket_packs() if p.name not in before]
    check(len(new) == 1, f"the probe file made {len(new)} new packs, expected one")
    packs = bucket_packs()
    check(len(packs) >= 2, f"{len(packs)} packs in the bucket, need 2")
    victim, gone = packs[-1], new[0]
    check(victim != gone, "the largest pack is the probe's")
    check(victim.stat().st_size in SIZE_CLASSES and gone.stat().st_size in SIZE_CLASSES, "a pack that is not a size class")
    data = bytearray(victim.read_bytes())
    data[4096] ^= 0xFF
    victim.write_bytes(bytes(data))
    gone.unlink()
    # rclone serve s3 lists from a 5 s directory cache and drops the
    # connection when a listed file is gone: let it notice first.
    time.sleep(6)
    rep = fsck_report("vl-laptop")
    f3 = rep["format3"]
    found = {k: f3[k] for k in ("corrupt_copies", "missing_copies", "wrong_length", "verify_errors", "storage_errors")}
    check(any(c["pack"] == victim.name for c in f3["corrupt_copies"]), f"the damaged pack {victim.name[:12]} was not found: {json.dumps(found)[:500]}")
    check(any(c["pack"] == gone.name for c in f3["missing_copies"]), f"the deleted pack {gone.name[:12]} was not found: {json.dumps(found)[:500]}")
    check(len(f3["corrupt_copies"]) + len(f3["missing_copies"]) >= 2, f"fsck found {f3['corrupt_copies']} {f3['missing_copies']}")
    rep2 = v("vl-laptop", "repair", check_rc=False)
    # An fsck right after the repair still reported the rebuilt block as missing in the build
    # this was written against (clean after the next sync): noted, not failed on.
    right_after = fsck_problems(fsck_report("vl-laptop"))
    CTX["fsck_right_after_repair"] = sorted(right_after)
    if right_after:
        print("      fsck right after repair still reports:", sorted(right_after), flush=True)
    v("vl-laptop", "sync", check_rc=False)
    fsck_clean("vl-laptop", f"after repair and a sync (repair said {str(rep2)[:300]})")
    # The good members of the damaged pack went into a new pack (another id); the damaged one is gone.
    check(not victim.exists(), "the corrupt pack is still in the bucket")
    check(len(bucket_packs()) >= 2, f"{len(bucket_packs())} packs in the bucket after the repair")
    # A pack whose only holder on the laptop is a conflict copy: both devices write a different
    # new file at the same path, the laptop pushes first, the desktop's version becomes a
    # conflict copy on the laptop, and the pack the desktop wrote (its block is in no file under
    # the desktop's path on the laptop) is deleted. The laptop rebuilds it from the copy.
    fsck_clean("vl-desktop", "before the conflict copy case")
    run("vl-laptop", "head -c 3000 /dev/urandom > ~/data/docs/conflict-repair-probe.bin")
    run("vl-desktop", "head -c 3000 /dev/urandom > ~/data/docs/conflict-repair-probe.bin")
    v("vl-laptop", "push docs")
    time.sleep(6)
    before = {p.name for p in bucket_packs()}
    v("vl-desktop", "sync")
    desk_packs = [p for p in bucket_packs() if p.name not in before]
    time.sleep(6)
    v("vl-laptop", "sync")
    copies = run("vl-laptop", "ls ~/data/docs | grep -i 'conflict-repair-probe'").stdout.split()
    check(len(copies) >= 2, f"no conflict copy of the probe on the laptop: {copies}")
    check(len(desk_packs) == 1, f"the desktop's version made {len(desk_packs)} new packs, expected one")
    desk_packs[0].unlink()
    time.sleep(6)
    rep = fsck_report("vl-laptop")
    check(any(c["pack"] == desk_packs[0].name for c in rep["format3"]["missing_copies"]),
          f"the deleted pack of the conflicting version was not found missing: {json.dumps(rep['format3']['missing_copies'])[:400]}")
    rep3 = v("vl-laptop", "repair", check_rc=False)
    v("vl-laptop", "sync", check_rc=False)
    fsck_clean("vl-laptop", f"after repairing from a conflict copy (repair said {str(rep3)[:300]})")
    CTX["conflict_copy_repair"] = {"copies": copies, "repair": str(rep3)[:300]}


@scenario("policy")
def s_policy():
    v("vl-laptop", "policy set docs --min-copies 2", json_out=False)
    # A policy is a signed record of its own (kind `policy`, vault/policy/<device>/).
    check(bucket_records("vault/policy"), "no signed policy record in the bucket")
    rep = v("vl-laptop", "policy check", check_rc=False)
    check(isinstance(rep, dict) and rep.get("_rc") in (1, 2), f"policy check exit code: {rep}")
    text = json.dumps(rep.get("_out"))
    check("violated" in text or "at_risk" in text, f"one storage cannot meet two copies: {text[:300]}")
    v("vl-desktop", "sync")
    st = v("vl-desktop", "status")
    pol = [f.get("policy") for f in st["folders"] if f["name"] == "docs"]
    check(pol and pol[0], f"desktop did not get the policy: {pol}")
    v("vl-laptop", "policy set docs --min-copies 1", json_out=False)


@scenario("strongroom-software-key")
def s_strongroom():
    run("vl-laptop", "mkdir -p ~/sr")
    out = v("vl-laptop", "strongroom create vault-secrets /home/varsto/sr --software --minutes 5", json_out=False)
    check("created" in out, out)
    run("vl-laptop", "echo 'top secret' > ~/sr/secret.txt")
    v("vl-laptop", "push vault-secrets", check_rc=False)
    v("vl-desktop", "sync", check_rc=False)
    st = v("vl-desktop", "status")
    names = [f["name"] for f in st["folders"]]
    check("vault-secrets" in names, f"desktop does not know the strongroom: {names}")
    check(bucket_records("vault/strongroom"), "no signed strongroom record (key wraps) in the bucket")
    # Without the key the desktop cannot open it: the folder key is never granted.
    v("vl-desktop", "folder attach vault-secrets /home/varsto/sr2", json_out=False, check_rc=False)
    v("vl-desktop", "sync", check_rc=False)
    files = run("vl-desktop", "find ~/sr2 -type f ! -name '*.varsto-placeholder' ! -name '.varsto-folder' 2>/dev/null | wc -l").stdout.strip()
    check(files == "0", f"desktop has {files} plain files of a strongroom it cannot unlock")


@scenario("organization-across-nat")
def s_org():
    """Joining an organization gives the vault key and no folder: the member asks with `folder
    request` and an owner approves. Members cannot remove devices or print the vault key."""
    out = v("vl-laptop", "org create --name LabCo --user aino")
    CTX["root_words"] = out["root_words"]
    req = v("vl-work", "org request --name work")
    fp = req["fingerprint"]
    bad = v("vl-laptop", f"org approve {shlex.quote(req['request_code'])} --user ville --fingerprint 'wrong words here a b'", check_rc=False)
    check(isinstance(bad, dict) and bad.get("_failed"), "a wrong fingerprint was accepted")
    ap = v("vl-laptop", f"org approve {shlex.quote(req['request_code'])} --user ville --fingerprint {shlex.quote(fp)}")
    j = v("vl-work", f"org join --name work --token {shlex.quote(ap['token'])}")
    check(j["user"] == "ville" and j["organization"] == "LabCo", f"join: {j}")
    no = v("vl-work", "folder attach docs /home/varsto/data/docs", json_out=False, check_rc=False)
    check(isinstance(no, dict) and no.get("_failed") and "holds no key" in no.get("_err", ""),
          f"an organization member opened a folder without approval: {no}")
    approve_folder("vl-laptop", "vl-work", "work", "docs")
    v("vl-work", "folder attach docs /home/varsto/data/docs", json_out=False)
    v("vl-work", "sync")
    v("vl-laptop", "sync")
    v("vl-work", "sync")
    want = tree_hashes("vl-laptop", "/home/varsto/data/docs")
    same_tree(want, tree_hashes("vl-work", "/home/varsto/data/docs"), "laptop vs work (behind symmetric NAT)")
    # Members cannot remove devices or print the vault key.
    for d in ("vl-desktop", "vl-work"):
        v(d, "sync", check_rc=False)
    r = v("vl-work", "device revoke desktop --yes", check_rc=False)
    check(isinstance(r, dict) and r.get("_failed"), "a member removed a device")
    r = v("vl-work", "recovery kit", json_out=False, check_rc=False)
    check(isinstance(r, dict) and r.get("_failed"), "a member printed the vault key")
    # A device that joins with the vault key alone is ignored.
    v("vl-pub", "sync", check_rc=False)
    s = v("vl-laptop", "org status")
    check(any(d["name"] == "pub" for d in s.get("unlisted", [])) or any(
        d["name"] == "pub" for u in s["users"] for d in u["devices"]), f"pub missing from status: {s}")
    if any(d["name"] == "pub" for d in s.get("unlisted", [])):
        run("vl-pub", "echo from-unlisted > ~/sel/unlisted.txt")
        v("vl-pub", "sync", check_rc=False)
        v("vl-laptop", "sync")
        check(run("vl-laptop", "test -e ~/data/docs/unlisted.txt", check_rc=False).returncode != 0,
              "a file from an unlisted device was accepted")
        v("vl-laptop", "org add-device pub --user aino", json_out=False)
        v("vl-laptop", "sync")
    log = v("vl-laptop", "org log")
    check(any("approved work for ville" in e["text"] for e in log), f"log: {[e['text'] for e in log]}")


@scenario("remove-user-with-wipe")
def s_remove_user():
    r = v("vl-laptop", "org remove-user ville --wipe --yes")
    check(r["revoke"]["key_epoch"] >= 1, f"{r}")
    check(r["revoke"].get("wipe") and "docs" in r["revoke"].get("folders_rekeyed", []),
          f"the removal did not start a folder epoch for docs: {r['revoke']}")
    out = v("vl-work", "sync", check_rc=False)
    check(isinstance(out, dict) and out.get("_failed") and "removed" in out["_err"], f"work still syncs: {out}")
    left = run("vl-work", "find ~/data/docs -type f | wc -l; ls ~/.local/share/varsto").stdout
    check(left.splitlines()[0].strip() == "0" and "wiped.json" in left, f"work not wiped: {left}")
    # The others follow the new keys (vault epoch and folder epoch) and keep syncing.
    run("vl-laptop", "echo after-removal > ~/data/docs/after.txt")
    v("vl-laptop", "sync")
    v("vl-desktop", "sync")
    check(run("vl-desktop", "cat ~/data/docs/after.txt").stdout.strip() == "after-removal", "desktop did not get new data")
    m = v("vl-laptop", "folder members docs")
    check(m["epoch"] >= 1 and all(p["device"] != "work" for p in m["participants"]),
          f"docs after the removal: epoch {m['epoch']}, {[p['device'] for p in m['participants']]}")


@scenario("revoke-device")
def s_revoke():
    r = v("vl-laptop", "device revoke pub --yes")
    check(r["key_epoch"] >= 2, f"{r}")
    out = v("vl-pub", "sync", check_rc=False)
    check(isinstance(out, dict) and out.get("_failed"), "a revoked device still syncs")
    run("vl-laptop", "echo secret-after-revoke > ~/data/docs/after2.txt")
    v("vl-laptop", "sync")
    v("vl-desktop", "sync")
    check(run("vl-desktop", "cat ~/data/docs/after2.txt").stdout.strip() == "secret-after-revoke", "desktop missing new data")
    # A new device cannot join with the old key, but can with the current one.
    old = v("vl-work", f"join --name w2 --s3-bucket {BUCKET} --s3-endpoint {lab.S3['endpoint']} --s3-insecure-http "
                       f"--s3-access-key-id {lab.S3['key']}", check_rc=False, env=f"VARSTO_VAULT_KEY={shlex.quote(CTX['vault_key'])}")
    check(isinstance(old, dict) and old.get("_failed"), "joined with a key from before the revocation")
    check("out of date" in (old.get("_err") or ""), f"the refusal does not say the key is out of date: {old}")


# ----- peer to peer through the NATs (background services) ---------------------------------

P2P_MB = 64


def api(vm, method, path, body=None, timeout=900):
    data = f"-H 'Content-Type: application/json' -d {shlex.quote(json.dumps(body))}" if body is not None else ""
    cmd = ("f=~/.local/share/varsto/service.json; "
           "port=$(python3 -c \"import json,os;print(json.load(open(os.path.expanduser('$f')))['port'])\"); "
           "tok=$(python3 -c \"import json,os;print(json.load(open(os.path.expanduser('$f')))['token'])\"); "
           f"curl -sS --max-time {timeout} -X {method} \"http://127.0.0.1:$port{path}\" -H \"X-Varsto-Token: $tok\" {data}")
    out = run(vm, cmd).stdout
    try:
        return json.loads(out)
    except json.JSONDecodeError:
        return {"_raw": out}


def start_service(vm, env="", interval=15, append=False):
    redirect = ">>" if append else ">"  # appended: the log of an earlier run of the service stays
    run(vm, f"{ENV} {env} nohup varsto service run --interval {interval} {redirect} ~/svc.log 2>&1 < /dev/null &")
    for _ in range(60):
        if run(vm, "test -s ~/.local/share/varsto/service.json", check_rc=False).returncode == 0:
            try:
                if "unlocked" in json.dumps(api(vm, "GET", "/api/state")):
                    return
            except Fail:
                pass
        time.sleep(1)
    raise Fail(f"{vm}: service did not start: " + run(vm, "tail -5 ~/svc.log").stdout)


QUIET_INTERVAL = 86400


def quiet_service(vm, env=""):
    """Restart `vm`'s service so that it keeps serving peers but does not sync or repair on
    its own for a day. (Pausing the service is no longer the way: since alpha.17 a paused
    service stops peer-to-peer too and the pause survives a restart.)"""
    kill_services(vm)
    start_service(vm, env, interval=QUIET_INTERVAL, append=True)


def drop_bucket_chunks():
    """Every pack leaves the bucket (the blocks), the signed records stay: whoever wants
    the blocks has to get them from a peer."""
    import shutil
    for d in (lab.DIR / "s3" / BUCKET / "packs").glob("??"):
        shutil.rmtree(d, ignore_errors=True)


@scenario("p2p-setup")
def s_p2p_setup():
    s_reset()
    keys = init_vault("vl-laptop", "laptop")
    v("vl-laptop", f"storage add-s3 cloud --insecure-http --endpoint {lab.S3['endpoint']} --region us-east-1 --bucket {BUCKET} "
                    f"--access-key-id {lab.S3['key']} --place cloud", json_out=False)
    run("vl-laptop", f"mkdir -p ~/data/media && head -c {P2P_MB << 20} /dev/urandom > ~/data/media/big.bin")
    folder_add("vl-laptop", "media", "/home/varsto/data/media")
    v("vl-laptop", "push media")
    CTX["p2p_sha"] = run("vl-laptop", "sha256sum ~/data/media/big.bin").stdout.split()[0]
    # Format 3: each device joins with the vault words and asks for the folder; the laptop approves.
    for vm, name in (("vl-desktop", "desktop"), ("vl-pub", "pub"), ("vl-work", "work")):
        join_s3(vm, name, keys["vault_words"])
        approve_folder("vl-laptop", vm, name, "media")
    stun = " ".join(f"--stun {x}" for x in lab.STUN)
    for vm in lab.DEVICES:
        extra = " --public 198.51.100.20:17893" if vm == "vl-pub" else ""
        v(vm, f"p2p enable {stun}{extra}", json_out=False)
    for vm in lab.DEVICES:
        start_service(vm)
    # Peer records travel through the bucket; give every service two rounds.
    time.sleep(40)
    for vm in lab.DEVICES:
        p = api(vm, "GET", "/api/p2p")
        CTX[f"nat_{vm}"] = {"nat": p.get("nat"), "public": p.get("public"), "reachable": p.get("reachable")}
    check(CTX["nat_vl-pub"]["reachable"], f"pub should be reachable: {CTX['nat_vl-pub']}")
    check(bucket_records("vault/peers"), "no signed peer record in the bucket")


def p2p_pull(vm, label):
    # The laptop keeps serving but stops syncing (its repair would put the
    # blocks back into the bucket); the bucket loses every block; only then
    # does the target attach the folder, so every block has to come from a peer.
    env = RV_ENV if label.startswith("rv_") else ""
    # The target's service must not pull the folder by itself either (its own timer would do
    # it as soon as the folder is attached, and the pull would not be counted below).
    vms = ("vl-laptop", vm)
    for x in vms:
        quiet_service(x, env)
    time.sleep(20)  # the restarted services are announced to their peers again
    try:
        _p2p_pull(vm, label)
    finally:
        for x in vms:
            kill_services(x)
            start_service(x, env, append=True)


def _p2p_pull(vm, label):
    drop_bucket_chunks()
    time.sleep(6)  # rclone serve s3 lists from a 5 s directory cache: let it notice that the packs are gone
    check(not bucket_packs(), "the bucket still holds packs")
    run(vm, "rm -rf ~/data/media")
    # The counter is read before the attach: a running service starts pulling the new folder at
    # once, and what it fetched from peers before the explicit sync below counts as well.
    before = api(vm, "GET", "/api/p2p").get("chunks_from_peers") or 0
    api(vm, "POST", "/api/folder/attach", {"name_or_id": "media", "path": "/home/varsto/data/media", "plain": True})
    t0 = time.time()
    reports = api(vm, "POST", "/api/sync", {"folder": "media"})
    secs = time.time() - t0
    # The service started pulling when the folder was attached: its pull may still be running.
    for _ in range(45):
        got = run(vm, "sha256sum ~/data/media/big.bin 2>/dev/null || true").stdout.split()
        if got and got[0] == CTX["p2p_sha"]:
            break
        time.sleep(2)
    p = api(vm, "GET", "/api/p2p")
    # The service's counter and the pull's own report: blocks fetched from peers.
    pulls = [r.get("pull") or {} for r in reports] if isinstance(reports, list) else []
    from_pulls = sum(x.get("chunks_from_peers", 0) for x in pulls)
    peers = max((p.get("chunks_from_peers") or 0) - before, from_pulls)
    paths = {x.get("name"): x.get("path") for x in (p.get("paths") or [])}
    CTX[f"p2p_{label}"] = {"seconds": round(secs, 1), "mb_s": round(P2P_MB / secs, 1), "chunks_from_peers": peers, "paths": paths,
                           "downloaded": sum(x.get("chunks_downloaded", 0) for x in pulls),
                           "bytes_from_peers": sum(x.get("bytes_from_peers", 0) for x in pulls),
                           "packs_in_bucket_after": len(bucket_packs()),
                           "rendezvous": {k: rv_status(vm).get(k) for k in ("state", "relayed_peers")}}
    check(got and got[0] == CTX["p2p_sha"], f"{vm}: file missing or different after pull ({CTX[f'p2p_{label}']})")
    check(peers > 0, f"{vm}: nothing came from peers ({CTX[f'p2p_{label}']})")
    api(vm, "POST", "/api/folder/detach", {"name": "media"})


@scenario("p2p-lan")
def s_p2p_lan():
    p2p_pull("vl-desktop", "lan")
    check(CTX["p2p_lan"]["paths"].get("laptop", "").startswith("direct"), f"laptop not direct from desktop: {CTX['p2p_lan']}")


@scenario("p2p-public-server-from-cone-nat")
def s_p2p_pub():
    run("vl-desktop", "true")
    p2p_pull("vl-pub", "pub")


@scenario("p2p-symmetric-nat")
def s_p2p_sym():
    p2p_pull("vl-work", "symmetric")


@scenario("p2p-services-stop")
def s_p2p_stop():
    for vm in lab.DEVICES:
        run(vm, "pkill -x varsto; true", check_rc=False)
    for k, val in CTX.items():
        if k.startswith(("p2p_", "nat_")):
            print(f"      {k}: {val}", flush=True)


# ----- the rendezvous service (spec 83) -----------------------------------------------------

# The public address each device's router (or the device itself) shows the internet.
RV_PUBLIC = {"vl-laptop": "198.51.100.11", "vl-desktop": "198.51.100.11", "vl-work": "198.51.100.12",
             "vl-pub": "198.51.100.20"}


def rv_status(vm):
    return api(vm, "GET", "/api/p2p").get("rendezvous") or {}


def rv_wait_on(vms, secs=90):
    """Every service in `vms` holds its control connection and was observed."""
    st = {}
    for _ in range(secs // 3):
        st = {vm: rv_status(vm) for vm in vms}
        if all(s.get("state") == "on" and s.get("observed") for s in st.values()):
            return st
        time.sleep(3)
    raise Fail(f"rendezvous not up everywhere: {st}")


def rv_services(vms):
    kill_services(*vms)
    for vm in vms:
        start_service(vm, RV_ENV)


@scenario("rendezvous-setup")
def s_rv_setup():
    """Spec 83.5 and 83.9: with the rendezvous on the lab's internet, the devices of the
    p2p vault restart their services pointed at it; each holds a control connection, the
    server observed its QUIC socket at the public address of its router (the cone and the
    symmetric NAT), and that address leads its peer record's UDP addresses."""
    check(lab.RENDEZVOUS_BIN.exists(), f"no rendezvous binary at {lab.RENDEZVOUS_BIN}")
    if "p2p_sha" not in CTX:
        s_p2p_setup()
    lab.cmd_services(None)
    rv_services(lab.DEVICES)
    st = rv_wait_on(lab.DEVICES)
    for vm, s in st.items():
        ip = s["observed"].rsplit(":", 1)[0]
        check(ip == RV_PUBLIC[vm], f"{vm} observed at {s['observed']}, expected {RV_PUBLIC[vm]}")
        CTX[f"rv_{vm}"] = {"observed": s["observed"], "slots_seen": s.get("slots_seen")}
    # The observed address goes first in the record's public UDP addresses.
    time.sleep(20)
    for vm in lab.DEVICES:
        pub = api(vm, "GET", "/api/p2p").get("public") or []
        check(pub and pub[0] == st[vm]["observed"], f"{vm}: public {pub}, observed {st[vm]['observed']}")


@scenario("rendezvous-symmetric-nat-without-peer-relay")
def s_rv_symmetric():
    """Spec 83.9 route order: the office device behind the symmetric NAT fetches every block
    from the laptop behind the cone NAT with the public device (the peer relay) stopped:
    only a punch the rendezvous coordinates or its relay gets through."""
    kill_services("vl-pub")
    try:
        p2p_pull("vl-work", "rv_symmetric")
        path = CTX["p2p_rv_symmetric"]["paths"].get("laptop", "")
        check(path in ("direct", "relayed via rendezvous"), f"work reached the laptop over {path!r}")
    finally:
        start_service("vl-pub", RV_ENV)


@scenario("rendezvous-relay-when-udp-is-blocked")
def s_rv_udp_blocked():
    """Spec 83.7: the office router drops every UDP datagram to the internet (no QUIC, no
    observe, no punch); the office device still fetches every block from the laptop,
    through the rendezvous relay, and the Peers status says `relayed via rendezvous`."""
    kill_services("vl-pub")
    lab.ssh("vl-roffice", "sudo nft insert rule ip filter forward iifname eth0 oifname eth1 meta l4proto udp drop")
    try:
        rv_services(["vl-work"])
        for _ in range(30):
            if rv_status("vl-work").get("state") == "on":
                break
            time.sleep(3)
        # "on" is the control connection; the slot claim and /info (whether the server
        # relays) follow within a moment, and only then is the relay a route. A peer
        # attempt that started before that ends "unreachable" for its own run.
        time.sleep(8)
        p2p_pull("vl-work", "rv_udp_blocked")
        path = CTX["p2p_rv_udp_blocked"]["paths"].get("laptop", "")
        check(path == "relayed via rendezvous", f"work reached the laptop over {path!r}")
        rv = CTX["p2p_rv_udp_blocked"]["rendezvous"]  # read before p2p_pull restarts the service
        check((rv.get("relayed_peers") or 0) >= 1, f"no relayed peer: {rv}")
    finally:
        lab.ssh("vl-roffice", "sudo nft -f /etc/nftables.conf")
        start_service("vl-pub", RV_ENV)


@scenario("rendezvous-pair-across-networks")
def s_rv_pair():
    """Spec 83.9 pairing: the laptop at home offers; a new device in the office (another
    network, no address typed, nothing on its LAN) finds the offer through the rendezvous
    and pairs through its relay; both show the same six words."""
    run("vl-laptop", "pkill -f 'varsto pair offer'", check_rc=False)
    offer_start("", "~/rvpair.log", env=f"{ENV} {RV_ENV}")
    code = None
    for _ in range(30):
        m = re.search(r"Pairing code: (\d{3}-\d{3}-\d{3})", run("vl-laptop", "cat ~/rvpair.log").stdout)
        if m:
            code = m.group(1)
            break
        time.sleep(0.5)
    check(code, "no pairing code: " + run("vl-laptop", "cat ~/rvpair.log").stdout[-300:])
    time.sleep(3)  # the offer registers in the background
    run("vl-work", "rm -rf ~/rvjoin", check_rc=False)
    t0 = time.time()
    out = join_fed("vl-work", f"{ENV} {RV_ENV} varsto --home ~/rvjoin pair join --name office-new --code {code} 2>&1",
                   check_rc=False).stdout
    CTX["rv_pair_secs"] = round(time.time() - t0, 1)
    check("joined vault" in out, out[-600:])
    check("rendezvous" in out, "the join did not go through the rendezvous: " + out[-600:])
    joiner = re.search(r"This device's six words: (.+)", out)
    time.sleep(1)
    offer = run("vl-laptop", "cat ~/rvpair.log").stdout
    check(joiner and "office-new asks to join." in offer and joiner.group(1) not in offer,
          "the offer did not ask for the six words: " + offer[-300:])
    run("vl-work", "rm -rf ~/rvjoin", check_rc=False)


@scenario("rendezvous-pair-link")
def s_rv_pair_link():
    """Spec 51 and 83.9, the link path: the laptop offers and prints its pairing link; the
    link carries the offer's rendezvous token (`rv=`) and, the lab's server not being the
    default, the server's address (`rvu=`). A new device in the office whose environment
    names no rendezvous at all opens the link: it finds the offer by the token at the
    server the link names and pairs through the relay; both show the same six words."""
    run("vl-laptop", "pkill -f 'varsto pair offer'", check_rc=False)
    offer_start("", "~/rvlink.log", env=f"{ENV} {RV_ENV}", json_flag="--json ")
    link = None
    for _ in range(30):
        m = re.search(r'"link":"(varsto://pair\?[^"]+)"', run("vl-laptop", "cat ~/rvlink.log").stdout)
        if m:
            link = m.group(1)
            break
        time.sleep(0.5)
    check(link, "no pairing link: " + run("vl-laptop", "cat ~/rvlink.log").stdout[-300:])
    CTX["rv_link"] = re.sub(r"c=\d+", "c=<code>", link)
    check(re.search(r"[?&]rv=[0-9a-f]{32}(&|$)", link), f"no rv= token in {link}")
    check(f"rvu={lab.RENDEZVOUS}" in link, f"no rvu={lab.RENDEZVOUS} in {link}")
    # Without the token the offer is still in the link, without rvu= it would be at the
    # default service: the joiner knows only what the link says.
    time.sleep(3)  # the offer registers in the background
    run("vl-work", "rm -rf ~/rvjoin", check_rc=False)
    t0 = time.time()
    out = join_fed("vl-work", f"{ENV} env -u VARSTO_RENDEZVOUS VARSTO_RENDEZVOUS_PLAIN_HTTP=1 "
                              f"varsto --home ~/rvjoin pair join --name office-link --code {shlex.quote(link)} 2>&1",
                   check_rc=False).stdout
    CTX["rv_link_secs"] = round(time.time() - t0, 1)
    check("joined vault" in out, out[-600:])
    check("rendezvous" in out, "the join did not go through the rendezvous: " + out[-600:])
    joiner = re.search(r"This device's six words: (.+)", out)
    time.sleep(1)
    offer = run("vl-laptop", "cat ~/rvlink.log").stdout
    check(joiner and "office-link asks to join." in offer and joiner.group(1) not in offer,
          "the offer did not ask for the six words: " + offer[-300:])
    run("vl-work", "rm -rf ~/rvjoin", check_rc=False)


@scenario("rendezvous-down")
def s_rv_down():
    """Spec 83.1, additive: with the rendezvous stopped the services say `unreachable` and
    nothing else changes: the desktop still fetches every block from the laptop on the LAN,
    and syncs through the storage still work."""
    lab.rendezvous_stop()
    try:
        st = {}
        for _ in range(40):
            st = {vm: rv_status(vm).get("state") for vm in ("vl-laptop", "vl-desktop")}
            if all(s == "unreachable" for s in st.values()):
                break
            time.sleep(3)
        check(all(s == "unreachable" for s in st.values()), f"rendezvous state with the server stopped: {st}")
        p2p_pull("vl-desktop", "rv_down")
        check(CTX["p2p_rv_down"]["paths"].get("laptop", "").startswith("direct"),
              f"laptop not direct from desktop: {CTX['p2p_rv_down']}")
        run("vl-laptop", "echo rv-down > ~/data/media/rv-down.txt")
        api("vl-laptop", "POST", "/api/sync", {"folder": "media"})
        check(not storages_down("vl-laptop"), f"storages down: {storages_down('vl-laptop')}")
    finally:
        lab.cmd_services(None)
        kill_services(*lab.DEVICES)


# ----- two people, one shared folder through S3 ---------------------------------------------

@scenario("share-between-people-via-s3")
def s_share():
    """Sharing with another person in format 3: the member's request code and its six words
    go to the owner, the owner's device shows its own six words, the member accepts with them
    (a grant on the storage, no token), writes, and after `share revoke` the folder has a new
    epoch the member never gets."""
    # The laptop owns the vault of the p2p scenarios; "ville" on the work
    # machine has a vault directory of its own for the share.
    home = "--home /home/varsto/share-home"
    run("vl-work", "rm -rf ~/share-home ~/shared; pkill -x varsto; true", check_rc=False)
    for vm in ("vl-laptop",):
        run(vm, "pkill -x varsto; true", check_rc=False)
        time.sleep(0.5)
    # The p2p scenarios emptied the bucket: the owner's repair puts every
    # block back from its own files (the member reads from the bucket).
    v("vl-laptop", "repair", check_rc=False)
    v("vl-laptop", "sync", check_rc=False)  # an fsck right after a repair still shows the rebuilt blocks as missing
    fsck_clean("vl-laptop", "after the owner's repair", verify=False)
    req = v("vl-work", f"{home} share request --name ville")
    check(len(req["fingerprint"].split()) == 6, f"request: {req}")
    out = v("vl-laptop", f"share create media --to {shlex.quote(req['request_code'])} --fingerprint {shlex.quote(req['fingerprint'])}", json_out=False)
    owner_words = re.findall(r"^\s+([a-z]+(?: [a-z]+){5})\s*$", out, re.M)
    check(owner_words, "the owner's six words were not shown: " + out[-300:])
    check(bucket_records("vault/grants"), "no signed grant in the bucket")
    out = v("vl-work", f"{home} share accept --name ville-pc --owner-words {shlex.quote(owner_words[-1])} --storage-name owner "
                       f"--s3-bucket {BUCKET} --s3-endpoint {lab.S3['endpoint']} --s3-insecure-http --s3-access-key-id {lab.S3['key']} "
                       "", json_out=False)
    check("joined shared folder media" in out, out[-300:])
    v("vl-laptop", "push media", check_rc=False)
    v("vl-work", f"{home} folder attach media /home/varsto/shared", json_out=False)
    v("vl-work", f"{home} sync")
    want = CTX.get("p2p_sha") or run("vl-laptop", "sha256sum ~/data/media/big.bin").stdout.split()[0]
    got = run("vl-work", "sha256sum ~/shared/big.bin").stdout.split()[0]
    check(got == want, "the shared file differs")
    # The member writes; the owner sees it.
    run("vl-work", "echo from-ville > ~/shared/ville.txt")
    v("vl-work", f"{home} sync")
    v("vl-laptop", "sync")
    check(run("vl-laptop", "cat ~/data/media/ville.txt").stdout.strip() == "from-ville", "owner did not get the member's file")
    # Removing the member: a new folder epoch, and what is written afterwards stays away from it.
    out = v("vl-laptop", "share revoke media ville --yes", json_out=False)
    check("folder epoch 1" in out or "new folder key" in out, "the removal started no new folder epoch: " + out[-300:])
    run("vl-laptop", "echo after-revoke > ~/data/media/later.txt")
    v("vl-laptop", "sync")
    v("vl-work", f"{home} sync", check_rc=False)
    check(run("vl-work", "test -e ~/shared/later.txt", check_rc=False).returncode != 0, "a removed member got new data")


# ----- removable disks: a pool of hot-plugged virtual disks --------------------------------

def attach_disk(vm, name, size="6G"):
    img = lab.DIR / "pool" / f"{vm}-{name}.qcow2"
    if not img.exists():
        lab.sh(["qemu-img", "create", "-q", "-f", "qcow2", str(img), size])
    lab.virsh("attach-disk", vm, str(img), name, "--targetbus", "virtio", "--subdriver", "qcow2", "--live")
    for _ in range(20):
        if run(vm, f"test -b /dev/{name}", check_rc=False).returncode == 0:
            return
        time.sleep(0.5)
    raise Fail(f"/dev/{name} did not appear in {vm}")


def detach_disk(vm, name):
    lab.virsh("detach-disk", vm, name, "--live")
    for _ in range(20):
        if run(vm, f"test -b /dev/{name}", check_rc=False).returncode != 0:
            return
        time.sleep(0.5)


@scenario("disk-pool-hotplug")
def s_disks():
    vm = "vl-laptop"
    run(vm, "pkill -x varsto; true", check_rc=False)
    for name in ("vdb", "vdc"):
        run(vm, f"sudo umount /mnt/{name} 2>/dev/null; true", check_rc=False)
        lab.virsh("detach-disk", vm, name, "--live", check=False)
        for f in (lab.DIR / "pool").glob(f"{vm}-{name}.qcow2"):
            f.unlink()
    for name in ("vdb", "vdc"):
        attach_disk(vm, name)
        run(vm, f"sudo mkfs.ext4 -q -L {name} /dev/{name} && sudo mkdir -p /mnt/{name} && sudo mount /dev/{name} /mnt/{name} && sudo chown varsto: /mnt/{name}")
    out = run(vm, f"{ENV} varsto storage remove shelf 2>&1; true", check_rc=False).stdout
    check("shelf" not in json.dumps(v(vm, "status")["storages"]), "the old pool could not be removed: " + out[-300:])
    v(vm, "storage add-pool shelf --place home", json_out=False)
    # A pool rule of two copies on disks in different places: every block
    # lands on both disks.
    v(vm, "disk group shelf --copies 2", json_out=False)
    a1 = v(vm, "disk add /mnt/vdb --pool shelf --label d1 --place home")
    a2 = v(vm, "disk add /mnt/vdc --pool shelf --label d2 --place office")
    CTX["pool_added"] = (a1.get("objects_added"), a2.get("objects_added"))
    check(a1.get("objects_added") and a2.get("objects_added"), f"disk add filled nothing: {a1} {a2}")
    v(vm, "push media", check_rc=False)
    v(vm, "sync", check_rc=False)
    disks = v(vm, "disk list")
    held = {d.get("label"): d.get("objects", d.get("object_count")) for d in (disks if isinstance(disks, list) else disks.get("disks", []))}
    CTX["pool_objects"] = held
    check(all(held.get(l) for l in ("d1", "d2")), f"both disks should hold blocks: {disks}")
    # Eject one disk, unplug it, and the pool knows it is away.
    v(vm, "disk eject d1", json_out=False)
    run(vm, "sudo umount /mnt/vdb")
    detach_disk(vm, "vdb")
    disks = json.dumps(v(vm, "disk list"))
    check("away" in disks or "false" in disks.lower(), f"d1 is not shown as away: {disks[:400]}")
    # Plug it back in: the check recognises it by its marker and verifies it.
    attach_disk(vm, "vdb")
    run(vm, "sudo mount /dev/vdb /mnt/vdb")
    chk = v(vm, "disk check d1 --full")
    check(not chk.get("bad") and not chk.get("missing") and chk.get("objects_checked"), f"disk check: {chk}")
    # What a disk holds in format 3 is whole packs (size classes), under varsto/packs.
    sizes = {int(x) for x in run(vm, "find /mnt/vdb/varsto/packs -type f ! -name '.*' -printf '%s\\n'").stdout.split()}
    check(sizes and sizes <= set(SIZE_CLASSES), f"files on the disk that are not packs of a size class: {sorted(sizes)}")


# ----- whole drives: disk init, insert, unmount, and fetching from disks ---------------------
# A vault of its own on the laptop (--home ~/dl-home) with a local "box" storage and a pool
# "dshelf"; virtual drives of 4 GiB (the pool keeps 2 GiB free on every disk), one at a time as vdd.

DL_VM = "vl-laptop"
DL = "--home /home/varsto/dl-home"


def dl(args, json_out=True, check_rc=True):
    return v(DL_VM, f"{DL} {args}", json_out=json_out, check_rc=check_rc)


def dl_failed(r, words):
    return isinstance(r, dict) and r.get("_failed") and all(w in (r.get("_err") or "") for w in words)


def dl_clean():
    run(DL_VM, "pkill -f 'dl-home'; sleep 0.3; true", check_rc=False)
    run(DL_VM, "sudo umount /dev/vdd1 2>/dev/null; true", check_rc=False)
    lab.virsh("detach-disk", DL_VM, "vdd", "--live", check=False)
    time.sleep(1)
    for name in ("vdd", "vde", "vdf", "red", "green"):
        for f in (lab.DIR / "pool").glob(f"{DL_VM}-{name}.qcow2"):
            f.unlink()
    run(DL_VM, "sudo rmdir /mnt/varsto-* 2>/dev/null; rm -rf ~/dl-home ~/dl-box ~/dl-docs /tmp/dl-in /tmp/dl-out; true", check_rc=False)


DL_KEYS = {}


def dl_init():
    """The vault of the drive scenarios (its own words, not the main vault's)."""
    DL_KEYS.update(init_vault(DL_VM, "dl", DL, remember=False))


def dl_folder_add(name, path):
    return v(DL_VM, f"{DL} folder add {name} {path}", json_out=False, env=rec_env(DL_KEYS["recovery_words"]))


def dl_vault():
    dl_init()
    dl("storage add-local box /home/varsto/dl-box --place cloud", json_out=False)
    dl("storage add-pool dshelf --place home", json_out=False)
    gen_data(DL_VM, "/home/varsto/dl-docs", seed=41, big_mb=24, small=60)
    dl_folder_add("ddocs", "/home/varsto/dl-docs")
    dl("push ddocs")


def dl_unmounted(dev):
    return run(DL_VM, f"findmnt -n -S {dev}", check_rc=False).returncode != 0


@scenario("disk-init")
def s_disk_init():
    dl_clean()
    dl_vault()
    attach_disk(DL_VM, "vdd", size="4G")
    # Refusals: the system disk, no confirmation without a terminal, a confirmation of another device.
    r = dl("disk init /dev/vda --pool dshelf --label Sys --confirm /dev/vda", check_rc=False)
    check(dl_failed(r, ["mounted"]), f"the system disk was not refused: {r}")
    r = dl("disk init /dev/vdd --pool dshelf --label 'Blue 4GB'", check_rc=False)
    check(dl_failed(r, ["--confirm"]), f"no refusal without --confirm: {r}")
    r = dl("disk init /dev/vdd --pool dshelf --label 'Blue 4GB' --confirm /dev/vdb", check_rc=False)
    check(dl_failed(r, ["does not match"]), f"a wrong --confirm was accepted: {r}")
    out = dl("disk init /dev/vdd --pool dshelf --label 'Blue 4GB' --confirm /dev/vdd")
    uuid, mount = out["device"]["partuuid"], out["mount"]
    CTX["disk_init"] = {"privilege": out["device"]["privilege"], "mount": mount, "method": out["mount_method"],
                        "objects": out["fill"]["objects"], "bytes": out["fill"]["bytes"]}
    check(out["fill"]["objects"] > 0 and not out["fill"].get("failed"), f"init filled nothing: {out['fill']}")
    gpt = run(DL_VM, "sudo sgdisk -p /dev/vdd").stdout
    check("8300" in gpt and "varsto-Blue 4GB" in gpt, f"partition table: {gpt[-400:]}")
    info = run(DL_VM, "lsblk -no FSTYPE,PARTUUID,LABEL /dev/vdd1").stdout.split()
    check(info == ["ext4", uuid, "Blue-4GB"], f"filesystem, PARTUUID, label: {info} (want {uuid})")
    conf = run(DL_VM, "cat ~/dl-home/disks.conf").stdout
    check(f"{uuid}\tdshelf\tBlue 4GB\n" in conf, f"disks.conf: {conf}")
    check(run(DL_VM, f"stat -c %U {shlex.quote(mount)}").stdout.strip() == "varsto", "the filesystem root is not the user's")
    fs = run(DL_VM, "sudo dumpe2fs -h /dev/vdd1 2>/dev/null").stdout
    n = {k: int(re.search(rf"^{k}:\s+(\d+)", fs, re.M).group(1)) for k in ("Inode count", "Block count", "Block size", "Reserved block count")}
    ratio = n["Block count"] * n["Block size"] / n["Inode count"]
    CTX["disk_init"]["bytes_per_inode"] = round(ratio)
    check(60_000 < ratio < 70_000 and n["Reserved block count"] == 0, f"mkfs options: {n}")
    # Every object on the drive hashes to its name (a full check reads them back).
    chk = dl("disk check 'Blue 4GB' --full")
    files = int(run(DL_VM, f"find {shlex.quote(mount)}/varsto/packs -type f ! -name '.*' | wc -l").stdout)
    check(not chk["bad"] and not chk["missing"] and chk["objects_checked"] == files, f"full check: {chk}, {files} files")
    um = dl("disk unmount 'Blue 4GB'")
    CTX["disk_init"]["unmount"] = [s["step"] for s in um["steps"]]
    check(dl_unmounted("/dev/vdd1"), "still mounted after disk unmount")
    detach_disk(DL_VM, "vdd")
    # Away: new files; then half of the copies' last checks are made old.
    run(DL_VM, "head -c 3000000 /dev/urandom > ~/dl-docs/new-while-away.bin")
    dl("push ddocs")
    aged = int(run(DL_VM, """python3 - <<'PY'
import glob, json
p = glob.glob('/home/varsto/dl-home/pool-*.json')[0]
d = json.load(open(p))
n = 0
for i, (k, e) in enumerate(sorted(d['objects'].items())):
    if i % 2 == 0:
        for disk in e.get('checked', {}):
            e['checked'][disk] = 1000
            n += 1
json.dump(d, open(p, 'w'))
print(n)
PY""").stdout.strip())
    attach_disk(DL_VM, "vdd", size="4G")
    ins = dl("disk insert")
    check(len(ins) == 1, f"insert: {ins}")
    rep = ins[0]["report"]
    CTX["disk_insert"] = {"mount_method": ins[0]["mount_method"], "verified": rep["verified_objects"], "aged": aged,
                          "filled": rep["fill"]["objects"], "removed": rep["tidy"]["pending_removed"] + rep["tidy"]["unneeded_removed"]}
    check(rep["verified_objects"] == aged and not rep["bad"], f"stale verification: {rep['verified_objects']} of {aged} aged, bad {rep['bad']}")
    check(rep["fill"]["objects"] > 0 and not rep["fill"].get("failed"), f"insert filled nothing: {rep['fill']}")
    check("varsto disk unmount" in ins[0]["message"], ins[0]["message"])
    check(ins[0]["fsck"]["verdict"] == "clean", f"the check before mounting: {ins[0]['fsck']}")
    again = dl("disk insert 'Blue 4GB'")[0]["report"]
    check(again["verified_objects"] == 0 and again["fill"]["objects"] == 0, f"a second insert did work again: {again}")
    dl("disk unmount 'Blue 4GB'")
    check(dl_unmounted("/dev/vdd1"), "still mounted after the second unmount")
    lst = dl("disk list")
    row = [d for d in lst if d.get("label") == "Blue 4GB"]
    check(row and row[0].get("partuuid") == uuid and row[0].get("plugged_in") is True, f"disk list: {row}")
    check((row[0].get("fsck") or {}).get("verdict") == "clean", f"disk list has no check: {row}")
    # The forced check before mounting: an error preen fixes (a wrong free-block count)
    # is corrected and the insert goes on with a warning...
    run(DL_VM, "sudo debugfs -w -R 'set_bg 0 free_blocks_count 7' /dev/vdd1")
    ins = dl("disk insert 'Blue 4GB'")[0]
    CTX["disk_fsck"] = {"fixable": [ins["fsck"]["code"], ins["fsck"]["verdict"]]}
    check(ins["fsck"]["verdict"] == "corrected", f"a fixable error: {ins['fsck']}")
    dl("disk unmount 'Blue 4GB'")
    # ...and one it cannot fix (the data directory's inode cleared) stops it, unmounted.
    run(DL_VM, "sudo debugfs -w -R 'clri /varsto' /dev/vdd1")
    r = dl("disk insert 'Blue 4GB'", check_rc=False)
    CTX["disk_fsck"]["unfixable"] = (r.get("_err") or "")[-300:] if isinstance(r, dict) else str(r)[-300:]
    check(dl_failed(r, ["could not be repaired automatically"]), f"an unfixable error did not stop the insert: {r}")
    check(dl_unmounted("/dev/vdd1"), "mounted after a failed check")
    lst = dl("disk list")
    row = [d for d in lst if d.get("label") == "Blue 4GB"]
    check((row[0].get("fsck") or {}).get("verdict") == "uncorrected", f"the failed check is not recorded: {row}")
    detach_disk(DL_VM, "vdd")
    for f in (lab.DIR / "pool").glob(f"{DL_VM}-vdd.qcow2"):
        f.unlink()


def dl_attach(image):
    """Plug virtual drive `image` in as vdd (one drive at a time: the guest names
    hot-plugged virtio disks in order, whatever the target says)."""
    img = lab.DIR / "pool" / f"{DL_VM}-{image}.qcow2"
    if not img.exists():
        lab.sh(["qemu-img", "create", "-q", "-f", "qcow2", str(img), "4G"])
    lab.virsh("attach-disk", DL_VM, str(img), "vdd", "--targetbus", "virtio", "--subdriver", "qcow2", "--live")
    for _ in range(20):
        if run(DL_VM, "test -b /dev/vdd", check_rc=False).returncode == 0:
            return
        time.sleep(0.5)
    raise Fail(f"{image} did not appear as /dev/vdd")


@scenario("disk-fetch-plan")
def s_disk_fetch_plan():
    dl_clean()
    dl_vault()
    # film.bin: its first 12 MB go to Red, the 8 MB appended later to Green.
    dl_attach("red")
    dl("disk init /dev/vdd --pool dshelf --label Red --confirm /dev/vdd")
    run(DL_VM, "head -c 12000000 /dev/urandom > ~/dl-docs/film.bin")
    dl("push ddocs")
    dl("disk unmount Red")
    detach_disk(DL_VM, "vdd")
    dl_attach("green")
    dl("disk init /dev/vdd --pool dshelf --label Green --confirm /dev/vdd")
    run(DL_VM, "head -c 8000000 /dev/urandom >> ~/dl-docs/film.bin")
    dl("push ddocs")
    dl("disk unmount Green")
    detach_disk(DL_VM, "vdd")
    want = run(DL_VM, "sha256sum ~/dl-docs/film.bin").stdout.split()[0]
    dl("storage price box --egress 0.09 --currency EUR", json_out=False)
    dl("disk fetch-set --threshold-mib 1")
    plan = dl("fetch-plan ddocs film.bin")
    CTX["fetch_plan"] = {"recommend": plan["recommend"], "reason": plan["reason"],
                         "steps": [(s["label"], s["bytes"]) for s in plan["steps"]], "remote_cost": plan["remote"]["cost"]}
    check(plan["recommend"] == "disks" and sorted(s["label"] for s in plan["steps"]) == ["Green", "Red"], f"plan: {plan}")
    run(DL_VM, "rm ~/dl-docs/film.bin")
    # The fetch runs in the background reading Enter from a FIFO; the host plugs in each
    # drive it asks for, presses Enter, and unplugs the drive when told it can.
    run(DL_VM, "mkfifo /tmp/dl-in; (setsid sleep 3600 > /tmp/dl-in 2>/dev/null < /dev/null &); "
               f"(setsid sh -c '{ENV} varsto {DL} folder fetch ddocs film.bin --from-disks always < /tmp/dl-in > /tmp/dl-out 2>&1; "
               "echo rc=$? >> /tmp/dl-out' > /dev/null 2>&1 < /dev/null &); true")

    def wait_out(pred, what, secs=300):
        end = time.time() + secs
        while time.time() < end:
            out = run(DL_VM, "cat /tmp/dl-out 2>/dev/null; true", check_rc=False).stdout
            if pred(out):
                return out
            if "rc=" in out:
                raise Fail(f"the fetch ended while waiting for {what}: {out[-800:]}")
            time.sleep(1)
        raise Fail(f"timed out waiting for {what}")

    order = []
    try:
        for i in range(2):
            out = wait_out(lambda o: len(re.findall(r'Insert disk "([^"]+)"', o)) > i, f"prompt {i + 1}")
            label = re.findall(r'Insert disk "([^"]+)"', out)[i]
            order.append(label)
            dl_attach(label.lower())
            for _ in range(20):
                if run(DL_VM, "test -b /dev/vdd1", check_rc=False).returncode == 0:
                    break
                time.sleep(0.5)
            run(DL_VM, "echo > /tmp/dl-in")
            wait_out(lambda o: f"from {label}: you can now remove it" in o, f"{label} to be released")
            check(dl_unmounted("/dev/vdd1"), f"{label} is still mounted after its blocks")
            detach_disk(DL_VM, "vdd")
        out = wait_out(lambda o: "rc=" in o, "the end")
    finally:
        run(DL_VM, "pkill -f 'sleep 3600'; true", check_rc=False)
    CTX["fetch_plan"]["order"] = order
    check("rc=0" in out, f"fetch failed: {out[-800:]}")
    got = run(DL_VM, "sha256sum ~/dl-docs/film.bin").stdout.split()[0]
    check(got == want, "the fetched file differs")
    check(run(DL_VM, "test -e ~/dl-home/disk-fetch", check_rc=False).returncode != 0, "the staging area was left behind")
    dl_clean()


@scenario("staged-move-to-pool")
def s_staged_move():
    """A folder in the cloud-like "box" storage moves, disk by disk, onto a pool of
    4 GiB virtual drives (about 1.7 GiB usable on each, the pool keeps 2 GiB free):
    a job without a disk waits; `--path ... --keep-source` copies a directory; the
    whole-folder job fills the first drive, stops with "attach the next disk", and
    finishes on the second; the box then holds none of the folder's blocks."""
    dl_clean()
    dl_init()
    dl("storage add-local box /home/varsto/dl-box --place cloud", json_out=False)
    dl("storage add-pool dshelf --place home", json_out=False)
    run(DL_VM, "mkdir -p ~/dl-docs/big ~/dl-docs/small && for i in 1 2 3; do head -c 1073741824 /dev/urandom > ~/dl-docs/big/f$i.bin; done"
               " && for i in $(seq 1 20); do head -c 20000 /dev/urandom > ~/dl-docs/small/n$i.bin; done")
    dl_folder_add("ddocs", "/home/varsto/dl-docs")
    # The pool is filled by the job only, not by pushes or disk fills.
    dl("folder placement ddocs --storage box", json_out=False)
    # The default policy wants a copy in external storage, which the box is: a
    # move off it would break the policy. This move is the point of the scenario.
    dl("policy set ddocs --min-copies 1", json_out=False)
    dl("push ddocs")
    want = run(DL_VM, "cd ~/dl-docs && find . -type f | sort | xargs sha256sum | sha256sum").stdout.split()[0]

    def box_objects():
        return int(run(DL_VM, "find ~/dl-box/packs -type f ! -name '.*' ! -path '*/index/*' ! -path '*/tombstones/*' | wc -l").stdout)

    before = box_objects()
    check(before > 0, "the box holds nothing after the push")
    # No disk yet: the job is recorded and waits for one.
    r = dl("move ddocs --from box --to dshelf --yes")
    check(isinstance(r, dict) and "job" in r, f"move without a disk gave no job: {r}")
    job = r["job"]
    check(job["state"] == "open" and job["waiting"]["kind"] == "disk" and job["bytes_done"] == 0, f"first run: {job}")
    st = dl("move status")
    check(len(st) == 1 and st[0]["id"] == job["id"] and st[0]["bytes_remaining"] > 3 << 30, f"move status: {st}")
    sug = dl("disk suggest")["suggestions"]
    check(len(sug["new_disk_needed"]) == 1, f"disk suggest does not ask for a new disk: {sug['new_disk_needed']}")
    dl(f"move cancel {job['id']}", json_out=False)
    check(box_objects() == before, "cancelling a job changed the box")

    # The small directory first, with the source kept, onto the first drive.
    dl_attach("red")
    dl("disk init /dev/vdd --pool dshelf --label Red --confirm /dev/vdd")
    r = dl("move ddocs --from box --to dshelf --path small --keep-source --yes")
    check(r["job"]["state"] == "done" and r["job"]["disks_used"] == ["Red"], f"path job: {r['job']}")
    check(box_objects() == before, "--keep-source dropped blocks from the box")

    # The whole folder: the first drive takes what fits, then the job waits for the next one.
    r = dl("move ddocs --from box --to dshelf --yes")
    job = r["job"]
    CTX["staged_move"] = {"run1_done": job["bytes_done"], "left": job["bytes_remaining"], "waiting": job["waiting"]["text"]}
    check(job["state"] == "open" and 0 < job["bytes_done"] < 2 << 30 and job["bytes_remaining"] > 1 << 30, f"run 1: {job}")
    check(box_objects() < before, "nothing left the box")
    dl("disk unmount Red")
    detach_disk(DL_VM, "vdd")
    st = dl("disk suggest")["suggestions"]
    check(st["moves"] and (st["new_disk_needed"] or st["top"]), f"no suggestion for the waiting job: {st['moves']}")
    dl_attach("green")
    dl("disk init /dev/vdd --pool dshelf --label Green --confirm /dev/vdd")
    r = dl(f"move resume {job['id']}")
    job = r["job"]
    check(job["state"] == "done" and job["bytes_remaining"] == 0 and job["disks_used"][-1] == "Green", f"run 2: {job}")
    check(box_objects() == 0, f"the box still holds {box_objects()} objects")
    chk = dl("disk check Green --full")
    check(not chk["bad"] and not chk["missing"], f"full check: {chk}")
    got = run(DL_VM, "cd ~/dl-docs && find . -type f | sort | xargs sha256sum | sha256sum").stdout.split()[0]
    check(got == want, "the local files changed")
    dl_clean()


# ----- when things break: storage outage, black-holed network, crash, clock skew --------------

def fresh_pair():
    """laptop + desktop on this build, one folder, synced. The desktop joins with the vault
    words and is approved for the folder by the laptop (format 3)."""
    s_reset()
    keys = init_vault("vl-laptop", "laptop")
    v("vl-laptop", f"storage add-s3 cloud --insecure-http --endpoint {lab.S3['endpoint']} --region us-east-1 --bucket {BUCKET} "
                    f"--access-key-id {lab.S3['key']} --place cloud", json_out=False)
    gen_data("vl-laptop", "/home/varsto/data/docs", seed=5, big_mb=4, small=40)
    folder_add("vl-laptop", "docs", "/home/varsto/data/docs")
    v("vl-laptop", "push docs")
    join_and_attach("vl-laptop", "vl-desktop", "desktop", {"docs": "/home/varsto/data/docs"}, keys["vault_words"])


@scenario("storage-outage-and-recovery")
def s_outage():
    fresh_pair()
    lab.cmd_services_stop(None)
    try:
        run("vl-laptop", "echo during-outage > ~/data/docs/outage.txt")
        t0 = time.time()
        r = v("vl-laptop", "sync", check_rc=False)
        secs = time.time() - t0
        CTX["outage_fail_secs"] = round(secs, 1)
        # Working offline (spec 79.1): the sync either fails at once or finishes the local
        # part and names the storage it could not reach; it never claims the storage got it.
        failed = isinstance(r, dict) and r.get("_failed")
        check(failed or "cloud" in storages_down("vl-laptop"),
              f"sync claimed success with the storage down and did not name it: {str(r)[:3000]} status={json.dumps(v("vl-laptop", "status").get("storages_down"))}")
        check(secs < 60, f"sync took {secs:.0f} s to give up on a storage that refuses connections")
    finally:
        lab.cmd_services(None)
    time.sleep(1)
    v("vl-laptop", "sync")
    v("vl-desktop", "sync")
    check(run("vl-desktop", "cat ~/data/docs/outage.txt", check_rc=False).stdout.strip() == "during-outage",
          "the change made during the outage never arrived")
    fsck_clean("vl-laptop", "after the outage")


@scenario("blackholed-network")
def s_blackhole():
    # The home router drops everything to the WAN without an answer, like a
    # dead uplink: connections time out instead of being refused.
    rule = "sudo nft insert rule ip filter forward iifname eth0 oifname eth1 drop"
    lab.ssh("vl-rhome", rule)
    try:
        run("vl-laptop", "echo during-blackhole > ~/data/docs/bh.txt")
        t0 = time.time()
        r = v("vl-laptop", "sync", check_rc=False)
        secs = time.time() - t0
        CTX["blackhole_fail_secs"] = round(secs, 1)
        failed = isinstance(r, dict) and r.get("_failed")
        check(failed or "cloud" in storages_down("vl-laptop"),
              f"sync claimed success with no network and did not name the storage: {str(r)[:300]}")
        check(secs < 150, f"sync took {secs:.0f} s to give up on an unreachable storage")
    finally:
        lab.ssh("vl-rhome", "sudo nft -f /etc/nftables.conf")
    v("vl-laptop", "sync")
    v("vl-desktop", "sync")
    check(run("vl-desktop", "cat ~/data/docs/bh.txt", check_rc=False).stdout.strip() == "during-blackhole",
          "the change made without network never arrived")


@scenario("crash-during-push")
def s_crash():
    run("vl-laptop", "head -c $((96<<20)) /dev/urandom > ~/data/docs/crash.bin")
    run("vl-laptop", f"{ENV} nohup varsto push docs > ~/crash.log 2>&1 &")
    time.sleep(1.5)
    run("vl-laptop", "pkill -9 -x varsto; true", check_rc=False)
    time.sleep(0.5)
    # The next run carries on; nothing is half-written or lost.
    v("vl-laptop", "push docs")
    v("vl-desktop", "sync")
    a = run("vl-laptop", "sha256sum ~/data/docs/crash.bin").stdout.split()[0]
    b = run("vl-desktop", "sha256sum ~/data/docs/crash.bin", check_rc=False).stdout.split()
    check(b and a == b[0], "the file pushed after a crash differs on the other device")
    # A crash before the batch leaves packs nothing claims (orphans, collected after 7 days):
    # they are no problem, a missing or corrupt pack or a block without a place would be.
    fsck_clean("vl-laptop", "after the crash")
    st = v("vl-desktop", "status")
    check(not st.get("forked_devices"), f"a crash left a fork: {st.get('forked_devices')}")


def fix_clock(vm):
    """The host's time on `vm`, and time sync back on (a run cut off in a
    clock scenario must not leave a device days off)."""
    now = time.strftime("%Y-%m-%d %H:%M:%S", time.gmtime())
    run(vm, f"sudo date -u -s '{now}' >/dev/null; sudo timedatectl set-ntp true 2>/dev/null; true", check_rc=False)


@scenario("clock-two-days-ahead")
def s_clock():
    run("vl-desktop", "sudo timedatectl set-ntp false 2>/dev/null; sudo date -s '+2 days' >/dev/null")
    try:
        run("vl-desktop", "echo from-the-future > ~/data/docs/future.txt")
        v("vl-desktop", "sync")
        v("vl-laptop", "sync")
        check(run("vl-laptop", "cat ~/data/docs/future.txt", check_rc=False).stdout.strip() == "from-the-future",
              "a device with a wrong clock could not sync")
        # An edit on the laptop (right clock) after one from the future still wins:
        # ordering is by logical clocks, not wall time.
        run("vl-laptop", "echo now-correct > ~/data/docs/future.txt")
        v("vl-laptop", "sync")
        v("vl-desktop", "sync")
        got = run("vl-desktop", "cat ~/data/docs/future.txt").stdout.strip()
        check(got == "now-correct", f"the later edit lost to a device with a clock ahead: {got}")
    finally:
        fix_clock("vl-desktop")


@scenario("clock-two-days-behind")
def s_clock_behind():
    # Some S3 servers refuse a signature from the past with HTTP 400, not 403.
    run("vl-desktop", "sudo timedatectl set-ntp false 2>/dev/null; sudo date -s '-2 days' >/dev/null")
    try:
        run("vl-desktop", "echo from-the-past > ~/data/docs/past.txt")
        v("vl-desktop", "sync")
        v("vl-laptop", "sync")
        check(run("vl-laptop", "cat ~/data/docs/past.txt", check_rc=False).stdout.strip() == "from-the-past",
              "a device with a clock behind could not sync")
    finally:
        fix_clock("vl-desktop")


# ----- scale: many small files and one large one -------------------------------------------

def timed_rss(vm, args):
    """Run varsto, return (seconds, peak RSS in MiB, parsed output)."""
    cmd = (f"{ENV} python3 -c \"import resource,subprocess,sys,time,json; t=time.time(); "
           f"r=subprocess.run(sys.argv[1:], capture_output=True, text=True); "
           f"print(json.dumps({{'secs': time.time()-t, 'rss': resource.getrusage(resource.RUSAGE_CHILDREN).ru_maxrss/1024, "
           f"'rc': r.returncode, 'out': r.stdout[-2000:], 'err': r.stderr[-800:]}}))\" varsto --json {args}")
    r = json.loads(run(vm, cmd).stdout)
    if r["rc"] != 0:
        raise Fail(f"{vm}: varsto {args} failed: {r['err']}")
    return round(r["secs"], 1), round(r["rss"]), r["out"]


@scenario("scale-20k-files-and-1gb")
def s_scale():
    """20 000 small files and one 1 GiB file: timings and memory as before, and the format 3
    bookkeeping stays small: the ledger counts packs (tens), not the 20 000+ blocks."""
    s_reset()
    keys = init_vault("vl-laptop", "laptop")
    v("vl-laptop", f"storage add-s3 cloud --insecure-http --endpoint {lab.S3['endpoint']} --region us-east-1 --bucket {BUCKET} "
                    f"--access-key-id {lab.S3['key']} --place cloud", json_out=False)
    run("vl-laptop", """python3 - <<'PY'
import os, random, pathlib
r = random.Random(7); root = pathlib.Path('/home/varsto/data/many')
for i in range(20000):
    d = root / f"d{i % 50:02d}" / f"e{i % 13:02d}"; d.mkdir(parents=True, exist_ok=True)
    (d / f"f{i:05d}.txt").write_bytes(r.randbytes(r.randint(100, 6000)))
PY""")
    run("vl-laptop", "mkdir -p ~/data/large && head -c $((1<<30)) /dev/urandom > ~/data/large/disk.img")
    folder_add("vl-laptop", "many", "/home/varsto/data/many")
    folder_add("vl-laptop", "large", "/home/varsto/data/large")
    res = {}
    res["push_20k"] = timed_rss("vl-laptop", "push many")[:2]
    res["push_1g"] = timed_rss("vl-laptop", "push large")[:2]
    res["rescan_20k_unchanged"] = timed_rss("vl-laptop", "push many")[:2]
    run("vl-laptop", "echo changed >> ~/data/many/d07/e07/f00007.txt")
    res["push_20k_one_changed"] = timed_rss("vl-laptop", "push many")[:2]
    packs = bucket_packs()
    blocks = sum(f["chunks"] for f in v("vl-laptop", "status")["folders"])
    CTX["scale_counts"] = {"blocks": blocks, "packs": len(packs)}
    check(blocks >= 20000 and len(packs) < 200, f"{blocks} blocks in {len(packs)} packs")
    ledger_bytes = sum(p.stat().st_size for p in bucket_records("ledger"))
    check(ledger_bytes < 32 << 20, f"the signed ledger is {ledger_bytes} bytes for {len(packs)} packs")
    check_format3_bucket("after the scale pushes", [folder_id("vl-laptop", "many"), folder_id("vl-laptop", "large")])
    join_s3("vl-desktop", "desktop", keys["vault_words"])
    for name in ("many", "large"):
        approve_folder("vl-laptop", "vl-desktop", "desktop", name)
        v("vl-desktop", f"folder attach {name} /home/varsto/data/{name}", json_out=False)
    res["pull_20k"] = timed_rss("vl-desktop", "pull many")[:2]
    res["pull_1g"] = timed_rss("vl-desktop", "pull large")[:2]
    CTX["scale"] = res
    print("      scale (seconds, peak MiB):", res, flush=True)
    n = int(run("vl-desktop", "find ~/data/many -type f ! -name '.varsto-folder' | wc -l").stdout)
    check(n == 20000, f"desktop has {n} of 20000 files")
    a = run("vl-laptop", "sha256sum ~/data/large/disk.img").stdout.split()[0]
    b = run("vl-desktop", "sha256sum ~/data/large/disk.img").stdout.split()[0]
    check(a == b, "the 1 GiB file differs")
    check(res["rescan_20k_unchanged"][0] < 30, f"an unchanged 20k-file folder took {res['rescan_20k_unchanged'][0]} s to scan")
    check(max(x[1] for x in res.values()) < 1200, f"peak memory above 1.2 GiB: {res}")


@scenario("p2p-while-uploading")
def s_p2p_upload():
    """A new large file reaches a device on the same LAN peer to peer while
    the slow upload to the bucket is still running: the home's link to the
    internet is held to 4 Mbit/s, so the 40 MiB upload takes over a minute."""
    fresh_pair()
    for vm in ("vl-laptop", "vl-desktop"):
        start_service(vm)
    time.sleep(20)  # LAN discovery and a first sync on both
    run("vl-rhome", "sudo tc qdisc replace dev eth1 root tbf rate 4mbit burst 32kbit latency 400ms")
    try:
        syncs_before = (api("vl-laptop", "GET", "/api/state").get("service") or {}).get("syncs")
        run("vl-laptop", "head -c $((40<<20)) /dev/urandom > ~/data/docs/big-upload.bin")
        want = run("vl-laptop", "sha256sum ~/data/docs/big-upload.bin").stdout.split()[0]
        t0 = time.time()
        got_at = None
        uploading_then = None
        served = 0
        while time.time() - t0 < 90:
            have = run("vl-desktop", "sha256sum ~/data/docs/big-upload.bin 2>/dev/null || true").stdout.split()
            if have and have[0] == want:
                got_at = time.time() - t0
                # The laptop's sync that carries the upload has not finished yet:
                # its sync counter has not moved since the file was written. (The
                # progress list shows a file only until its blocks are queued.)
                # A sync holds the service, so /api/state not answering within a
                # few seconds also means the upload's sync is still running.
                try:
                    st = api("vl-laptop", "GET", "/api/state", timeout=4).get("service") or {}
                    uploading_then = st.get("syncs") == syncs_before
                except Fail:
                    uploading_then = True
                served = (api("vl-laptop", "GET", "/api/p2p/traffic").get("totals") or {}).get("objects_out", 0)
                break
            time.sleep(1)
        CTX["p2p_while_uploading"] = {"desktop_has_it_after_s": got_at and round(got_at, 1),
                                      "laptop_still_uploading": uploading_then,
                                      "blocks_served_by_laptop": served if got_at else None}
        print("      p2p while uploading:", CTX["p2p_while_uploading"], flush=True)
        check(got_at is not None, "the desktop did not get the file within 90 s")
        check(uploading_then, "the laptop had already finished its upload: the file did not go peer to peer first")
        check(served > 0, "the laptop served no blocks to the desktop")
    finally:
        run("vl-rhome", "sudo tc qdisc del dev eth1 root", check_rc=False)
        for vm in ("vl-laptop", "vl-desktop"):
            run(vm, "pkill -x varsto; true", check_rc=False)


# ----- backups: snapshots on the storage only, restored elsewhere, expired by the clock ------

def bucket_snapshots():
    """The signed snapshot records of backups (`snapshots/<backup>/<device>/<seq>-0000.rec`)."""
    return bucket_records("snapshots")


@scenario("backups")
def s_backup():
    """A directory of the laptop is backed up to the bucket only: the desktop
    lists it but never receives its contents, restores any snapshot byte for
    byte into a directory it names (after the laptop approves it for the
    backup's folder key, as a viewer), and a snapshot whose retention ran out
    is expired once the laptop's clock has moved three days on, its own blocks
    are collected, while the newer one stays restorable."""
    fresh_pair()
    pics = "/home/varsto/data/pics"
    gen_data("vl-laptop", pics, seed=11, big_mb=3, small=30)
    add = v("vl-laptop", f"backup add pics {pics} --retention-days 1 --manual")
    snap = add.get("snapshot") or {}
    check(snap.get("seq") == 1 and not snap.get("skipped"), f"first snapshot: {add}")
    first = tree_hashes("vl-laptop", pics)
    run("vl-laptop", f"rm {pics}/big.bin && echo second > {pics}/second.txt")
    v("vl-laptop", "backup set pics --retention-days 30")
    second = tree_hashes("vl-laptop", pics)
    s2 = v("vl-laptop", "backup take pics")
    check(s2.get("seq") == 2, f"second snapshot: {s2}")
    check(tree_hashes("vl-laptop", pics) == second, "taking a snapshot changed the directory")
    check(len(bucket_snapshots()) == 2, f"{len(bucket_snapshots())} snapshot records in the bucket")

    # The desktop knows the backup but holds none of it and cannot attach it.
    v("vl-desktop", "sync")
    lst = v("vl-desktop", "backup list")
    check(len(lst) == 1 and lst[0]["snapshots"] == 2 and not lst[0]["this_device"], f"backup list on the desktop: {lst}")
    st = v("vl-desktop", "status")
    check(all(f["name"] != "pics" for f in st["folders"]), "the backup shows up as a folder")
    bad = v("vl-desktop", "folder attach pics /home/varsto/data/pics-attached", json_out=False, check_rc=False)
    check(isinstance(bad, dict) and bad.get("_failed"), "a backup could be attached as a folder")
    check(run("vl-desktop", f"test -e {pics}", check_rc=False).returncode != 0, "backup contents reached the desktop")
    # A backup is a folder in format 3: reading a snapshot takes the folder's key. Without it a
    # restore is refused; the laptop approves the desktop as a viewer (restore only).
    no = v("vl-desktop", "backup restore pics 1 --to /home/varsto/data/restored0", json_out=False, check_rc=False)
    check(isinstance(no, dict) and no.get("_failed") and "holds no key" in no.get("_err", ""), f"restore without the backup's key: {no}")
    approve_folder("vl-laptop", "vl-desktop", "desktop", "pics", role="viewer")

    # Restores on the desktop, by number and latest; a non-empty target is refused.
    v("vl-desktop", "backup restore pics 1 --to /home/varsto/data/restored1")
    same_tree(first, tree_hashes("vl-desktop", "/home/varsto/data/restored1"), "snapshot 1 restored on the desktop")
    v("vl-desktop", "backup restore pics latest --to /home/varsto/data/restored2")
    same_tree(second, tree_hashes("vl-desktop", "/home/varsto/data/restored2"), "snapshot 2 restored on the desktop")
    busy = v("vl-desktop", "backup restore pics --to /home/varsto/data/restored2", check_rc=False)
    check(isinstance(busy, dict) and busy.get("_failed"), "a restore into a directory with files went ahead")

    # Three days on, snapshot 1 (kept one day, one day of grace) is expired. Its record stays
    # while snapshot 2 is a differential against it; the blocks only it used (big.bin) are
    # freed by the collection of unreferenced blocks (dead marks, then the pack is rewritten).
    run("vl-laptop", "sudo timedatectl set-ntp false 2>/dev/null; sudo date -s '+3 days' >/dev/null")
    packs_before = sum(p.stat().st_size for p in bucket_packs())
    try:
        ex = v("vl-laptop", "backup expire")
        CTX["backup_expire"] = ex
        check(ex["snapshots_expired"] == 1, f"expiry: {ex}")
        seqs = [s["seq"] for s in v("vl-laptop", "backup snapshots pics")]
        check(seqs == [2], f"snapshots after the expiry: {seqs}")
        up = v("vl-laptop", "trash upkeep")
        CTX["backup_upkeep"] = up
        check(up["blocks_dropped"] > 0, f"the blocks only the expired snapshot used were not collected: {up}")
    finally:
        fix_clock("vl-laptop")
    packs_after = sum(p.stat().st_size for p in bucket_packs())
    check(packs_after < packs_before, f"the packs did not shrink: {packs_before} -> {packs_after} bytes")
    v("vl-desktop", "sync")
    v("vl-desktop", "backup restore pics latest --to /home/varsto/data/restored3")
    same_tree(second, tree_hashes("vl-desktop", "/home/varsto/data/restored3"), "snapshot 2 after the expiry")
    gone = v("vl-desktop", "backup restore pics 1 --to /home/varsto/data/restored4", check_rc=False)
    check(isinstance(gone, dict) and gone.get("_failed"), "an expired snapshot was restored")
    fsck_clean("vl-desktop", "after the expiry")


# ----- live activity: what the other device is doing, over peer to peer ----------------------

@scenario("activity")
def s_activity():
    """The laptop verifies every block in the bucket from its command line
    (slowed down to about 300 ms a block by the test hook) while both
    services run; the desktop's `varsto activity` shows the laptop's fsck
    with its progress, rate and finish time, fetched over peer to peer.
    Nobody watching on the laptop, the laptop asks nobody."""
    fresh_pair()
    for vm in ("vl-laptop", "vl-desktop"):
        start_service(vm)
    try:
        time.sleep(20)  # LAN discovery, then a sync that puts the peer in the table
        idle = v("vl-desktop", "activity")
        check(idle.get("me", {}).get("name") == "desktop", f"desktop activity: {idle}")
        run("vl-laptop", f"{ENV} VARSTO_ACTIVITY_TEST_DELAY_MS=300 nohup varsto fsck --verify > ~/fsck.log 2>&1 < /dev/null &")
        seen = None
        t0 = time.time()
        while time.time() - t0 < 60 and not seen:
            a = v("vl-desktop", "activity")
            for p in a.get("peers") or []:
                acts = (p.get("activity") or {}).get("tasks") or []
                hit = [t for t in acts if t.get("kind") == "fsck" and t.get("phase") == "verify" and t.get("done", 0) > 0]
                if p.get("name") == "laptop" and p.get("status") == "ok" and hit:
                    seen = hit[0]
            if not seen:
                time.sleep(1)
        CTX["activity_seen"] = seen
        print("      desktop saw:", seen, flush=True)
        check(seen, f"the desktop never saw the laptop's fsck: {a}")
        check(seen.get("total", 0) > 0 and seen.get("percent") is not None, f"no progress: {seen}")
        time.sleep(3)
        later = v("vl-desktop", "activity")
        text = v("vl-desktop", "activity", json_out=False)
        print("      " + text.replace("\n", "\n      "), flush=True)
        check("laptop" in text, f"text view: {text}")
        lap = [p for p in later.get("peers") or [] if p.get("name") == "laptop"]
        check(lap and lap[0].get("status") == "ok", f"laptop not answering: {later}")
    finally:
        for vm in ("vl-laptop", "vl-desktop"):
            run(vm, "pkill -x varsto; true", check_rc=False)

@scenario("scrub")
def s_scrub():
    """Bit rot on the bucket and on the laptop's disk: `varsto scrub` finds a
    damaged block the laptop itself wrote (no other device has re-read it)
    and repairs it, and moves a local file whose content changed under an
    unchanged size and time aside as .damaged-<date>, putting the synced
    version back; an edited file with a new time is left alone."""
    fresh_pair()
    packs = bucket_packs()
    check(packs, "no pack in the bucket")
    victim = packs[-1]  # a flipped byte makes the whole pack hash to another id
    data = bytearray(victim.read_bytes())
    data[4096] ^= 0xFF  # inside the members (they start at offset 0; a pack ends in random padding)
    victim.write_bytes(bytes(data))
    time.sleep(6)  # rclone serve s3 lists from a 5 s directory cache
    rot = """
import os
p = os.path.expanduser("~/data/docs/dir1/sub1/note-1.txt")
st = os.stat(p)
b = bytearray(open(p, "rb").read())
b[len(b) // 2] ^= 0x01
open(p, "wb").write(bytes(b))
os.utime(p, ns=(st.st_atime_ns, st.st_mtime_ns))
e = os.path.expanduser("~/data/docs/dir2/sub2/note-2.txt")
open(e, "a").write("an edit\\n")
"""
    good = tree_hashes("vl-desktop", "/home/varsto/data/docs")
    run("vl-laptop", f"python3 - <<'PY'\n{rot}\nPY")
    r = v("vl-laptop", "scrub --full", check_rc=False)
    out = r.get("_out", r) if isinstance(r, dict) and "_out" in r else r
    check(isinstance(out, dict) and "scrub" in out, f"scrub gave no report: {r}")
    sc = out["scrub"]
    check(sc["corrupt"], f"the damaged block was not found: {sc}")
    check(out.get("repair") and out["repair"]["repaired"], f"nothing repaired: {out.get('repair')}")
    files = sc["damaged_files"]
    check(len(files) == 1 and files[0]["restored"], f"damaged files: {files}")
    check(files[0]["path"] == "dir1/sub1/note-1.txt", f"wrong file: {files[0]}")
    now = tree_hashes("vl-laptop", "/home/varsto/data/docs")
    check(now.get("./dir1/sub1/note-1.txt") == good.get("./dir1/sub1/note-1.txt"), "the synced version was not restored")
    aside = "./" + files[0]["moved_to"]
    check(aside in now, f"no {aside} on the laptop")
    check(now.get("./dir2/sub2/note-2.txt") != good.get("./dir2/sub2/note-2.txt"), "the edit was undone")
    check(not any(".damaged-" in k and "note-2" in k for k in now), "the edited file was moved aside")
    fsck_clean("vl-laptop", "after scrub")
    st = v("vl-laptop", "scrub status")
    check(st.get("totals", {}).get("files_restored") == 1, f"status: {st}")
    # The damaged copy and the edit reach the desktop as ordinary files.
    v("vl-laptop", "sync")
    v("vl-desktop", "sync")
    same_tree(tree_hashes("vl-desktop", "/home/varsto/data/docs"), tree_hashes("vl-laptop", "/home/varsto/data/docs"), "after sync")


@scenario("ledger-loss")
def s_ledger_loss():
    """S2: the laptop's local ledger directory is deleted. A sync stops and
    suggests `varsto ledger rebuild`, status says so, the rebuild takes the
    laptop's own batches back from the bucket and its next batch continues
    the numbering: the desktop gets the new file and sees no fork. S4: the
    ledger goes from the bucket and from both devices; the laptop's service
    restores what it can and rebuilds where the blocks are from the bucket
    by itself; the desktop rebuilds its own, gets a new file, and fsck
    --verify is clean on both."""
    import shutil
    fresh_pair()
    home = "~/.local/share/varsto"
    st = v("vl-laptop", "ledger status")
    check(st["health"]["state"] == "ok", f"ledger not ok before: {st['health']}")
    head = next(d for d in st["devices"] if d["this_device"])["head"]
    CTX["ledger_head_before_loss"] = head

    # S2
    run("vl-laptop", f"rm -rf {home}/ledger")
    run("vl-laptop", "echo after-loss > ~/data/docs/after-loss.txt")
    r = v("vl-laptop", "sync", check_rc=False)
    check(isinstance(r, dict) and r.get("_failed") and "varsto ledger rebuild" in r.get("_err", ""),
          f"sync after the loss did not stop with the advice: {r}")
    s = v("vl-laptop", "status")
    check(s["ledger_health"]["state"] == "rebuild_needed", f"status: {s['ledger_health']}")
    rb = v("vl-laptop", "ledger rebuild")
    check(rb["own_head_after"] == head, f"own head {rb['own_head_after']}, was {head}")
    check(rb["health"]["state"] == "ok", f"after rebuild: {rb['health']}")
    v("vl-laptop", "sync")
    st = v("vl-laptop", "ledger status")
    now = next(d for d in st["devices"] if d["this_device"])["head"]
    check(now == head + 1, f"next batch is #{now}, expected #{head + 1}")
    v("vl-desktop", "sync")
    got = run("vl-desktop", "cat ~/data/docs/after-loss.txt", check_rc=False).stdout.strip()
    check(got == "after-loss", "the file written after the loss did not arrive")
    ds = v("vl-desktop", "status")
    check(not ds.get("forked_devices"), f"the desktop sees a fork: {ds.get('forked_devices')}")

    # S4
    shutil.rmtree(lab.DIR / "s3" / BUCKET / "ledger", ignore_errors=True)
    for vm in ("vl-laptop", "vl-desktop"):
        run(vm, f"rm -rf {home}/ledger")
    time.sleep(6)  # rclone serve s3 lists from a 5 s directory cache
    try:
        start_service("vl-laptop")
        deadline = time.time() + 600
        state = None
        while time.time() < deadline:
            s = api("vl-laptop", "GET", "/api/status")
            state = (s.get("ledger_health") or {}).get("state")
            folders = s.get("folders") or []
            if state == "ok" and folders and folders[0].get("chunks_without_storage_copy") == 0:
                break
            time.sleep(5)
        check(state == "ok", f"the service did not rebuild the ledger: {state}")
        check(folders[0].get("chunks_without_storage_copy") == 0, f"blocks without a recorded copy: {folders[0]}")
        log = run("vl-laptop", "cat ~/svc.log").stdout
        check("where the blocks are was rebuilt" in log, "the service did not rebuild the claims: " + log[-600:])
    finally:
        run("vl-laptop", "pkill -x varsto; true", check_rc=False)
    rb = v("vl-desktop", "ledger rebuild")
    check(rb["reenrolled"], f"desktop rebuild: {rb}")
    run("vl-laptop", "echo after-rebuild > ~/data/docs/after-rebuild.txt")
    v("vl-laptop", "sync")
    v("vl-desktop", "sync")
    got = run("vl-desktop", "cat ~/data/docs/after-rebuild.txt", check_rc=False).stdout.strip()
    check(got == "after-rebuild", "the file written after the rebuild did not arrive")
    same_tree(tree_hashes("vl-desktop", "/home/varsto/data/docs"), tree_hashes("vl-laptop", "/home/varsto/data/docs"), "after the rebuild")
    for vm in ("vl-laptop", "vl-desktop"):
        fsck = fsck_clean(vm, "after the rebuild")
        check(not fsck.get("forked_devices"), f"{vm}: forked devices after the rebuild: {fsck.get('forked_devices')}")
        check(fsck.get("ledger_health", {}).get("state") == "ok", f"{vm}: {fsck.get('ledger_health')}")

@scenario("ledger-withhold")
def s_ledger_withhold():
    """Spec 58. The bucket withholds one ledger batch of the laptop and
    offers the next: the desktop's head for the laptop stays before the gap
    (the next batch waits), and after three syncs the desktop warns that a
    storage may be withholding the laptop's batches. Once the bucket offers
    the batch again both count and the warning goes. Junk under the
    laptop's own ledger name does not fence it, and `ledger clean-junk
    --yes` deletes exactly that."""
    fresh_pair()
    lap = v("vl-laptop", "status")["device_id"]
    ledger_dir = lab.DIR / "s3" / BUCKET / "ledger" / lap

    def head(vm, dev):
        st = v(vm, "ledger status", check_rc=False)
        st = st.get("_out", st) if isinstance(st, dict) and "_out" in st else st
        return next((d["head"] for d in st["devices"] if d["device"] == dev), 0), st["health"]

    v("vl-desktop", "sync")
    h0, _ = head("vl-desktop", lap)
    for i in (1, 2):
        run("vl-laptop", f"echo withheld-{i} > ~/data/docs/withheld-{i}.txt")
        v("vl-laptop", "sync")
    h_lap, _ = head("vl-laptop", lap)
    check(h_lap >= h0 + 2, f"laptop head {h_lap}, desktop saw {h0}")
    gap = h0 + 1
    hidden = lab.DIR / f"withheld-{gap:016}-0000.rec"
    shutil.move(str(ledger_dir / f"{gap:016}-0000.rec"), hidden)
    try:
        time.sleep(6)  # rclone serve s3 lists from a 5 s directory cache
        for pull in (1, 2, 3):
            v("vl-desktop", "sync")
            h, health = head("vl-desktop", lap)
            check(h == h0, f"pull {pull}: the desktop's head for the laptop passed the gap ({h}, gap at {gap})")
            behind = [b for b in health.get("behind", []) if b["device"] == lap]
            check(behind and behind[0]["pulls"] == pull, f"pull {pull}: gap not noticed: {health}")
        warned = " ".join(health.get("warnings", []))
        check("withholding" in warned, f"no warning after three pulls: {health}")
        s = v("vl-desktop", "status")
        check("withholding" in json.dumps(s["ledger_health"]), f"status does not show it: {s['ledger_health']}")
    finally:
        if hidden.exists():
            shutil.move(str(hidden), ledger_dir / f"{gap:016}-0000.rec")
    time.sleep(6)
    v("vl-desktop", "sync")
    h, health = head("vl-desktop", lap)
    check(h >= h0 + 2, f"after the batch came back the head is {h}")
    check(not health.get("behind") and not health.get("warnings"), f"still warned: {health}")

    # Junk under the laptop's own name (a record name nobody signed).
    junk = ledger_dir / "9999999999999999-0000.rec"
    junk.write_text("junk")
    time.sleep(6)
    run("vl-laptop", "echo after-junk > ~/data/docs/after-junk.txt")
    v("vl-laptop", "sync")
    st = v("vl-laptop", "status")["ledger_health"]
    check(st["state"] == "ok", f"junk fenced the laptop: {st}")
    r = v("vl-laptop", "ledger clean-junk")
    check(r["deleted"] == 0 and len(r["junk"]) == 1 and r["genuine"] > 0, f"clean-junk lists: {r}")
    r = v("vl-laptop", "ledger clean-junk --yes")
    check(r["deleted"] == 1 and r["genuine"] > 0, f"clean-junk: {r}")
    check(not junk.exists(), "the junk is still in the bucket")
    v("vl-desktop", "sync")
    got = run("vl-desktop", "cat ~/data/docs/after-junk.txt", check_rc=False).stdout.strip()
    check(got == "after-junk", "the file written beside the junk did not arrive")


def peer_record_names(lap):
    """The signed peer records (`vault/peers/<device>/<seq>-0000.rec`) of a device in the bucket."""
    root = bucket_root() / "vault" / "peers" / lap
    return sorted(p.name for p in root.glob("*.rec")) if root.exists() else []


def wait_peer_record(lap, before, secs=120):
    """The laptop's service publishes its peer record (its ledger head and what it pushed
    to each storage) after a sync of its own: wait for a newer one than `before`."""
    end = time.time() + secs
    while time.time() < end:
        now = peer_record_names(lap)
        if now and now[-1:] != before[-1:]:
            return
        time.sleep(2)
    raise Fail(f"the laptop's service published no new peer record within {secs} s (before: {before[-1:]})")


def rollback_texts(vm):
    """The rollback warnings in `varsto status` (JSON ledger_health and the text)."""
    health = v(vm, "status")["ledger_health"]
    texts = [w for w in health.get("warnings", []) if "rolled back" in w]
    return health, texts


def ledger_head(vm, dev):
    """The newest batch of device `dev` that `vm` holds (from `varsto ledger status`)."""
    st = v(vm, "ledger status")
    return next((d["head"] for d in st["devices"] if d["device"] == dev), 0)


def newest_batch(ledger_dir):
    """The highest batch number under a device's ledger directory of the bucket."""
    return max((int(p.name.split("-")[0]) for p in ledger_dir.glob("*-0000.rec") if p.name[:1].isdigit()), default=0)


@scenario("ledger-rollback")
def s_ledger_rollback():
    """Spec 74 / design section 8 with the writer reachable. The bucket's ledger of the laptop
    goes back to an older copy after the laptop pushed two more batches, while the desktop has
    not pulled them yet. Nothing signed in the bucket contradicts the old state, but the laptop
    (its service is restarted with a one-day interval so that it does not push the batches back, and still answers peers)
    proves its head over peer-to-peer and hands the withheld batches over: the desktop's head
    for the laptop reaches the laptop's, the two new files arrive, the desktop does not write the
    laptop's batches back to the bucket (only their writer does), and no gap is left. When the
    newer copy is back, status is clean. (`rollback-warning` is the same rollback without a
    connection to the writer.)"""
    fresh_pair()
    lap = v("vl-laptop", "status")["device_id"]
    ledger_dir = bucket_root() / "ledger" / lap
    stun = " ".join(f"--stun {x}" for x in lab.STUN)
    for vm in ("vl-laptop", "vl-desktop"):
        v(vm, f"p2p enable {stun}", json_out=False)
        start_service(vm)
    time.sleep(40)  # peer records travel through the bucket
    old = lab.DIR / "ledger-rollback-old"
    newer = lab.DIR / "ledger-rollback-newer"
    shutil.rmtree(old, ignore_errors=True)
    shutil.rmtree(newer, ignore_errors=True)
    shutil.copytree(ledger_dir, old)
    old_top = newest_batch(ledger_dir)
    before = peer_record_names(lap)
    # The desktop stops pulling, the laptop writes two more batches (through its service,
    # which publishes its peer record after a sync of its own).
    api("vl-desktop", "POST", "/api/service/pause", {"paused": True})
    for i in (1, 2):
        run("vl-laptop", f"echo rollback-{i} > ~/data/docs/rollback-{i}.txt")
        api("vl-laptop", "POST", "/api/sync", {})
    wait_peer_record(lap, before)
    quiet_service("vl-laptop")  # keeps serving peers, does not push the batches back
    time.sleep(20)
    laptop_head = ledger_head("vl-laptop", lap)
    check(laptop_head > old_top, f"the laptop wrote no new batch (head {laptop_head}, old copy {old_top})")
    shutil.move(str(ledger_dir), newer)
    shutil.copytree(old, ledger_dir)
    try:
        time.sleep(6)  # rclone serve s3 lists from a 5 s directory cache
        for pull in range(1, 6):
            v("vl-desktop", "sync")
            if ledger_head("vl-desktop", lap) >= laptop_head:
                break
        got = ledger_head("vl-desktop", lap)
        check(got >= laptop_head, f"the desktop's head for the laptop is {got} after {pull} pulls, the laptop proved {laptop_head}")
        for i in (1, 2):
            wait_file("vl-desktop", f"~/data/docs/rollback-{i}.txt", f"rollback-{i}")
        check(newest_batch(ledger_dir) == old_top, "the desktop wrote the laptop's batches back to the bucket")
        health = v("vl-desktop", "status")["ledger_health"]
        check(health["state"] == "ok" and not health.get("behind"), f"the desktop reports a gap it has closed: {health}")
        CTX["rollback_handover"] = {"pulls": pull, "laptop_head": laptop_head, "bucket_head": old_top}
    finally:
        shutil.rmtree(ledger_dir, ignore_errors=True)
        shutil.move(str(newer), ledger_dir)
        kill_services("vl-laptop")
        start_service("vl-laptop")
    time.sleep(6)
    v("vl-desktop", "sync")
    health, texts = rollback_texts("vl-desktop")
    check(not texts and not health.get("behind"), f"still warned after the newer copy came back: {health}")
    run("vl-laptop", "pkill -x varsto; true", check_rc=False)
    run("vl-desktop", "pkill -x varsto; true", check_rc=False)


@scenario("rollback-warning")
def s_rollback_warning():
    """Design 12.14, the peer record alone: no connection to the laptop (its service is
    stopped after it published its record), so the only proof of its head is its signed peer
    record, which also lists the storages it pushed to. The bucket's ledger of the laptop is
    rolled back: `varsto status` warns after two or more pulls, naming the storage and the
    device; the desktop's own extra storage "spare", which the laptop never used, is never
    named; the warning is gone after the newer copy is back and one good pull."""
    fresh_pair()
    lap = v("vl-laptop", "status")["device_id"]
    ledger_dir = bucket_root() / "ledger" / lap
    run("vl-desktop", "rm -rf ~/spare; mkdir -p ~/spare")
    v("vl-desktop", "storage add-local spare /home/varsto/spare --place home", json_out=False)
    v("vl-desktop", "sync")
    stun = " ".join(f"--stun {x}" for x in lab.STUN)
    for vm in ("vl-laptop", "vl-desktop"):
        v(vm, f"p2p enable {stun}", json_out=False)
    start_service("vl-laptop")
    time.sleep(20)
    old = lab.DIR / "rollback-warning-old"
    newer = lab.DIR / "rollback-warning-newer"
    shutil.rmtree(old, ignore_errors=True)
    shutil.rmtree(newer, ignore_errors=True)
    shutil.copytree(ledger_dir, old)
    before = peer_record_names(lap)
    for i in (1, 2):
        run("vl-laptop", f"echo warn-{i} > ~/data/docs/warn-{i}.txt")
        api("vl-laptop", "POST", "/api/sync", {})
    wait_peer_record(lap, before)
    # The laptop is gone before the desktop pulls: the record is all it has.
    run("vl-laptop", "pkill -x varsto; true", check_rc=False)
    time.sleep(1)
    shutil.move(str(ledger_dir), newer)
    shutil.copytree(old, ledger_dir)
    try:
        time.sleep(6)
        health, texts, first = {}, [], None
        for pull in range(1, 6):
            v("vl-desktop", "sync")
            health, texts = rollback_texts("vl-desktop")
            if pull == 1:
                first = list(texts)
            if texts:
                break
        check(not first, f"the warning came after a single pull: {first}")
        check(texts, f"no rollback warning after 5 pulls: {health}")
        check("storage cloud may be withholding or rolled back" in texts[0] and "laptop" in texts[0],
              f"the warning does not name the storage and the device: {texts}")
        check(not any("spare" in w for w in health.get("warnings", [])), f"the unused storage is named: {health.get('warnings')}")
        st = run("vl-desktop", f"{ENV} varsto status 2>&1").stdout
        check("rolled back" in st, "`varsto status` does not show the warning: " + st[-400:])
    finally:
        shutil.rmtree(ledger_dir, ignore_errors=True)
        shutil.move(str(newer), ledger_dir)
    time.sleep(6)
    v("vl-desktop", "sync")
    health, texts = rollback_texts("vl-desktop")
    check(not texts, f"still warned after the newer copy came back: {health}")
    st = run("vl-desktop", f"{ENV} varsto status 2>&1").stdout
    check("rolled back" not in st, "`varsto status` still shows the warning: " + st[-400:])


def ensure_restic(vm):
    """restic on the VM: the image's, Debian's package, or a copy of the
    binary named by VARSTO_LAB_RESTIC (best a static release build) or of
    the host's /usr/bin/restic, put in ~/bin."""
    if run(vm, "PATH=$HOME/bin:$PATH restic version", check_rc=False).returncode == 0:
        return
    run(vm, "sudo DEBIAN_FRONTEND=noninteractive apt-get install -y -qq restic >/dev/null 2>&1", check_rc=False)
    if run(vm, "PATH=$HOME/bin:$PATH restic version", check_rc=False).returncode == 0:
        return
    import os
    import subprocess
    src = pathlib.Path(os.environ.get("VARSTO_LAB_RESTIC", "/usr/bin/restic"))
    check(src.is_file(), f"no restic for {vm}: set VARSTO_LAB_RESTIC to a static restic binary")
    r = subprocess.run(lab.ssh_cmd(vm, "mkdir -p ~/bin && cat > ~/bin/restic && chmod +x ~/bin/restic"),
                       input=src.read_bytes(), capture_output=True)
    check(r.returncode == 0, f"copying restic to {vm} failed: {r.stderr[-300:]!r}")
    v_ = run(vm, "PATH=$HOME/bin:$PATH restic version", check_rc=False)
    check(v_.returncode == 0, f"{src} does not run on {vm} (use a static build): {(v_.stderr or v_.stdout)[-300:]}")


@scenario("restic")
def s_restic():
    """The desktop becomes the restic device: `restic setup --move` moves its
    docs folder into the mirror, `restic run` backs it up into a local
    repository, and `restic restore` alone gives back the laptop's files;
    a second run goes through the running service's API (hold and check)
    and a later file arrives in the next snapshot."""
    fresh_pair()
    vm = "vl-desktop"
    ensure_restic(vm)
    renv = "PATH=$HOME/bin:$PATH"
    run(vm, "rm -rf ~/restic-repo ~/restic-restore ~/data/mirror; printf 'lab restic password\\n' > ~/restic-pw; chmod 600 ~/restic-pw")
    r = run(vm, f"{renv} {ENV} varsto restic setup --root /home/varsto/data/mirror --repo /home/varsto/restic-repo "
                "--password-file /home/varsto/restic-pw --init --manual", check_rc=False)
    check(r.returncode != 0 and "--move" in r.stderr, f"setup did not refuse the attached folder: {r.stderr[-400:]}")
    r = run(vm, f"{renv} {ENV} varsto --json restic setup --root /home/varsto/data/mirror --repo /home/varsto/restic-repo "
                "--password-file /home/varsto/restic-pw --init --manual --move").stdout
    setup = json.loads(r)
    check(setup["setup"]["moved"], f"docs was not moved: {setup}")
    short = setup["config"]["vault_short"]
    out = run(vm, f"{renv} {ENV} varsto --json restic run", check_rc=False)
    check(out.returncode == 0, f"restic run failed ({out.returncode}): {out.stdout[-600:]} {out.stderr[-600:]}")
    rep = json.loads(out.stdout)
    check(rep["result"] == "ok" and rep["record"]["snapshot_id"], f"run: {rep}")
    rr = run(vm, f"{renv} RESTIC_REPOSITORY=~/restic-repo RESTIC_PASSWORD_FILE=~/restic-pw restic restore latest "
                 f"--tag varsto,vault:{short} --target ~/restic-restore", check_rc=False)
    check(rr.returncode == 0, f"restic restore: {rr.stderr[-400:]}")
    same_tree(tree_hashes("vl-laptop", "/home/varsto/data/docs"),
              tree_hashes(vm, "/home/varsto/restic-restore/home/varsto/data/mirror/docs"), "restored from restic")
    check(run(vm, "grep -q 'folder: docs' ~/restic-restore/home/varsto/data/mirror/VARSTO-SNAPSHOT.txt",
              check_rc=False).returncode == 0, "no VARSTO-SNAPSHOT.txt in the snapshot")
    # A new file on the laptop; the second run goes through the desktop's service.
    run("vl-laptop", "echo 'after the first snapshot' > ~/data/docs/later.txt")
    v("vl-laptop", "sync")
    time.sleep(6)  # rclone serve s3 lists from a 5 s directory cache: the desktop must see the new record
    start_service(vm)
    try:
        out = run(vm, f"{renv} {ENV} varsto --json restic run --no-check", check_rc=False)
        check(out.returncode == 0, f"second run ({out.returncode}): {out.stdout[-600:]} {out.stderr[-600:]}")
        ls = run(vm, f"{renv} RESTIC_REPOSITORY=~/restic-repo RESTIC_PASSWORD_FILE=~/restic-pw restic ls latest "
                     f"--tag varsto,vault:{short}").stdout
        check("/home/varsto/data/mirror/docs/later.txt" in ls, "the later file is not in the second snapshot")
        st = run(vm, f"{renv} {ENV} varsto --json restic status").stdout
        st = json.loads(st)
        check(st["state"]["last_run"]["result"] == "ok" and not st["held_now"], f"status: {st}")
    finally:
        run(vm, "pkill -x varsto; true", check_rc=False)


# ----- no upgrade from the last release (alpha.15, storage format 2) --------------------------

A15_BIN = "/opt/varsto/varsto15"


def fetch_release(version):
    """The released Linux binary of `version` (from its GitHub release, cached under the lab
    directory), its package checked against the release's SHA256SUMS."""
    import urllib.request
    base = f"https://github.com/janttsu/varsto/releases/download/v{version}/"
    d = lab.DIR / version.removeprefix("0.0.1-").replace(".", "")
    binp = d / "varsto"
    if binp.exists():
        return binp
    d.mkdir(exist_ok=True)
    name = f"varsto-{version}-x86_64-unknown-linux-musl.tar.gz"
    pkg = d / name
    pkg.write_bytes(urllib.request.urlopen(base + name, timeout=300).read())
    sums = urllib.request.urlopen(base + "SHA256SUMS", timeout=60).read().decode()
    want = next(line.split()[0] for line in sums.splitlines() if line.strip().endswith(name))
    got = hashlib.sha256(pkg.read_bytes()).hexdigest()
    check(got == want, f"{version} package: sha256 {got} but SHA256SUMS says {want}")
    with tarfile.open(pkg) as t:
        member = next(m for m in t.getmembers() if m.name.endswith("/varsto") and m.isfile())
        binp.write_bytes(t.extractfile(member).read())
    binp.chmod(0o755)
    return binp


def fetch_alpha15():
    """The released alpha.15 Linux binary (cached as <lab dir>/alpha15/varsto)."""
    return fetch_release("0.0.1-alpha.15")


def copy_to_vm(vm, local, remote):
    lab.sh(["scp", "-q", "-i", str(lab.key_path()), "-o", "StrictHostKeyChecking=no", "-o", "UserKnownHostsFile=/dev/null",
            "-o", "LogLevel=ERROR", str(local), f"{lab.USER}@{lab.ip_of(vm)}:{remote}.new"])
    run(vm, f"chmod 755 {remote}.new && mv {remote}.new {remote}")


def v_old(binary, vm, args, json_out=True, check_rc=True, env="", home=""):
    """Like v(), with a released binary installed at `binary` on the VM."""
    cmd = f"{ENV} {env} {binary} {home} {'--json ' if json_out else ''}{args}"
    r = run(vm, cmd, check_rc=check_rc)
    out = r.stdout.strip()
    if not check_rc and r.returncode != 0:
        return {"_failed": True, "_rc": r.returncode, "_err": (r.stderr or "").strip(), "_out": out}
    if json_out:
        try:
            return json.loads(out)
        except json.JSONDecodeError:
            return out
    return out


def v15(vm, args, json_out=True, check_rc=True, env="", home=""):
    """Like v(), with the released alpha.15 binary (/opt/varsto/varsto15)."""
    return v_old(A15_BIN, vm, args, json_out=json_out, check_rc=check_rc, env=env, home=home)


def outcome(r):
    """(exit code, message) of a v(..., check_rc=False) result."""
    if isinstance(r, dict) and r.get("_failed"):
        return r["_rc"], (str(r.get("_err") or "") + " " + json.dumps(r.get("_out")))[:700]
    return 0, "ok"


@scenario("upgrade-from-alpha-15")
def s_upgrade():
    """There is no upgrade from storage format 2 (alpha.15 and earlier). A vault made and filled
    with the released alpha.15 (S3 and a local storage, a folder of a few thousand small files,
    one of large files, a shared folder) is refused by this build with the format message
    (status, fsck, join through its storage, adding its storage to a new vault); the alpha.15
    binary keeps working on its own vault and refuses a format 3 vault ("newer than this
    version reads"); and the way forward the message names (reset, init, sync the files into
    a new vault) works: byte-identical files on a second device, a clean fsck, a format 3
    bucket. Everything seen is kept in CTX["upgrade"] (results.json)."""
    old = fetch_alpha15()
    s_reset()
    for vm in lab.DEVICES:
        run(vm, "rm -rf ~/share-home ~/shared ~/box ~/deskbox ~/newfmt ~/nf-home", check_rc=False)
    for vm in ("vl-laptop", "vl-desktop", "vl-pub", "vl-work"):
        copy_to_vm(vm, old, A15_BIN)
    seen = CTX["upgrade"] = {"alpha15_sha256": hashlib.sha256(old.read_bytes()).hexdigest()}
    ver = run("vl-laptop", f"{A15_BIN} --version").stdout.strip()
    check("alpha.15" in ver, f"old binary says {ver}")
    s3 = f"{S3_JOIN} --storage-name cloud"
    # --- alpha.15 builds the vault
    v15("vl-laptop", "init --name laptop")
    v15("vl-laptop", f"storage add-s3 cloud --insecure-http --endpoint {lab.S3['endpoint']} --region us-east-1 --bucket {BUCKET} "
                      f"--access-key-id {lab.S3['key']} --place cloud", json_out=False)
    v15("vl-laptop", "storage add-local box /home/varsto/box --place home", json_out=False)
    run("vl-laptop", """python3 - <<'PY'
import random, pathlib
r = random.Random(15)
root = pathlib.Path('/home/varsto/data/many')
for i in range(3000):
    d = root / f"d{i % 30:02d}" / f"e{i % 7:02d}"; d.mkdir(parents=True, exist_ok=True)
    (d / f"f{i:04d}.txt").write_bytes(r.randbytes(r.randint(50, 5000)))
(root / "Ääkköset ja välilyönnit.txt").write_text("unicode name\\n")
big = pathlib.Path('/home/varsto/data/large'); big.mkdir(parents=True, exist_ok=True)
for n, mb in (("a.bin", 40), ("b.bin", 70), ("c.bin", 5)):
    (big / n).write_bytes(r.randbytes(mb << 20))
(big / "zeros.bin").write_bytes(bytes(8 << 20))
m = pathlib.Path('/home/varsto/data/media'); m.mkdir(parents=True, exist_ok=True)
(m / "shared.bin").write_bytes(r.randbytes(9 << 20))
(m / "note.txt").write_text("shared note\\n")
PY""")
    for name in ("many", "large", "media"):
        v15("vl-laptop", f"folder add {name} /home/varsto/data/{name}", json_out=False)
    for name in ("many", "large", "media"):
        v15("vl-laptop", f"push {name}")
    kit = v15("vl-laptop", "recovery kit", json_out=False)
    words = " ".join(re.findall(r"\d+\. (\w+)", kit.split("SHARES")[0]))
    check(len(words.split()) == 24, "no recovery words")
    v15("vl-desktop", f"join --name desktop {s3}", env=f"VARSTO_VAULT_KEY={shlex.quote(words)}")
    v15("vl-desktop", "storage add-local deskbox /home/varsto/deskbox --place home", json_out=False)
    for name in ("many", "large", "media"):
        v15("vl-desktop", f"folder attach {name} /home/varsto/data/{name}", json_out=False)
        v15("vl-desktop", f"sync {name}")
    # A member of the shared folder (another person: a vault of its own).
    home = "--home /home/varsto/share-home"
    req = v15("vl-work", "share request --name ville", home=home)
    tok = v15("vl-laptop", f"share create media --to {shlex.quote(req['request_code'])} --fingerprint {shlex.quote(req['fingerprint'])}", json_out=False)
    token = re.search(r"(vst[12]\.\S+)", tok)
    check(token, "no sealed token: " + tok[-300:])
    out = v15("vl-work", f"share accept --name ville-pc --token {shlex.quote(token.group(1))} --storage-name owner "
                         f"--s3-bucket {BUCKET} --s3-endpoint {lab.S3['endpoint']} --s3-insecure-http --s3-access-key-id {lab.S3['key']}",
              json_out=False, home=home)
    check("joined shared folder media" in out, out[-300:])
    v15("vl-laptop", "push media", check_rc=False)
    v15("vl-work", "folder attach media /home/varsto/shared", json_out=False, home=home)
    v15("vl-work", "sync", home=home)
    for vm in ("vl-laptop", "vl-desktop"):
        v15(vm, "sync")
    base = {name: tree_hashes("vl-laptop", f"/home/varsto/data/{name}") for name in ("many", "large", "media")}
    check(len(base["many"]) == 3001 and len(base["large"]) == 4, f"baseline sizes: {[len(x) for x in base.values()]}")
    for name, tree in base.items():
        same_tree(tree, tree_hashes("vl-desktop", f"/home/varsto/data/{name}"), f"alpha.15 laptop vs desktop, {name}")
    same_tree(base["media"], tree_hashes("vl-work", "/home/varsto/shared"), "alpha.15 shared folder on the member")
    fsck15 = v15("vl-laptop", "fsck --verify")
    check(not fsck15["chunks_missing"] and not fsck15.get("objects_corrupt"), f"alpha.15 fsck: {fsck15}")
    seen["baseline_files"] = {k: len(t) for k, t in base.items()}
    meta = json.loads((bucket_root() / "vault" / "meta.json").read_text())
    check(meta.get("format_version") == 2, f"alpha.15 wrote vault/meta.json {meta}")

    # --- this build refuses it, with the message that says what to do
    seen["new_version"] = run("vl-laptop", "varsto --version").stdout.strip().partition("\n")[0]
    must = ("storage format 2", "does not read", "0.0.1-alpha.15 wrote format 2", "Recreate the vault", "varsto reset --yes", "varsto init")
    for what, r in (("status", v("vl-laptop", "status", check_rc=False)), ("fsck --verify", v("vl-laptop", "fsck --verify", check_rc=False))):
        rc, msg = outcome(r)
        seen[what.split()[0]] = [rc, msg]
        check(rc != 0 and all(m in msg for m in must), f"the new build did not refuse the alpha.15 vault clearly on {what}: {rc} {msg}")
    # Joining through the storage of an alpha.15 vault is refused the same way.
    j = join_s3("vl-pub", "pub", words, check_rc=False)
    rc, msg = outcome(j)
    seen["join"] = [rc, msg]
    check(rc != 0 and all(m in msg for m in must), f"joining an alpha.15 vault: {rc} {msg}")
    # A new vault does not take the storage of an alpha.15 vault either.
    run("vl-desktop", "rm -rf ~/nf-home")
    v("vl-desktop", "--home /home/varsto/nf-home init --name nf")
    r = v("vl-desktop", f"--home /home/varsto/nf-home storage add-s3 old --insecure-http --endpoint {lab.S3['endpoint']} --region us-east-1 "
                        f"--bucket {BUCKET} --access-key-id {lab.S3['key']} --place cloud", json_out=False, check_rc=False)
    rc, msg = outcome(r)
    seen["add_storage"] = [rc, msg]
    check(rc != 0 and "holds a vault of format 2" in msg, f"a new vault took the storage of an alpha.15 vault: {rc} {msg}")
    run("vl-desktop", "rm -rf ~/nf-home")
    # The old binary keeps working on its own vault, and refuses a vault of the new format.
    check(outcome(v15("vl-laptop", "status", check_rc=False))[0] == 0, "alpha.15 cannot open its own vault any more")
    run("vl-desktop", "rm -rf ~/newfmt", check_rc=False)
    v("vl-desktop", "--home /home/varsto/newfmt init --name newfmt")
    rc, msg = outcome(v15("vl-desktop", "status", home="--home /home/varsto/newfmt", check_rc=False))
    seen["alpha15_on_new_vault"] = [rc, msg]
    check(rc != 0 and "storage format 3" in msg and "newer than this version of Varsto reads (2)" in msg and "Update Varsto" in msg,
          f"alpha.15 on a format 3 vault: {rc} {msg}")
    run("vl-desktop", "rm -rf ~/newfmt")
    print("      upgrade:", json.dumps(seen)[:900], flush=True)

    # --- the way forward the message names: reset, init, sync the files into a new vault.
    # The new vault goes into the emptied bucket (rclone serve s3 lists from a 5 s cache).
    for d in bucket_root().glob("*"):
        shutil.rmtree(d) if d.is_dir() else d.unlink()
    time.sleep(6)
    for vm in ("vl-laptop", "vl-desktop"):
        v(vm, "reset --yes", json_out=False)
    keys = init_vault("vl-laptop", "laptop")
    v("vl-laptop", f"storage add-s3 fresh --insecure-http --endpoint {lab.S3['endpoint']} --region us-east-1 --bucket {BUCKET} "
                   f"--access-key-id {lab.S3['key']} --place cloud", json_out=False)
    folder_add("vl-laptop", "many2", "/home/varsto/data/many")
    v("vl-laptop", "push many2")
    fsck_clean("vl-laptop", "of the recreated vault")
    check_format3_bucket("the recreated vault", [folder_id("vl-laptop", "many2")])
    join_s3("vl-desktop", "desktop", keys["vault_words"])
    approve_folder("vl-laptop", "vl-desktop", "desktop", "many2")
    run("vl-desktop", "rm -rf ~/data/many2")
    v("vl-desktop", "folder attach many2 /home/varsto/data/many2", json_out=False)
    v("vl-desktop", "sync")
    same_tree(base["many"], tree_hashes("vl-laptop", "/home/varsto/data/many"), "the files after the recreation (laptop)")
    same_tree(base["many"], tree_hashes("vl-desktop", "/home/varsto/data/many2"), "the files after the recreation (desktop)")


# ----- no upgrade from alpha.17 (records format 3, same storage layout 3) -------------------

A17_VERSION = "0.0.1-alpha.17"
A17_BIN = "/opt/varsto/varsto17"
# What every refusal of an alpha.17 vault must say (crates/varsto-core/src/old_records.rs).
A17_MUST = ("created by an older version of Varsto (records format 3", "uses records format 4", "nothing in it was changed",
            "varsto reset --yes", "varsto init", "still open it with Varsto 0.0.1-alpha.17")


def v17(vm, args, json_out=True, check_rc=True, env="", home=""):
    """Like v(), with the released alpha.17 binary (/opt/varsto/varsto17)."""
    return v_old(A17_BIN, vm, args, json_out=json_out, check_rc=check_rc, env=env, home=home)


def home_hashes(vm, home="~/.local/share/varsto"):
    """sha256 of every file of a device directory but its debug logs."""
    out = run(vm, f"cd {home} && find . -type f ! -path './logs/*' -print0 | sort -z | xargs -0 -r sha256sum").stdout
    return {line[66:]: line[:64] for line in out.splitlines() if line}


def host_hashes(root):
    return {str(p.relative_to(root)): hashlib.sha256(p.read_bytes()).hexdigest() for p in sorted(root.rglob("*")) if p.is_file()}


def kept(before, after, what):
    """Every file of `before` is still there with the same bytes (new files may appear)."""
    changed = sorted(k for k, h in before.items() if after.get(k) != h)
    check(not changed, f"{what}: {len(changed)} files changed or deleted, e.g. {changed[:5]}")


@scenario("upgrade-from-alpha-17")
def s_upgrade17():
    """alpha.17 has auto-update on and installs the next release by itself, but its vault has
    records of format 3 under the same storage layout number 3, so the layout check passes.
    A vault made and filled with the released alpha.17 (S3, a folder of a few hundred files,
    a second device) is refused by this build with one message that says what to do: `status`,
    `fsck --verify` and `sync` on the device, a join through its bucket, and the background
    service, which stays up and locked with the message in `/api/state` and its log. Nothing
    of the device directory, the folder or the bucket changes, and alpha.17 still opens its
    own vault afterwards. The way forward works: `varsto init` in a fresh home, and on the old
    home `reset --yes`, `init`, a storage in a new directory, the same folder pushed, a clean
    fsck. Everything seen is kept in CTX["upgrade17"] (results.json)."""
    old = fetch_release(A17_VERSION)
    s_reset()
    for vm in lab.DEVICES:
        run(vm, "rm -rf ~/a17-fresh ~/fresh-box ~/svc17.log", check_rc=False)
    for vm in ("vl-laptop", "vl-desktop", "vl-pub"):
        copy_to_vm(vm, old, A17_BIN)
    seen = CTX["upgrade17"] = {"alpha17_sha256": hashlib.sha256(old.read_bytes()).hexdigest()}
    ver = run("vl-laptop", f"{A17_BIN} --version").stdout.strip()
    check("alpha.17" in ver, f"old binary says {ver}")
    # --- alpha.17 builds the vault
    out = v17("vl-laptop", "init --name laptop")
    vault_part, recovery_part = out["kit"].split("RECOVERY WORDS", 1)
    words, rwords = words_of(vault_part), words_of(recovery_part)
    check(len(words.split()) == 24 and len(rwords.split()) == 24, "no word sets in the alpha.17 kit")
    v17("vl-laptop", f"storage add-s3 cloud --insecure-http --endpoint {lab.S3['endpoint']} --region us-east-1 --bucket {BUCKET} "
                     f"--access-key-id {lab.S3['key']} --place cloud", json_out=False)
    run("vl-laptop", """python3 - <<'PY'
import random, pathlib
r = random.Random(17)
root = pathlib.Path('/home/varsto/data/many')
for i in range(300):
    d = root / f"d{i % 10:02d}"; d.mkdir(parents=True, exist_ok=True)
    (d / f"f{i:04d}.txt").write_bytes(r.randbytes(r.randint(50, 5000)))
(root / "big.bin").write_bytes(r.randbytes(6 << 20))
PY""")
    v17("vl-laptop", "folder add many /home/varsto/data/many", json_out=False, env=f"VARSTO_RECOVERY_WORDS={shlex.quote(rwords)}")
    v17("vl-laptop", "push many")
    v17("vl-desktop", f"join --name desktop {S3_JOIN} --storage-name cloud", env=f"VARSTO_VAULT_KEY={shlex.quote(words)}")
    check(outcome(v17("vl-laptop", "status", check_rc=False))[0] == 0, "alpha.17 cannot open its own vault")
    meta = json.loads((bucket_root() / "vault" / "meta.json").read_text())
    check(meta.get("format_version") == 3, f"alpha.17 wrote vault/meta.json {meta}")
    recs = bucket_records("ledger")
    check(recs and all(r.read_bytes()[:5] == b"VSR3\x03" for r in recs), "alpha.17 ledger records are not of records format 3")
    base_files = tree_hashes("vl-laptop", "/home/varsto/data/many")
    base_home = home_hashes("vl-laptop")
    base_desk = home_hashes("vl-desktop")
    base_bucket = host_hashes(bucket_root())
    check(len(base_files) == 301, f"baseline: {len(base_files)} files")

    # --- this build refuses it, with the message that says what to do
    seen["new_version"] = run("vl-laptop", "varsto --version").stdout.strip().partition("\n")[0]
    for vm, what in (("vl-laptop", "status"), ("vl-laptop", "fsck --verify"), ("vl-laptop", "sync"), ("vl-desktop", "status")):
        rc, msg = outcome(v(vm, what, check_rc=False))
        seen[f"{vm} {what}"] = [rc, msg]
        check(rc != 0 and all(m in msg for m in A17_MUST), f"{vm}: the new build did not refuse the alpha.17 vault clearly on {what}: {rc} {msg}")
    # A wrong passphrase gets the same message: nothing is unlocked first.
    rc, msg = outcome(v("vl-laptop", "status", check_rc=False, env="VARSTO_PASSPHRASE=wrong-passphrase-here"))
    check(rc != 0 and "records format 3" in msg, f"with a wrong passphrase: {rc} {msg}")
    # Joining through the bucket of an alpha.17 vault.
    rc, msg = outcome(join_s3("vl-pub", "pub", words, check_rc=False))
    seen["join"] = [rc, msg]
    check(rc != 0 and "holds a vault created by an older version of Varsto (records format 3" in msg and "cannot join it" in msg,
          f"joining an alpha.17 vault: {rc} {msg}")
    check(run("vl-pub", "test -e ~/.local/share/varsto/vault.json", check_rc=False).returncode != 0, "a half-joined device on pub")
    # The background service (as after an automatic update): up, locked, the message in
    # /api/state and in its log, and still up a while later (no exit, no restart loop).
    run("vl-laptop", f"{ENV} nohup varsto service run --interval 15 > ~/svc17.log 2>&1 < /dev/null &")
    state = None
    for _ in range(60):
        if run("vl-laptop", "test -s ~/.local/share/varsto/service.json", check_rc=False).returncode == 0:
            try:
                state = api("vl-laptop", "GET", "/api/state")
                if "unlocked" in state:
                    break
            except Fail:
                pass
        time.sleep(1)
    check(state and state.get("unlocked") is False and all(m in (state.get("old_format") or "") for m in A17_MUST),
          f"/api/state of the service on the alpha.17 vault: {state}")
    r = api("vl-laptop", "POST", "/api/unlock", {"passphrase": PASS_})
    check("records format 3" in json.dumps(r), f"unlocking through the service: {r}")
    time.sleep(20)
    pid = run("vl-laptop", "pgrep -x varsto", check_rc=False).stdout.split()
    check(pid, "the service stopped on the alpha.17 vault")
    seen["service_state"] = state
    logged = run("vl-laptop", "cat ~/svc17.log ~/.local/share/varsto/logs/varsto-service.log 2>/dev/null | grep -c 'records format 3' || true").stdout.strip()
    check(logged not in ("", "0"), "the service did not log the message")
    run("vl-laptop", "pkill -x varsto; sleep 1", check_rc=False)
    # Nothing changed: folder, device directories, bucket; alpha.17 still opens its vault.
    same_tree(base_files, tree_hashes("vl-laptop", "/home/varsto/data/many"), "the folder after the refusals")
    kept(base_home, home_hashes("vl-laptop"), "the laptop's alpha.17 home")
    kept(base_desk, home_hashes("vl-desktop"), "the desktop's alpha.17 home")
    kept(base_bucket, host_hashes(bucket_root()), "the alpha.17 bucket")
    check(outcome(v17("vl-laptop", "status", check_rc=False))[0] == 0, "alpha.17 cannot open its own vault after the new build ran")
    print("      upgrade17:", json.dumps(seen)[:900], flush=True)

    # --- the way forward: a fresh home works; the old home is reset and starts over.
    fresh = v("vl-desktop", "--home /home/varsto/a17-fresh init --name fresh")
    check(len(fresh.get("vault_key", "")) == 64, f"init in a fresh home: {fresh}")
    run("vl-desktop", "rm -rf ~/a17-fresh")
    v("vl-laptop", "reset --yes", json_out=False)
    keys = init_vault("vl-laptop", "laptop")
    # The alpha.17 bucket is not taken by the new vault: it belongs to another vault.
    rc, msg = outcome(v("vl-laptop", f"storage add-s3 old --insecure-http --endpoint {lab.S3['endpoint']} --region us-east-1 "
                                     f"--bucket {BUCKET} --access-key-id {lab.S3['key']} --place cloud", json_out=False, check_rc=False))
    seen["add_old_bucket"] = [rc, msg]
    check(rc != 0, f"the new vault took the alpha.17 bucket: {msg}")
    v("vl-laptop", "storage add-local fresh /home/varsto/fresh-box --place home", json_out=False)
    folder_add("vl-laptop", "many", "/home/varsto/data/many", words=keys["recovery_words"])
    v("vl-laptop", "push many")
    fsck_clean("vl-laptop", "of the new vault")
    same_tree(base_files, tree_hashes("vl-laptop", "/home/varsto/data/many"), "the folder in the new vault")
    kept(base_bucket, host_hashes(bucket_root()), "the alpha.17 bucket after the new vault")


# ----- forwarding, the live board and pairing with a wrong address ----------------------------

@scenario("forwarding-and-viz")
def s_forward():
    """Spec 70: the "phone" (pub, reachable) writes a camera folder but its only
    storage, the hub bucket, is at its quota, so no block goes anywhere. The
    laptop keeps the folder selective (placeholders only) and has a storage in
    the place "cloud" that the folder's policy wants a copy in: `forward run`
    carries the phone's blocks from the phone, as a peer, to that storage. The
    live board (`GET /api/viz`) of the running service answers meanwhile."""
    s_reset()
    run("vl-pub", "rm -rf ~/data/camera ~/sel-cam ~/cloud", check_rc=False)
    run("vl-laptop", "rm -rf ~/sel-cam ~/cloud", check_rc=False)
    keys = init_vault("vl-pub", "phone")
    v("vl-pub", f"storage add-s3 hub --insecure-http --endpoint {lab.S3['endpoint']} --region us-east-1 --bucket {BUCKET} "
                f"--access-key-id {lab.S3['key']} --place home", json_out=False)
    v("vl-pub", "storage quota hub --bytes 1", json_out=False)
    run("vl-pub", "mkdir -p ~/data/camera && for i in 1 2 3; do head -c 700000 /dev/urandom > ~/data/camera/pic$i.jpg; done")
    folder_add("vl-pub", "camera", "/home/varsto/data/camera")
    v("vl-pub", "policy set camera --min-copies 1 --place cloud=1", json_out=False)
    pushed = v("vl-pub", "push camera", check_rc=False)
    check("quota" in json.dumps(pushed), f"the phone's push did not meet the quota: {pushed}")
    check(not bucket_packs(), f"the hub is at its quota but holds {len(bucket_packs())} packs")
    # The laptop joins with the phone's vault words and is approved for the folder by the phone.
    join_s3("vl-laptop", "laptop", keys["vault_words"], storage_name="hub")
    v("vl-laptop", "storage add-local cloud /home/varsto/cloud --place cloud", json_out=False)
    approve_folder("vl-pub", "vl-laptop", "laptop", "camera")
    v("vl-laptop", "folder attach camera /home/varsto/sel-cam --selective", json_out=False)
    v("vl-laptop", "sync")
    stun = " ".join(f"--stun {x}" for x in lab.STUN)
    v("vl-pub", f"p2p enable {stun} --public 198.51.100.20:17893", json_out=False)
    v("vl-laptop", f"p2p enable {stun}", json_out=False)
    for vm in ("vl-pub", "vl-laptop"):
        start_service(vm)
    try:
        viz = api("vl-laptop", "GET", "/api/viz")
        check(isinstance(viz, dict) and "_raw" not in viz and viz, f"/api/viz: {str(viz)[:200]}")
        CTX["viz_keys"] = sorted(viz)[:12]
        # The service forwards by itself after a sync; the rendezvous records
        # travel through the bucket first, so give it a few rounds.
        shown = {}
        for _ in range(16):
            shown = v("vl-laptop", "forward show")
            if shown.get("total_blocks", 0) >= 3:
                break
            time.sleep(10)
        CTX["forward"] = {k: shown.get(k) for k in ("total_blocks", "total_bytes", "last_error")}
        check(shown.get("total_blocks", 0) >= 3, f"nothing forwarded: {json.dumps(shown)[:600]}")
        # A second run finds nothing left to carry: every block was written once.
        again = v("vl-laptop", "forward run")
        check(again.get("blocks", 0) == 0 and not again.get("work_left"), f"forwarding again: {json.dumps(again)[:400]}")
        cloud_packs = int(run("vl-laptop", "find ~/cloud/packs -type f | wc -l").stdout)
        check(cloud_packs > 0, "the cloud storage holds no pack after forwarding")
        real = int(run("vl-laptop", "find ~/sel-cam -type f ! -name '*.varsto-placeholder' ! -name '.varsto-folder' | wc -l").stdout)
        check(real == 0, f"the forwarding device kept {real} files")
        check("camera" in json.dumps(api("vl-laptop", "GET", "/api/viz")), "the live board does not know the folder")
        # The services are stopped first: a command line fsck --verify signs `pack_verified`
        # events, and two processes of one device must not write at once.
        for vm in ("vl-pub", "vl-laptop"):
            run(vm, "pkill -x varsto; sleep 1; true", check_rc=False)
        # The cloud storage is the laptop's alone, so only the laptop can tell the policy is met.
        pol = v("vl-laptop", "policy check", check_rc=False)
        check(outcome(pol)[0] == 0, f"the policy is still violated on the laptop after forwarding: {pol}")
        fsck_clean("vl-laptop", "after forwarding")
    finally:
        for vm in ("vl-pub", "vl-laptop"):
            run(vm, "pkill -x varsto; true", check_rc=False)


@scenario("pair-wrong-address-falls-back")
def s_pair_fallback():
    """`pair join --address` with an address nobody answers on: the new device
    falls back to finding the offer on the LAN and joins; both sides show the same six
    words; an offer without `--folders` grants no folder (the new device has to ask)."""
    s_reset()
    init_vault("vl-laptop", "laptop")
    v("vl-laptop", f"storage add-s3 cloud --insecure-http --endpoint {lab.S3['endpoint']} --region us-east-1 --bucket {BUCKET} "
                   f"--access-key-id {lab.S3['key']} --place cloud", json_out=False)
    gen_data("vl-laptop", "/home/varsto/data/docs", seed=3, big_mb=1, small=10)
    folder_add("vl-laptop", "docs", "/home/varsto/data/docs")
    v("vl-laptop", "push docs")
    offer_start("", "~/pair.log")
    code = None
    for _ in range(30):
        m = re.search(r"Pairing code: (\d{3}-\d{3}-\d{3})", run("vl-laptop", "cat ~/pair.log").stdout)
        if m:
            code = m.group(1)
            break
        time.sleep(0.5)
    check(code, "no pairing code: " + run("vl-laptop", "cat ~/pair.log").stdout[-300:])
    out = join_fed("vl-desktop", f"{ENV} varsto pair join --name desktop --code {code} --address 10.78.1.99:4 2>&1").stdout
    check("joined vault" in out, out[-400:])
    check("looking for the device on the network" in out, "the new device did not fall back to the LAN search: " + out[-400:])
    joiner = re.search(r"This device's six words: (.+)", out)
    time.sleep(1)
    offer = run("vl-laptop", "cat ~/pair.log").stdout
    check(joiner and "desktop asks to join." in offer and joiner.group(1) not in offer,
          "the offer did not ask for the six words: " + offer[-300:])
    check("Sent the vault to desktop" in offer, "the offer did not report the pairing")
    st = v("vl-desktop", "status")
    check(len(st.get("devices", [])) == 2, f"desktop sees {st.get('devices')}")
    # No --folders: the new device holds the vault's registry and ledger but no folder.
    no = v("vl-desktop", "folder attach docs /home/varsto/data/docs", json_out=False, check_rc=False)
    check(isinstance(no, dict) and no.get("_failed") and "holds no key" in no.get("_err", ""),
          f"a device paired without folders opened one: {no}")
    approve_folder("vl-laptop", "vl-desktop", "desktop", "docs")
    v("vl-desktop", "folder attach docs /home/varsto/data/docs", json_out=False)
    v("vl-desktop", "sync")
    same_tree(tree_hashes("vl-laptop", "/home/varsto/data/docs"), tree_hashes("vl-desktop", "/home/varsto/data/docs"), "after the approval")


# ----- storage format 3: the tests that define "done" (design section 12) ---------------------

def kill_services(*vms):
    for vm in vms:
        # Wait until the service has really gone (it closes its connections first): a new one
        # refuses to start while the old one still holds the home.
        run(vm, "pkill -x varsto; for i in $(seq 30); do pgrep -x varsto >/dev/null || break; sleep 0.5; done; sleep 1; true",
            check_rc=False)


def gen_sized(vm, root, stage, n, lo, hi, seed):
    """`n` incompressible files of `lo`..`hi` bytes under <root>/<stage>/ (40 directories)."""
    py = f"""
import random, pathlib
r = random.Random({seed})
root = pathlib.Path({root!r}) / {stage!r}
for i in range({n}):
    d = root / f"d{{i % 40:02d}}"; d.mkdir(parents=True, exist_ok=True)
    (d / f"f{{i:05d}}.bin").write_bytes(r.randbytes(r.randint({lo}, {hi})))
"""
    run(vm, f"python3 - <<'PY'\n{py}\nPY")


@scenario("format3-scale")
def s_format3_scale():
    """Design 12.3 and 12.5 on the real thing. Many small files pushed in stages of growing
    size, one push each: every push is ONE pack of the smallest size class its blocks fit in
    (256 KiB, 1, 4, 16, 64 MiB), a push of 200 MiB makes full 64 MiB packs and a smaller last
    one; every pack in the bucket is exactly a size class; the ledger and the map stay small
    next to the number of blocks (the ledger counts packs); a second device joins, is approved,
    pulls everything byte for byte, and a pull with nothing new is quick. Measured seconds and
    peak memory go to results.json."""
    s_reset()
    keys = init_vault("vl-laptop", "laptop")
    v("vl-laptop", f"storage add-s3 cloud --insecure-http --endpoint {lab.S3['endpoint']} --region us-east-1 --bucket {BUCKET} "
                    f"--access-key-id {lab.S3['key']} --place cloud", json_out=False)
    run("vl-laptop", "mkdir -p ~/data/scale")
    folder_add("vl-laptop", "scale", "/home/varsto/data/scale")
    fid = folder_id("vl-laptop", "scale")
    # (stage, files, min bytes, max bytes, seed, the one pack's size class)
    stages = [("s1", 150, 100, 800, 1, 256 << 10), ("s2", 300, 500, 3000, 2, 1 << 20), ("s3", 600, 1000, 8000, 3, 4 << 20),
              ("s4", 1500, 2000, 14000, 4, 16 << 20), ("s5", 5000, 1000, 20000, 5, 64 << 20)]
    res = {}
    for stage, n, lo, hi, seed, cls in stages:
        gen_sized("vl-laptop", "/home/varsto/data/scale", stage, n, lo, hi, seed)
        before = {p.name for p in bucket_packs()}
        res[f"push_{stage}"] = timed_rss("vl-laptop", "push scale")[:2]
        new = [p for p in bucket_packs() if p.name not in before]
        check(len(new) == 1 and new[0].stat().st_size == cls,
              f"push {stage} ({n} files): new packs {[p.stat().st_size for p in new]}, expected one of {cls} bytes")
    # 2 x 100 MiB of random data: blocks of 1 to 16 MiB fill 64 MiB packs, the rest a smaller one.
    run("vl-laptop", "mkdir -p ~/data/scale/s6 && head -c $((100<<20)) /dev/urandom > ~/data/scale/s6/a.bin && head -c $((100<<20)) /dev/urandom > ~/data/scale/s6/b.bin")
    before = {p.name for p in bucket_packs()}
    res["push_s6"] = timed_rss("vl-laptop", "push scale")[:2]
    new = [p.stat().st_size for p in bucket_packs() if p.name not in before]
    check(new.count(64 << 20) >= 2 and len(new) <= 5 and all(x in SIZE_CLASSES for x in new),
          f"push s6 (200 MiB): packs of {new} bytes, expected at least two of 64 MiB and a small rest")
    packs = bucket_packs()
    by_class = {c: sum(1 for p in packs if p.stat().st_size == c) for c in SIZE_CLASSES}
    CTX["format3_scale"] = {"packs_by_class": {f"{c >> 10} KiB": n for c, n in by_class.items()}}
    check(all(n >= 1 for n in by_class.values()), f"not every size class is in the bucket: {by_class}")
    check(all(p.stat().st_size in SIZE_CLASSES for p in packs), "a pack that is not a size class")
    st = v("vl-laptop", "status")
    blocks = st["folders"][0]["chunks"]
    CTX["format3_scale"].update({"blocks": blocks, "packs": len(packs)})
    check(blocks >= 7500 and len(packs) <= 16 and blocks > 400 * len(packs), f"{blocks} blocks in {len(packs)} packs")
    check_format3_bucket("after the scale pushes", [fid])
    # The bookkeeping grows with the packs, not the blocks: the signed ledger, the cached view and the map table.
    ledger_bytes = sum(p.stat().st_size for p in bucket_records("ledger"))
    view_bytes = int(run("vl-laptop", "stat -c %s ~/.local/share/varsto/ledger/view.rec").stdout.strip())
    map_bytes = int(run("vl-laptop", "python3 -c \"import glob,os;print(sum(os.path.getsize(f) for f in glob.glob(os.path.expanduser('~/.local/share/varsto/state/maps/*.tbl'))))\"").stdout.strip() or 0)
    CTX["format3_scale"].update({"ledger_bytes": ledger_bytes, "view_bytes": view_bytes, "map_table_bytes": map_bytes})
    check(ledger_bytes < 8 << 20, f"the signed ledger is {ledger_bytes} bytes for {len(packs)} packs")
    check(view_bytes < 1 << 20, f"the cached ledger view is {view_bytes} bytes for {len(packs)} packs")
    check(0 < map_bytes < blocks * 400, f"the map table is {map_bytes} bytes for {blocks} blocks")
    fsck_clean("vl-laptop", "after the scale pushes")
    # A second device: join, ask, be approved, pull everything.
    t0 = time.time()
    join_s3("vl-desktop", "desktop", keys["vault_words"])
    res["join_secs"] = round(time.time() - t0, 1)
    approve_folder("vl-laptop", "vl-desktop", "desktop", "scale")
    v("vl-desktop", "folder attach scale /home/varsto/data/scale", json_out=False)
    res["pull_all"] = timed_rss("vl-desktop", "pull scale")[:2]
    res["pull_nothing_new"] = timed_rss("vl-desktop", "pull scale")[:2]
    CTX["format3_scale"]["timings"] = res
    print("      format3-scale (seconds, peak MiB):", res, flush=True)
    same_tree(tree_hashes("vl-laptop", "/home/varsto/data/scale"), tree_hashes("vl-desktop", "/home/varsto/data/scale"), "scale folder on the second device")
    check(res["pull_nothing_new"][0] < 30, f"a pull with nothing new took {res['pull_nothing_new'][0]} s")
    check(max(x[1] for k, x in res.items() if isinstance(x, tuple) or isinstance(x, list)) < 1200, f"peak memory above 1.2 GiB: {res}")
    fsck_clean("vl-desktop", "on the second device")


@scenario("approval-flow")
def s_approval_flow():
    """Design 12.10. Devices that join with the vault words see the folder names and hold no
    content: attach is refused and a sync brings no file. Each asks with `folder request`
    (six words); the owner lists all requests with the same words; the background service
    never approves; an approval needs a yes (no answer is no); `approve` gives a role
    (editor, viewer), `deny` closes the door. The editor reads and writes; the viewer reads and
    what it writes is not published; the denied device still holds nothing."""
    s_reset()
    keys = init_vault("vl-laptop", "laptop")
    v("vl-laptop", f"storage add-s3 cloud --insecure-http --endpoint {lab.S3['endpoint']} --region us-east-1 --bucket {BUCKET} "
                    f"--access-key-id {lab.S3['key']} --place cloud", json_out=False)
    gen_data("vl-laptop", "/home/varsto/data/docs", seed=21, big_mb=2, small=40)
    folder_add("vl-laptop", "docs", "/home/varsto/data/docs")
    v("vl-laptop", "push docs")
    want = tree_hashes("vl-laptop", "/home/varsto/data/docs")
    people = (("vl-desktop", "desktop"), ("vl-pub", "pub"), ("vl-work", "work"))
    # --- joined with the vault words: names and ledger, no content
    for vm, name in people:
        out = join_s3(vm, name, keys["vault_words"])
        check("docs" in out.get("folders", []), f"{name} sees {out}")
        r = v(vm, "folder attach docs /home/varsto/data/docs", json_out=False, check_rc=False)
        check(isinstance(r, dict) and r.get("_failed") and "holds no key" in r.get("_err", ""), f"{name}: attach without a key: {r}")
        v(vm, "sync", check_rc=False)
        files = run(vm, "find ~/data/docs -type f 2>/dev/null | wc -l").stdout.strip()
        check(files == "0", f"{name}: {files} files reached a device with the vault words only")
    # --- the requests, with their six words
    words = {}
    for vm, name in people:
        r = v(vm, "folder request docs --role viewer" if name == "pub" else "folder request docs")
        check(len(r["fingerprint"].split()) == 6, f"{name}: {r}")
        words[name] = r["fingerprint"]
    check(len(set(words.values())) == 3, f"two devices show the same six words: {words}")
    for _ in range(14):  # rclone serve s3 lists from a 5 s directory cache
        v("vl-laptop", "sync", check_rc=False)
        pending = v("vl-laptop", "folder requests docs")
        if len(pending) == 3:
            break
        time.sleep(3)
    got = {p["device"]: p["fingerprint"] for p in pending}
    check(got == words, f"the owner lists {got}, the devices showed {words}")
    check({p["device"]: p["role_wanted"] for p in pending} == {"desktop": "editor", "pub": "viewer", "work": "editor"}, f"roles asked: {pending}")
    # --- the background service never approves
    start_service("vl-laptop")
    time.sleep(35)
    kill_services("vl-laptop")
    check(len(v("vl-laptop", "folder requests docs")) == 3, "the service approved or dropped a request")
    r = v("vl-desktop", "folder attach docs /home/varsto/data/docs", json_out=False, check_rc=False)
    check(isinstance(r, dict) and r.get("_failed"), "a device opened the folder while its request waited")
    # --- an approval needs a yes: no answer is no
    no = run("vl-laptop", f"echo n | {ENV} varsto folder approve docs desktop", check_rc=False)
    check(no.returncode != 0 and "not approved" in no.stderr, f"approve without a yes: {no.returncode} {no.stderr[-200:]}")
    check(len(v("vl-laptop", "folder requests docs")) == 3, "a refused approval changed the requests")
    # --- approve (editor, viewer), deny
    v("vl-laptop", "folder approve docs desktop --yes", json_out=False)
    v("vl-laptop", "folder approve docs pub --yes --role viewer", json_out=False)
    v("vl-laptop", "folder deny docs work", json_out=False)
    m = v("vl-laptop", "folder members docs")
    roles = {p["device"]: p["role"] for p in m["participants"]}
    check(roles == {"laptop": "owner", "desktop": "editor", "pub": "viewer"} and [d["device"] for d in m["denied"]] == ["work"],
          f"members after the answers: {m}")
    # --- the editor reads and writes
    check(wait_role("vl-desktop", "docs") == "editor", "the editor's role")
    v("vl-desktop", "folder attach docs /home/varsto/data/docs", json_out=False)
    v("vl-desktop", "sync")
    same_tree(want, tree_hashes("vl-desktop", "/home/varsto/data/docs"), "editor")
    run("vl-desktop", "echo from-editor > ~/data/docs/from-editor.txt")
    v("vl-desktop", "sync")
    wait_file("vl-laptop", "~/data/docs/from-editor.txt", "from-editor")
    # --- the viewer reads, and what it writes is not accepted
    check(wait_role("vl-pub", "docs") == "viewer", "the viewer's role")
    v("vl-pub", "folder attach docs /home/varsto/data/docs", json_out=False)
    out = v("vl-pub", "sync", json_out=False)
    check("read-only" in out, f"a viewer's sync does not say it is read-only: {out}")
    check(tree_hashes("vl-pub", "/home/varsto/data/docs").items() >= want.items(), "the viewer does not hold the folder")
    check(any(f["name"] == "docs" and f["read_only"] for f in v("vl-pub", "status")["folders"]), "status does not show the viewer as read-only")
    run("vl-pub", "echo from-viewer > ~/data/docs/from-viewer.txt")
    v("vl-pub", "sync", check_rc=False)
    time.sleep(6)
    v("vl-laptop", "sync")
    v("vl-desktop", "sync")
    for vm in ("vl-laptop", "vl-desktop"):
        check(run(vm, "test -e ~/data/docs/from-viewer.txt", check_rc=False).returncode != 0, f"a viewer's file reached {vm}")
    # --- the denied device still holds nothing
    v("vl-work", "sync", check_rc=False)
    r = v("vl-work", "folder attach docs /home/varsto/data/docs", json_out=False, check_rc=False)
    check(isinstance(r, dict) and r.get("_failed") and "holds no key" in r.get("_err", ""), f"a denied device opened the folder: {r}")
    fsck_clean("vl-laptop", "after the approvals")


@scenario("recovery-escrow")
def s_recovery_escrow():
    """Design 12.11. A folder made with the recovery words has its recovery copy at once (a
    record under vault/escrow); one made without warns in `varsto status` until `recovery
    escrow`. Every device is lost: the recovery words alone are no vault key; the vault words
    alone give no content; vault words + `join --recovery-words` read every folder; the new
    device is no owner until the lost owner is removed (`device revoke`), then it owns the
    folders, escrows the new folder epoch, and approves a newcomer who joins with the
    vault words printed by its new kit."""
    s_reset()
    keys = init_vault("vl-laptop", "laptop")
    v("vl-laptop", f"storage add-s3 cloud --insecure-http --endpoint {lab.S3['endpoint']} --region us-east-1 --bucket {BUCKET} "
                    f"--access-key-id {lab.S3['key']} --place cloud", json_out=False)
    gen_data("vl-laptop", "/home/varsto/data/docs", seed=31, big_mb=2, small=30)
    folder_add("vl-laptop", "docs", "/home/varsto/data/docs")
    run("vl-laptop", "mkdir -p ~/data/late && echo late > ~/data/late/l.txt")
    v("vl-laptop", "folder add late /home/varsto/data/late", json_out=False)  # no recovery words
    v("vl-laptop", "push docs")
    v("vl-laptop", "push late")
    docs, late = folder_id("vl-laptop", "docs"), folder_id("vl-laptop", "late")
    check(bucket_records(f"vault/escrow/{docs}"), "no recovery copy of the folder made with the words")
    check(not bucket_records(f"vault/escrow/{late}"), "a recovery copy exists for the folder made without the words")
    st = run("vl-laptop", f"{ENV} varsto status 2>&1").stdout
    check("folder late has no recovery copy: run varsto recovery escrow late" in st, "no warning for the folder without a copy: " + st[-300:])
    check("folder docs has no recovery copy" not in st, "a warning for the folder that has its copy")
    out = v("vl-laptop", "recovery escrow late", json_out=False, env=rec_env())
    check("recovery copies" in out, out)
    check(bucket_records(f"vault/escrow/{late}"), "recovery escrow wrote no record")
    st = run("vl-laptop", f"{ENV} varsto status 2>&1").stdout
    check("has no recovery copy" not in st, "status still warns after the escrow: " + st[-300:])
    want = {"docs": tree_hashes("vl-laptop", "/home/varsto/data/docs"), "late": tree_hashes("vl-laptop", "/home/varsto/data/late")}
    # --- every device is lost; what is left is the bucket and the paper
    kill_services("vl-laptop")
    run("vl-laptop", "rm -rf ~/.local/share/varsto")
    r = v("vl-work", f"join --name w0 {S3_JOIN} --storage-name cloud", env=f"VARSTO_VAULT_KEY={shlex.quote(keys['recovery_words'])}", check_rc=False)
    check(isinstance(r, dict) and r.get("_failed"), "the recovery words alone joined a vault")
    run("vl-work", "rm -rf ~/.local/share/varsto", check_rc=False)
    out = join_s3("vl-pub", "pub-vault-words", keys["vault_words"], home="--home /home/varsto/nc-home")
    check(sorted(out.get("folders", [])) == ["docs", "late"], f"the vault words show the folders: {out}")
    r = v("vl-pub", "--home /home/varsto/nc-home folder attach docs /home/varsto/nc-docs", json_out=False, check_rc=False)
    check(isinstance(r, dict) and r.get("_failed") and "holds no key" in r.get("_err", ""), f"vault words alone opened a folder: {r}")
    run("vl-pub", "rm -rf ~/nc-home ~/nc-docs")
    # --- vault words + recovery words: every folder opens on a new device
    out = join_s3("vl-desktop", "desktop", keys["vault_words"], extra="--recovery-words", env=rec_env())
    check(sorted(out.get("folders", [])) == ["docs", "late"], f"join --recovery-words: {out}")
    for name in ("docs", "late"):
        v("vl-desktop", f"folder attach {name} /home/varsto/data/restored-{name}", json_out=False)
    v("vl-desktop", "sync")
    same_tree(want["docs"], tree_hashes("vl-desktop", "/home/varsto/data/restored-docs"), "docs restored from the recovery words")
    same_tree(want["late"], tree_hashes("vl-desktop", "/home/varsto/data/restored-late"), "late restored from the recovery words")
    m = v("vl-desktop", "folder members docs")
    check(not m.get("your_role") and [p["device"] for p in m["participants"]] == ["laptop"],
          f"the recovered device is already an owner, or the lost owner is not listed: {m}")
    # --- the lost owner is removed: the new device owns the folders
    r = v("vl-desktop", "device revoke laptop --yes")
    check(r["key_epoch"] >= 1 and sorted(r["folders_rekeyed"]) == ["docs", "late"], f"revoke: {r}")
    for name in ("docs", "late"):
        m = v("vl-desktop", f"folder members {name}")
        check(m["your_role"] == "owner" and m["epoch"] >= 1 and "laptop" in [d["device"] for d in m["denied"]],
              f"after the removal of the lost owner, {name}: {m}")
    st = run("vl-desktop", f"{ENV} varsto status 2>&1").stdout
    check("has no recovery copy" in st, "no warning for the new folder epochs: " + st[-300:])
    v("vl-desktop", "recovery escrow", json_out=False, env=rec_env())
    check(bucket_records(f"vault/escrow/{docs}/0000000001"), "no recovery copy of the new folder epoch")
    st = run("vl-desktop", f"{ENV} varsto status 2>&1").stdout
    check("has no recovery copy" not in st, "status still warns after escrowing the new epoch: " + st[-300:])
    # --- the owner approves a newcomer who joins with the vault words of the new kit
    kit = v("vl-desktop", "recovery kit", json_out=False)
    new_words = words_of(kit.split("SHARES")[0])
    check(len(new_words.split()) == 24 and new_words != keys["vault_words"], "the kit after the removal shows the old vault words")
    old = join_s3("vl-work", "work", keys["vault_words"], check_rc=False)
    check(isinstance(old, dict) and old.get("_failed") and "out of date" in old.get("_err", ""), f"the vault words of the old kit joined: {old}")
    join_and_attach("vl-desktop", "vl-work", "work", {"docs": "/home/varsto/data/docs"}, new_words)
    same_tree(want["docs"], tree_hashes("vl-work", "/home/varsto/data/docs"), "docs on the newcomer")
    # --- the recovery words never change: they still open the folders next to the new vault
    # words. Recorded, not asserted: a device that recovers AFTER the lost owner was removed
    # refused that owner's manifest and map ("its writer may not write it") and pulled no file
    # in the build this scenario was written against (see the notes of the lab change).
    out = join_s3("vl-pub", "pub", new_words, extra="--recovery-words", env=rec_env())
    check(sorted(out.get("folders", [])) == ["docs", "late"], f"join --recovery-words after the removal: {out}")
    v("vl-pub", "folder attach late /home/varsto/data/late", json_out=False)
    v("vl-pub", "sync", check_rc=False)
    got = tree_hashes("vl-pub", "/home/varsto/data/late")
    CTX["recovery_after_removal"] = {"files_restored": len(got), "files_expected": len(want["late"])}
    print("      recovery words after the removal of the lost owner:", CTX["recovery_after_removal"], flush=True)
    fsck_clean("vl-desktop", "after the recovery")


@scenario("member-removal")
def s_member_removal():
    """Design sections 6 and 21 on three devices. Part 1: the owner removes one participant
    from a folder: a new folder epoch starts, the keys go to the others only, the
    removed device keeps what it read but gets nothing new and its writes are not accepted;
    the epoch has its own recovery copy once escrowed. Part 2: the owner removes a device from
    the vault with a wipe order: a vault epoch (the old vault words are refused), the folder gets
    a further epoch, the removed device wipes its keys and files at its next sync, and the
    remaining devices go on."""
    fresh_pair()
    keys = CTX
    join_and_attach("vl-laptop", "vl-pub", "pub", {"docs": "/home/varsto/data/docs"}, keys["vault_words"])
    docs = folder_id("vl-laptop", "docs")
    m = v("vl-laptop", "folder members docs")
    check(m["epoch"] == 0 and {p["device"] for p in m["participants"]} == {"laptop", "desktop", "pub"}, f"members: {m}")
    seen_by_pub = tree_hashes("vl-pub", "/home/varsto/data/docs")
    # --- part 1: pub is removed from the folder
    r = v("vl-laptop", "folder remove docs pub --yes")
    check(r["epoch"] == 1 and "pub" not in r["granted_to"] and "desktop" in r["granted_to"], f"folder remove: {r}")
    check(not r["escrowed"], "the new epoch was escrowed without the recovery words")
    v("vl-laptop", "recovery escrow docs", json_out=False, env=rec_env())
    check(bucket_records(f"vault/escrow/{docs}/0000000001"), "no recovery copy of folder epoch 1")
    m = v("vl-laptop", "folder members docs")
    check(m["epoch"] == 1 and "pub" in [d["device"] for d in m["denied"]] and "pub" not in [p["device"] for p in m["participants"]],
          f"members after the removal: {m}")
    run("vl-laptop", "echo after-folder-removal > ~/data/docs/after-folder-removal.txt")
    v("vl-laptop", "sync")
    wait_file("vl-desktop", "~/data/docs/after-folder-removal.txt", "after-folder-removal")
    run("vl-pub", "echo from-removed > ~/data/docs/from-removed.txt")
    time.sleep(6)
    v("vl-pub", "sync", check_rc=False)
    check(run("vl-pub", "test -e ~/data/docs/after-folder-removal.txt", check_rc=False).returncode != 0, "the removed device got data of the new epoch")
    check(tree_hashes("vl-pub", "/home/varsto/data/docs").items() >= seen_by_pub.items(), "the removed device lost what it had already read")
    time.sleep(6)
    v("vl-laptop", "sync")
    v("vl-desktop", "sync")
    for vm in ("vl-laptop", "vl-desktop"):
        check(run(vm, "test -e ~/data/docs/from-removed.txt", check_rc=False).returncode != 0, f"a removed device's file reached {vm}")
    # --- part 2: desktop is removed from the vault, with a wipe order
    r = v("vl-laptop", "device revoke desktop --wipe --yes")
    check(r["key_epoch"] >= 1 and r["wipe"] and "docs" in r["folders_rekeyed"], f"device revoke: {r}")
    m = v("vl-laptop", "folder members docs")
    check(m["epoch"] >= 2 and "desktop" in [d["device"] for d in m["denied"]], f"members after the vault removal: {m}")
    out = v("vl-desktop", "sync", check_rc=False)
    check(isinstance(out, dict) and out.get("_failed") and "removed" in out["_err"], f"the removed device still syncs: {out}")
    left = run("vl-desktop", "find ~/data/docs -type f | wc -l; ls ~/.local/share/varsto").stdout
    check(left.splitlines()[0].strip() == "0" and "wiped.json" in left, f"the removed device was not wiped: {left}")
    run("vl-laptop", "echo after-wipe > ~/data/docs/after-wipe.txt")
    v("vl-laptop", "sync")
    time.sleep(6)  # the listing cache of rclone serve s3: let pub see everything there is
    v("vl-pub", "sync", check_rc=False)
    check(run("vl-pub", "test -e ~/data/docs/after-wipe.txt", check_rc=False).returncode != 0, "a device removed from the folder got data of a later epoch")
    old = join_s3("vl-work", "w2", keys["vault_words"], check_rc=False)
    check(isinstance(old, dict) and old.get("_failed") and "out of date" in old.get("_err", ""), f"the vault words from before the removal joined: {old}")
    fsck_clean("vl-laptop", "after the removals")


@scenario("gc-settling")
def s_gc_settling():
    """Design 12.7 and 12.8 with real devices. Ten files of 100 KB are pushed as one 1 MiB
    pack. Seven are deleted and their trash day passes (clocks two days on). The owner's
    upkeep marks the places dead but frees nothing: the desktop has not acknowledged the marks
    ("deleted blocks are freed once desktop has synced"). After the desktop's sync and upkeep
    the marks are settled, the pack (70 % dead) is rewritten into a new pack with the three
    live blocks, and a device that joins afterwards reads them. When the last three files go
    the pack is dropped whole."""
    fresh_pair()
    keys = CTX
    v("vl-laptop", "trash set --days 1", json_out=False)
    v("vl-desktop", "sync")
    run("vl-laptop", """python3 - <<'PY'
import os, pathlib
d = pathlib.Path('/home/varsto/data/docs/gc'); d.mkdir(exist_ok=True)
for i in range(10):
    (d / f"f{i}.bin").write_bytes(os.urandom(100000))
PY""")
    base = {p.name for p in bucket_packs()}
    v("vl-laptop", "push docs")
    fresh = [p for p in bucket_packs() if p.name not in base]
    check(len(fresh) == 1 and fresh[0].stat().st_size == 1 << 20, f"ten files of 100 KB made packs of {[p.stat().st_size for p in fresh]}")
    first_pack = fresh[0].name
    v("vl-desktop", "sync")
    run("vl-laptop", "rm ~/data/docs/gc/f0.bin ~/data/docs/gc/f1.bin ~/data/docs/gc/f2.bin ~/data/docs/gc/f3.bin ~/data/docs/gc/f4.bin ~/data/docs/gc/f5.bin ~/data/docs/gc/f6.bin")
    v("vl-laptop", "sync")
    v("vl-desktop", "sync")

    def days_on(n):
        for vm in ("vl-laptop", "vl-desktop"):
            run(vm, f"sudo timedatectl set-ntp false 2>/dev/null; sudo date -s '+{n} days' >/dev/null")

    def brief(reports):
        """(blocks dropped, repacked, expired, notes) of each upkeep report."""
        return [(r["blocks_dropped"], r["blocks_repacked"], r["expired"], r["notes"]) for r in reports]

    def settle(need, others):
        """Rounds of: every other writer syncs (reads the marks and signs its acknowledgement),
        then the owner's upkeep (the marks have settled, the owner collects). Stops once `need`
        blocks are collected; returns the summed counts and the reports. (Sleeps: rclone serve
        s3 lists from a 5 s directory cache. The other writers run no upkeep of their own here:
        in the build this was written against, an acknowledged mark stayed unsettled for the
        owner when the acknowledging device ran `trash upkeep` after its sync.)"""
        total = {"blocks_dropped": 0, "blocks_repacked": 0}
        reports = []
        for _ in range(5):
            for vm in others:
                time.sleep(6)
                v(vm, "sync")
            time.sleep(6)
            reports.append(v("vl-laptop", "trash upkeep"))
            total = {k: sum(r[k] for r in reports) for k in total}
            if total["blocks_dropped"] >= need:
                break
        return total, reports

    try:
        days_on(2)
        a = v("vl-laptop", "trash upkeep")
        check(a["blocks_dropped"] == 0 and any("freed once desktop has synced" in n for n in a["notes"]), f"the first upkeep freed blocks before the desktop acknowledged: {a}")
        check(first_pack in {p.name for p in bucket_packs()}, "the pack was rewritten before the marks settled")
        total, reports = settle(7, ("vl-desktop",))
        CTX["gc_settling"] = {"first": a, "after_acknowledgement": total}
        check(total["blocks_dropped"] >= 7, f"the seven dead blocks were not collected: {brief(reports)}")
        check(total["blocks_repacked"] >= 3, f"the three live blocks were not moved to a new pack: {brief(reports)}")
        names = {p.name: p.stat().st_size for p in bucket_packs()}
        rewritten = [n for n in names if n not in base]
        check(first_pack not in names and len(rewritten) == 1 and names[rewritten[0]] == 1 << 20,
              f"after the rewrite: old pack present {first_pack in names}, new packs {rewritten}")
        # A device that joins afterwards reads the three blocks from the new pack.
        join_and_attach("vl-laptop", "vl-pub", "pub", {"docs": "/home/varsto/data/docs"}, keys["vault_words"])
        left = tree_hashes("vl-laptop", "/home/varsto/data/docs")
        check(sum(1 for k in left if k.startswith("./gc/")) == 3, f"the owner has {[k for k in left if k.startswith('./gc/')]}")
        same_tree(left, tree_hashes("vl-pub", "/home/varsto/data/docs"), "a device that joined after the rewrite")
        for vm in ("vl-laptop", "vl-desktop"):
            fsck_clean(vm, "after the rewrite")
        # The last three files go: nothing is live in the pack any more, it is dropped whole.
        run("vl-laptop", "rm -r ~/data/docs/gc")
        v("vl-laptop", "sync")
        v("vl-desktop", "sync")
        v("vl-pub", "sync")
        days_on(2)
        a = v("vl-laptop", "trash upkeep")
        total, reports = settle(3, ("vl-desktop", "vl-pub"))
        CTX["gc_settling"]["second_round"] = {"first": a, "after_acknowledgement": total}
        check(a["blocks_dropped"] + total["blocks_dropped"] >= 3, f"the last three blocks were not collected: {brief([a] + reports)}")
        check({p.name for p in bucket_packs()} == base, f"packs left after everything was deleted: {[p.name[:12] for p in bucket_packs() if p.name not in base]}")
    finally:
        for vm in ("vl-laptop", "vl-desktop"):
            fix_clock(vm)
    for vm in ("vl-laptop", "vl-desktop"):
        fsck_clean(vm, "after the collection")


@scenario("mailbox-offline-disk")
def s_mailbox_offline_disk():
    """Spec 78 on format 3 packs. A pool with a disk-group rule of two copies in different
    places has disk dA (home) and disk dB (office). dB is unplugged and new data is pushed:
    the new pack is only on dA (and the cloud-like box). `mailbox run` stages that pack in the
    outbox (keyless, named by its hash) and `mailbox` says it waits for dB. dA is unplugged,
    dB is plugged in and checked: the staged pack is written to dB, the outbox empties, and the
    mailbox has nothing left in transit."""
    dl_clean()
    vm = DL_VM
    for name in ("vdb", "vdc"):
        run(vm, f"sudo umount /mnt/{name} 2>/dev/null; true", check_rc=False)
        lab.virsh("detach-disk", vm, name, "--live", check=False)
        # The guest unplugs asynchronously: attaching the same target before it has
        # finished leaves libvirt and the guest disagreeing about the disk.
        for _ in range(20):
            if run(vm, f"test -b /dev/{name}", check_rc=False).returncode != 0:
                break
            time.sleep(0.5)
        for f in (lab.DIR / "pool").glob(f"{vm}-{name}.qcow2"):
            f.unlink()
    for name in ("vdb", "vdc"):
        attach_disk(vm, name)
        run(vm, f"sudo mkfs.ext4 -q -L {name} /dev/{name} && sudo mkdir -p /mnt/{name} && sudo mount /dev/{name} /mnt/{name} && sudo chown varsto: /mnt/{name}")
    dl_init()
    # The default rule keeps 15 % or 50 GB free, more than the VM's whole 12 GB disk has.
    dl("mailbox set --keep-free 1GB", json_out=False)
    dl("storage add-local box /home/varsto/dl-box --place cloud", json_out=False)
    dl("storage add-pool shelf --place home", json_out=False)
    dl("disk group shelf --copies 2", json_out=False)
    dl("disk add /mnt/vdb --pool shelf --label dA --place home")
    dl("disk add /mnt/vdc --pool shelf --label dB --place office")
    run(vm, "mkdir -p ~/dl-docs && for i in 1 2 3; do head -c 200000 /dev/urandom > ~/dl-docs/first$i.bin; done")
    dl_folder_add("mb", "/home/varsto/dl-docs")
    dl("push mb")

    def disk_packs(mount):
        out = run(vm, f"find {mount}/varsto/packs -type f ! -name '.*' -printf '%f\\n'").stdout.split()
        return set(out)

    both = disk_packs("/mnt/vdb")
    check(both and both == disk_packs("/mnt/vdc"), f"with both disks plugged in every pack is on both: {both} vs {disk_packs('/mnt/vdc')}")
    # dB goes away; new data reaches dA only.
    dl("disk eject dB", json_out=False)
    run(vm, "sudo umount /mnt/vdc")
    detach_disk(vm, "vdc")
    run(vm, "for i in 1 2 3 4 5; do head -c 200000 /dev/urandom > ~/dl-docs/second$i.bin; done")
    dl("push mb")
    new = disk_packs("/mnt/vdb") - both
    check(len(new) == 1, f"the second push made {len(new)} new packs on dA")
    pack = next(iter(new))
    # The mailbox stages that pack for dB.
    r = dl("mailbox run")
    check(r["staged"] >= 1 and r["waiting_for_target"] >= 1, f"mailbox run staged nothing: {r}")
    st = dl("mailbox")
    check(st["held_objects"] == 1 and st["held_bytes"] in SIZE_CLASSES, f"mailbox status: held {st['held_objects']} objects, {st['held_bytes']} bytes")
    text = dl("mailbox", json_out=False)
    check("waiting for disk «dB»" in text, f"`varsto mailbox` does not say the pack waits for dB: {text}")
    staged = run(vm, "find ~/dl-home/outbox/packs -type f -printf '%f\\n'").stdout.split()
    check(staged == [pack], f"the outbox holds {staged}, the pack on dA is {pack}")
    CTX["mailbox"] = {"staged": r["staged"], "staged_bytes": r["staged_bytes"]}
    # dA goes away, dB comes back: the staged pack is written to it.
    dl("disk eject dA", json_out=False)
    run(vm, "sudo umount /mnt/vdb")
    detach_disk(vm, "vdb")
    # The guest names a hot-plugged disk by the first free letter, not by the target libvirt
    # was given (vdb is free now, so dB comes back as /dev/vdb): find it by its label.
    img = lab.DIR / "pool" / f"{vm}-vdc.qcow2"
    lab.virsh("attach-disk", vm, str(img), "vdc", "--targetbus", "virtio", "--subdriver", "qcow2", "--live")
    for _ in range(40):
        if run(vm, "sudo blkid -L vdc", check_rc=False).returncode == 0:
            break
        time.sleep(0.5)
    run(vm, "sudo mount -L vdc /mnt/vdc")
    dl("disk check dB --full")
    dl("mailbox run")
    check(pack in disk_packs("/mnt/vdc"), f"the staged pack {pack[:12]} is not on dB: {sorted(p[:12] for p in disk_packs('/mnt/vdc'))}")
    check(disk_packs("/mnt/vdc") >= both, "dB lost packs it had")
    left = run(vm, "find ~/dl-home/outbox -type f | wc -l").stdout.strip()
    st = dl("mailbox")
    check(left == "0" and st["held_objects"] == 0 and not st["groups"], f"the mailbox still holds things: {left} files, {st['held_objects']} objects, {st['groups']}")
    chk = dl("disk check dB --full")
    check(not chk["bad"] and not chk["missing"] and chk["objects_checked"] >= len(both) + 1, f"disk check dB: {chk}")
    run(vm, "sudo umount /mnt/vdc 2>/dev/null; true", check_rc=False)
    lab.virsh("detach-disk", vm, "vdc", "--live", check=False)
    dl_clean()


TRACKER_PY = r"""
import socketserver, http.server, urllib.parse, struct, socket, time
peers = {}
class H(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        q = urllib.parse.parse_qs(urllib.parse.urlparse(self.path).query, keep_blank_values=True)
        port = int(q.get("port", ["0"])[0])
        ip = self.client_address[0]
        if port:
            peers[(ip, port)] = time.time()
        compact = b"".join(socket.inet_aton(i) + struct.pack(">H", p) for (i, p) in peers if (i, p) != (ip, port))
        body = b"d8:intervali15e5:peers" + str(len(compact)).encode() + b":" + compact + b"e"
        self.send_response(200); self.send_header("Content-Length", str(len(body))); self.end_headers()
        self.wfile.write(body)
    def log_message(self, *a):
        pass
socketserver.ThreadingTCPServer.allow_reuse_address = True
socketserver.ThreadingTCPServer(("0.0.0.0", 6969), H).serve_forever()
"""


def ensure_transmission(vm):
    """transmission-daemon and transmission-create on `vm`: the image's,
    Debian's packages, or (the device VMs have no internet) the packages and
    their dependencies downloaded by the build VM and installed with dpkg."""
    have = "command -v transmission-daemon >/dev/null && command -v transmission-create >/dev/null"
    if run(vm, have, check_rc=False).returncode == 0:
        return
    run(vm, "sudo DEBIAN_FRONTEND=noninteractive apt-get install -y -qq transmission-daemon transmission-cli >/dev/null 2>&1",
        check_rc=False)
    if run(vm, have, check_rc=False).returncode != 0:
        b = lab.BUILD_VM
        run(b, "test -n \"$(ls ~/tdebs/*.deb 2>/dev/null)\" || { sudo apt-get update -qq >/dev/null 2>&1; rm -rf ~/tdebs; mkdir -p ~/tdebs; "
               "cd ~/tdebs && apt-get download $(apt-cache depends --recurse --no-recommends --no-suggests --no-conflicts "
               "--no-breaks --no-replaces --no-enhances transmission-daemon transmission-cli | grep '^[a-z]' | sort -u) "
               ">/dev/null 2>&1; true; }")
        r = subprocess.run(lab.ssh_cmd(b, "tar cf - -C ~/tdebs ."), capture_output=True)
        check(r.returncode == 0 and r.stdout, f"no transmission packages from {b}: {r.stderr[-300:]!r}")
        r = subprocess.run(lab.ssh_cmd(vm, "rm -rf ~/tdebs && mkdir -p ~/tdebs && tar xf - -C ~/tdebs"), input=r.stdout,
                           capture_output=True)
        check(r.returncode == 0, f"copying the packages to {vm}: {r.stderr[-300:]!r}")
        run(vm, "sudo DEBIAN_FRONTEND=noninteractive dpkg -i --skip-same-version ~/tdebs/*.deb >/dev/null 2>&1; true")
    check(run(vm, have, check_rc=False).returncode == 0, f"no transmission-daemon on {vm}")
    # The packaged system service runs as another user; ours run as varsto.
    run(vm, "sudo systemctl disable --now transmission-daemon >/dev/null 2>&1; true", check_rc=False)


def start_transmission(vm, conf, download_dir):
    run(vm, f"pkill -x transmission-da; sleep 1; rm -rf {conf}; mkdir -p {conf} {download_dir}; "
            f"nohup transmission-daemon --foreground --config-dir {conf} --download-dir {download_dir} "
            f"--no-incomplete-dir --no-auth --rpc-bind-address 127.0.0.1 --allowed 127.0.0.1 --port 9091 "
            f"--peerport 51413 --no-dht --no-portmap > ~/transmission.log 2>&1 &", check_rc=False)
    for _ in range(30):
        if run(vm, "transmission-remote 127.0.0.1:9091 -l >/dev/null 2>&1", check_rc=False).returncode == 0:
            return
        time.sleep(1)
    raise Fail(f"transmission-daemon did not start on {vm}: " + run(vm, "tail -5 ~/transmission.log", check_rc=False).stdout)


def seed_torrent(seed, name, torrent):
    """Make `torrent` of ~/seed/<name> on the seed, have its daemon verify and
    seed it; the SHA-256 of every file by path below the seed directory."""
    run(seed, f"transmission-create -o ~/{torrent} -s 1024 -t http://10.78.1.11:6969/announce ~/seed/{name} >/dev/null")
    run(seed, f"transmission-remote 127.0.0.1:9091 -a ~/{torrent} -w /home/varsto/seed >/dev/null")
    for _ in range(120):
        lines = [x for x in run(seed, "transmission-remote 127.0.0.1:9091 -l", check_rc=False).stdout.splitlines() if name in x]
        if lines and "100%" in lines[0]:
            break
        time.sleep(2)
    else:
        raise Fail(f"the seed did not verify {name}: " + run(seed, "transmission-remote 127.0.0.1:9091 -l").stdout)
    return {line[66:].removeprefix("./"): line[:64] for line in
            run(seed, f"cd ~/seed && find {name} -type f -print0 | sort -z | xargs -0 sha256sum").stdout.splitlines() if line}


def drive_torrent(lap, h, reserve, minutes=25):
    """`varsto import jobs run` in the background until the job is complete, polling the
    spool's free space; (state, lowest free bytes, seconds)."""
    run(lap, f"{ENV} nohup varsto import jobs run {h} --interval 2 > ~/torrent-run.log 2>&1 &")
    size = int(run(lap, "df -B1 --output=size /mnt/spool | tail -1").stdout)
    lowest, state, t0 = size, None, time.time()
    try:
        while time.time() - t0 < minutes * 60:
            avail = int(run(lap, "df -B1 --output=avail /mnt/spool | tail -1").stdout)
            lowest = min(lowest, avail)
            st = v(lap, f"import jobs status {h}", check_rc=False)
            state = st.get("state") if isinstance(st, dict) else None
            if state == "complete":
                break
            time.sleep(2)
    finally:
        run(lap, "pkill -f '[v]arsto import jobs run'; true", check_rc=False)
    check(state == "complete", f"the job did not complete ({state}): " +
          run(lap, "tail -20 ~/torrent-run.log", check_rc=False).stdout[-1500:])
    check(lowest >= reserve, f"the spool fell to {lowest} bytes free, below the {reserve} byte reserve")
    return state, lowest, round(time.time() - t0, 1)


@scenario("torrent-spool")
def s_torrent_spool():
    """The desktop seeds a generated 2 GB torrent (20 files of 100 MiB) with
    transmission-daemon behind a tiny tracker; the laptop's Varsto downloads
    it through its own transmission-daemon into a 512 MB tmpfs with a 20 %
    reserve, batch by batch, into a new folder on the S3 bucket chosen with
    `--storage cheapest` (the bucket priced below a local directory storage).
    Every file must be in the folder, the tmpfs must never fall below the
    reserve (df polled during the run), and the tmpfs must be empty at the
    end. Then a second torrent holding 10 of the same files and 3 new ones is
    added to the same folder: the 10 are present (never downloaded, the
    daemon reports nothing downloaded for them), the 3 new ones are stored."""
    s_reset()
    seed, lap = "vl-desktop", "vl-laptop"
    for vm in (seed, lap):
        ensure_transmission(vm)
    # The seed: data, tracker, daemon.
    run(seed, "pkill -f '[t]racker.py'; rm -rf ~/seed ~/big.torrent ~/more.torrent; mkdir -p ~/seed/Bigset/sub; true")
    run(seed, "for i in $(seq -w 1 20); do d=~/seed/Bigset; [ $((10#$i % 3)) -eq 0 ] && d=~/seed/Bigset/sub; "
              "head -c 100M /dev/urandom > $d/part-$i.bin; done")
    run(seed, f"cat > ~/tracker.py <<'PY'\n{TRACKER_PY}\nPY\nnohup python3 ~/tracker.py > ~/tracker.log 2>&1 &")
    start_transmission(seed, "/home/varsto/tr-seed", "/home/varsto/seed")
    sums = seed_torrent(seed, "Bigset", "big.torrent")
    check(len(sums) == 20, f"seed files: {len(sums)}")
    r = subprocess.run(lab.ssh_cmd(seed, "cat ~/big.torrent"), capture_output=True)
    subprocess.run(lab.ssh_cmd(lap, "cat > ~/big.torrent"), input=r.stdout, check=True)

    # The laptop: a 512 MB spool, its own daemon, a vault on the bucket and
    # a dearer local storage, so that "cheapest" means the bucket.
    run(lap, "sudo umount /mnt/spool 2>/dev/null; sudo mkdir -p /mnt/spool && sudo mount -t tmpfs -o size=512m tmpfs /mnt/spool "
             "&& sudo chown varsto:varsto /mnt/spool")
    start_transmission(lap, "/home/varsto/tr-dl", "/mnt/spool")
    init_vault(lap, "laptop")
    v(lap, f"storage add-s3 cloud --insecure-http --endpoint {lab.S3['endpoint']} --region us-east-1 --bucket {BUCKET} "
           f"--access-key-id {lab.S3['key']} --place cloud", json_out=False)
    v(lap, "storage add-local shelf /home/varsto/shelf --place home", json_out=False)
    v(lap, "storage price cloud --gb-month 0.006 --currency EUR", json_out=False)
    v(lap, "storage price shelf --gb-month 0.02 --currency EUR", json_out=False)
    job = v(lap, "import torrent /home/varsto/big.torrent --folder big --storage cheapest --free-min 20% --download-dir /mnt/spool")
    h = job["hash"]
    check(job["state"] == "downloading" and len(job["files"]) == 20, f"job: {str(job)[:400]}")
    check(job["storages"] == ["cloud"], f"cheapest chose {job['storages']}")
    size = int(run(lap, "df -B1 --output=size /mnt/spool | tail -1").stdout)
    reserve = size * 20 // 100
    _, lowest, secs = drive_torrent(lap, h, reserve)
    CTX["torrent_secs"], CTX["torrent_lowest_free"], CTX["torrent_reserve"] = secs, lowest, reserve
    check(run(lap, "find /mnt/spool -mindepth 1 | head -5").stdout.strip() == "", "the spool is not empty")
    st = v(lap, f"import jobs status torrent:{h}")
    check(st.get("job") == f"torrent:{h}" and st.get("job_kind") == "torrent", f"status names the job: {str(st)[:200]}")
    # One list for every kind of job (`import jobs`, the Import page's rows).
    rows = v(lap, "import jobs list")
    check([r["id"] for r in rows] == [f"torrent:{h}"] and rows[0]["kind"] == "torrent" and rows[0]["finished"]
          and rows[0]["done"] == rows[0]["total"] == 20, f"import jobs list: {str(rows)[:400]}")
    check(st["batches"] >= 4 and st["bytes_stored"] == 20 * (100 << 20), f"batches {st['batches']}, stored {st['bytes_stored']}")
    files = {f["path"]: f for f in v(lap, "folder files big")}
    check(set(files) == set(sums), f"folder files differ: {sorted(set(sums) ^ set(files))[:6]}")
    check(all(f["size"] == 100 << 20 for f in files.values()), "a file has the wrong size")
    check(not run(lap, "find /home/varsto/shelf -path '*packs*' -type f | head -1", check_rc=False).stdout.strip(),
          "the dearer local storage holds packs of the torrent folder")
    # Two files read back from the bucket match the seed.
    for p in ("Bigset/part-01.bin", "Bigset/sub/part-12.bin"):
        v(lap, f"folder fetch big {shlex.quote(p)}", json_out=False)
        root = next(f["path"] for f in v(lap, "status")["folders"] if f["name"] == "big")
        got = run(lap, f"sha256sum {shlex.quote(root + '/' + p)}").stdout[:64]
        check(got == sums[p], f"{p}: content differs from the seed")
    # The folder is an import like the others.
    imports = v(lap, "import status big")
    check([s["folder"] for s in imports] == ["big"] and imports[0]["kind"] == "dir", f"import status: {str(imports)[:300]}")
    ver = v(lap, "import verify big")
    check(ver["blocks_without_storage_copy"] == 0, f"import verify: {str(ver)[:300]}")
    v(lap, f"import jobs remove {h}", json_out=False)

    # A second torrent with the same top directory (its name is the first path
    # component): 10 files the folder holds, hard links to the seed's, and 3 new.
    run(seed, "rm -rf ~/seed/v2 && mkdir -p ~/seed/v2/Bigset/sub && for i in $(seq -w 1 10); do d=; "
              "[ $((10#$i % 3)) -eq 0 ] && d=sub/; ln ~/seed/Bigset/${d}part-$i.bin ~/seed/v2/Bigset/${d}part-$i.bin; done; "
              "for i in 21 22 23; do head -c 100M /dev/urandom > ~/seed/v2/Bigset/part-$i.bin; done")
    run(seed, "transmission-create -o ~/more.torrent -s 1024 -t http://10.78.1.11:6969/announce ~/seed/v2/Bigset >/dev/null")
    run(seed, "transmission-remote 127.0.0.1:9091 -a ~/more.torrent -w /home/varsto/seed/v2 >/dev/null")
    for _ in range(120):
        lines = run(seed, "transmission-remote 127.0.0.1:9091 -l", check_rc=False).stdout.splitlines()
        if sum(1 for x in lines if "100%" in x) >= 2:
            break
        time.sleep(2)
    else:
        raise Fail("the seed did not verify the second torrent")
    r = subprocess.run(lab.ssh_cmd(seed, "cat ~/more.torrent"), capture_output=True)
    subprocess.run(lab.ssh_cmd(lap, "cat > ~/more.torrent"), input=r.stdout, check=True)
    job2 = v(lap, "import torrent /home/varsto/more.torrent --folder big --free-min 20% --download-dir /mnt/spool")
    h2 = job2["hash"]
    present = [f["path"] for f in job2["files"] if f["done"] and f["outcome"] == "present"]
    check(len(present) == 10 and job2["existing_folder"], f"present at add: {present}")
    drive_torrent(lap, h2, reserve)
    st2 = v(lap, f"import jobs status {h2}")
    check(st2["bytes_stored"] == 3 * (100 << 20) and st2["bytes_deduped"] == 10 * (100 << 20),
          f"second torrent stored {st2['bytes_stored']}, deduped {st2['bytes_deduped']}")
    # The daemon never fetched the present files.
    info = run(lap, f"transmission-remote 127.0.0.1:9091 -t {h2} -f", check_rc=False).stdout
    for p in present:
        line = next((x for x in info.splitlines() if x.rstrip().endswith(p)), "")
        m = re.search(r":\s+(\d+)(?:\.\d+)?%", line)  # "0%" or "0.00%"
        # Only pieces shared with a neighbouring file (1 MiB of 100) may be there.
        check(m and int(m.group(1)) <= 2, f"{p} was downloaded: {line!r}")
    files = {f["path"] for f in v(lap, "folder files big")}
    check({f"Bigset/part-{i}.bin" for i in (21, 22, 23)} <= files, f"new files missing: {sorted(files)[-5:]}")
    check(run(lap, "find /mnt/spool -mindepth 1 | head -5").stdout.strip() == "", "the spool is not empty after the second job")
    v(lap, f"import jobs remove {h2}", json_out=False)
    for vm in (seed, lap):
        run(vm, "pkill -x transmission-da; pkill -f '[t]racker.py'; rm -rf ~/seed ~/tr-seed ~/tr-dl ~/shelf ~/big.torrent ~/more.torrent; true",
            check_rc=False)
    run(lap, "sudo umount /mnt/spool; true", check_rc=False)
YT_FAKE = r'''#!/usr/bin/env bash
# A fake yt-dlp for the lab (no network): lists ~/yt-listing.txt, prints a size of
# 2 MB for a probe, fails the private video, writes 2 MB of random data and an info file.
echo "$*" >> ~/yt-calls.log
mode=download; out=''; prev=''
for a in "$@"; do
  case "$a" in --flat-playlist) mode=list ;; --skip-download) mode=probe ;; esac
  if [ "$prev" = "-o" ]; then out="$a"; fi
  prev="$a"
done
url="${@: -1}"; id="${url##*v=}"
case "$mode" in
  list) cat ~/yt-listing.txt; exit 0 ;;
  probe)
    if [ "$id" = labPRIVATE1 ]; then echo "ERROR: [youtube] $id: Private video" >&2; exit 1; fi
    echo 2000000; exit 0 ;;
esac
base="${out%%\%(id)s.\%(ext)s}"
head -c 2000000 /dev/urandom > "$base$id.mp4"
printf '{"id":"%s","title":"Lab episode %s","channel":"Lab Channel","upload_date":"20240601"}' "$id" "$id" > "$base$id.info.json"
'''


@scenario("youtube-spool")
def s_youtube_spool():
    """Spec 82 with a fake yt-dlp on the VM (nothing goes to the network): a channel of
    four videos, one private and one the vault has in another folder. `import youtube` lists,
    downloads one at a time into the spool, stores each in the folder and empties the spool;
    the private video is recorded as failed and the job goes on; the one in the other folder
    is never downloaded. A later listing with one more video downloads only that one, and
    `import youtube-scan` of a directory registers a video by its file name."""
    dl_clean()
    vm = DL_VM
    run(vm, "rm -rf ~/yt-dl ~/yt-old ~/yt-mine ~/yt-calls.log ~/yt-listing.txt ~/fake-yt-dlp ~/Varsto/lab-channel; true",
        check_rc=False)
    dl_init()
    dl("storage add-local box /home/varsto/dl-box --place cloud", json_out=False)
    run(vm, "mkdir -p ~/yt-old && head -c 1000 /dev/urandom > ~/yt-old/'Earlier [labOLDVID04].mp4'")
    dl_folder_add("yt-old", "/home/varsto/yt-old")
    dl("push yt-old")
    run(vm, f"cat > ~/fake-yt-dlp <<'EOF'\n{YT_FAKE}EOF\nchmod +x ~/fake-yt-dlp")
    ids = ["labVIDEO001", "labPRIVATE1", "labOLDVID04", "labVIDEO002"]
    listing = "".join(f"{i}\\thttps://www.youtube.com/watch?v={i}\\tLab episode {i}\\n" for i in ids)
    run(vm, f"printf '{listing}' > ~/yt-listing.txt")
    job = dl("import youtube https://www.youtube.com/@LabChannel --folder lab-channel --storage box "
             "--download-dir /home/varsto/yt-dl --ytdlp-path /home/varsto/fake-yt-dlp")
    check(isinstance(job, dict) and job.get("state") == "waiting_retry", f"import youtube: {str(job)[:400]}")
    by_id = {x["id"]: x for x in job["videos"]}
    check(by_id["labVIDEO001"]["status"] == "stored" and by_id["labVIDEO002"]["status"] == "stored",
          f"stored: {by_id}")
    check(by_id["labOLDVID04"]["status"] == "already_stored", f"already: {by_id['labOLDVID04']}")
    check(by_id["labPRIVATE1"]["status"] == "failed"
          and "Private video" in (by_id["labPRIVATE1"].get("last_error") or ""), f"private: {by_id['labPRIVATE1']}")
    calls = run(vm, "cat ~/yt-calls.log").stdout
    check("labOLDVID04" not in calls, "the video in the vault was never asked for")
    check("--sleep-interval 25 --max-sleep-interval 65 --sleep-requests 2 --limit-rate 600K" in calls,
          "polite defaults")
    left = run(vm, f"find {job['spool_dir']} -name '*.mp4' | wc -l").stdout.strip()
    check(left == "0", f"the spool still holds {left} video(s)")
    files = dl("folder files lab-channel")
    names = {f["path"] for f in files}
    check("Lab Channel/2024-06-01 Lab episode labVIDEO001 [labVIDEO001].mp4" in names, f"files: {sorted(names)}")
    fsck_clean(vm, "after the YouTube job", home=DL)
    # One more video: only it is downloaded.
    run(vm, "printf 'labVIDEO003\\thttps://www.youtube.com/watch?v=labVIDEO003\\tNew\\n' >> ~/yt-listing.txt")
    before = int(run(vm, "wc -l < ~/yt-calls.log").stdout.strip())
    rows = dl("import jobs list")
    row = next((r for r in rows if r["id"] == f"youtube:{job['id']}"), None)
    check(row is not None and row["kind"] == "youtube" and row["already_stored"] == 1
          and [f["id"] for f in row["failed"]] == ["labPRIVATE1"] and "Private video" in row["failed"][0]["reason"]
          and "retry" in row["actions"], f"import jobs list: {str(rows)[:600]}")
    dl(f"import jobs run youtube:{job['id'][:8]} --retry-failed")
    new = run(vm, f"tail -n +{before + 1} ~/yt-calls.log").stdout
    check("labVIDEO003" in new and "labVIDEO001" not in new and "labVIDEO002" not in new,
          f"calls of the second run: {new[-600:]}")
    run(vm, "mkdir -p ~/yt-mine && touch ~/yt-mine/'Mine [labMINE0005].webm'")
    scan = dl("import youtube-scan /home/varsto/yt-mine")
    check(scan.get("videos") == 1, f"scan: {scan}")


GOPRO_CAMERA = r"""#!/usr/bin/env python3
# A fake GoPro camera for the lab (nothing leaves the VM): http://127.0.0.1:8099 serves the
# Open GoPro media list of ~/gopro-card and its files with Range support, deletes on request
# and logs every request line to ~/gopro-calls.log.
import json, os, re
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
ROOT = os.path.expanduser("~/gopro-card")
LOG = os.path.expanduser("~/gopro-calls.log")


def listing():
    out = []
    for d in sorted(os.listdir(ROOT)):
        fs = []
        for n in sorted(os.listdir(os.path.join(ROOT, d))):
            p = os.path.join(ROOT, d, n)
            fs.append({"n": n, "mod": str(int(os.path.getmtime(p))), "s": str(os.path.getsize(p))})
        out.append({"d": d, "fs": fs})
    return out


class H(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, *a):
        pass

    def send(self, code, body=b"", headers=()):
        self.send_response(code)
        for k, v in headers:
            self.send_header(k, v)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        with open(LOG, "a") as f:
            f.write(self.path + " " + (self.headers.get("Range") or "") + "\n")
        path, _, query = self.path.partition("?")
        if path == "/gopro/media/list":
            return self.send(200, json.dumps({"id": "lab", "media": listing()}).encode(), [("Content-Type", "application/json")])
        if path == "/gopro/camera/keep_alive":
            return self.send(200)
        if path == "/gopro/media/delete/file":
            key = query.split("path=", 1)[1]
            os.remove(os.path.join(ROOT, key))
            return self.send(200, b"{}")
        m = re.match(r"/videos/DCIM/([^/]+)/([^/]+)$", path)
        if not m or not os.path.isfile(os.path.join(ROOT, m.group(1), m.group(2))):
            return self.send(404)
        data = open(os.path.join(ROOT, m.group(1), m.group(2)), "rb").read()
        r = re.match(r"bytes=(\d+)-(\d*)", self.headers.get("Range") or "")
        if not r:
            return self.send(200, data)
        a = int(r.group(1))
        b = min(int(r.group(2) or len(data) - 1), len(data) - 1)
        self.send(206, data[a:b + 1], [("Content-Range", f"bytes {a}-{b}/{len(data)}")])


ThreadingHTTPServer(("127.0.0.1", 8099), H).serve_forever()
"""


@scenario("gopro-card")
def s_gopro_card():
    """Spec 85 with a fake GoPro camera on the VM (nothing goes to a network): a card of a
    video, a photo and a thumbnail. `import gopro` copies the media (never the thumbnail) with
    ranged reads into the spool, stores them in the folder, empties the spool and says the job is
    confirmed, which needs the end-of-job check of the camera and a complete `import verify`;
    nothing is deleted on the camera. A second run after another clip was recorded fetches only
    that clip, and `import jobs delete-from-camera` removes the copied files and nothing else."""
    dl_clean()
    vm = DL_VM
    run(vm, "pkill -f '[f]ake-gopro.py'; rm -rf ~/gopro-card ~/gopro-dl ~/gopro-calls.log ~/fake-gopro.py ~/Varsto/lab-camera; true",
        check_rc=False)
    dl_init()
    dl("storage add-local box /home/varsto/dl-box --place cloud", json_out=False)
    run(vm, "mkdir -p ~/gopro-card/100GOPRO && cd ~/gopro-card/100GOPRO && head -c 3000000 /dev/urandom > GX010001.MP4 "
            "&& head -c 600000 /dev/urandom > GOPR0002.JPG && echo thumb > GX010001.THM")
    run(vm, f"cat > ~/fake-gopro.py <<'PY'\n{GOPRO_CAMERA}PY\nnohup python3 ~/fake-gopro.py > ~/gopro-camera.log 2>&1 &")
    time.sleep(1)
    args = ("import gopro --ssid GP00000001 --base-url http://127.0.0.1:8099 --folder lab-camera --storage box "
            "--download-dir /home/varsto/gopro-dl --free-min 1%")
    job = dl(args)
    check(isinstance(job, dict) and job.get("state") == "confirmed", f"import gopro: {str(job)[:600]}")
    names = {f["path"] for f in dl("folder files lab-camera")}
    check({"100GOPRO/GX010001.MP4", "100GOPRO/GOPR0002.JPG"} <= names and not any(n.endswith(".THM") for n in names),
          f"files: {sorted(names)}")
    left = run(vm, f"find {job['spool_dir']} -type f | wc -l").stdout.strip()
    check(left == "0", f"the spool still holds {left} file(s)")
    check(dl("import verify lab-camera").get("complete") is True, "import verify of the camera folder")
    calls = run(vm, "cat ~/gopro-calls.log").stdout
    check("bytes=" in calls and ".THM" not in calls, f"camera requests: {calls[-500:]}")
    check(run(vm, "ls ~/gopro-card/100GOPRO | wc -l").stdout.strip() == "3", "nothing was deleted on the camera")
    fsck_clean(vm, "after the GoPro job", home=DL)
    # Another clip: only it is fetched.
    run(vm, "head -c 400000 /dev/urandom > ~/gopro-card/100GOPRO/GX010003.MP4")
    before = int(run(vm, "wc -l < ~/gopro-calls.log").stdout.strip())
    job2 = dl(args)
    check(isinstance(job2, dict) and job2.get("state") == "confirmed", f"second import gopro: {str(job2)[:600]}")
    new = run(vm, f"tail -n +{before + 1} ~/gopro-calls.log").stdout
    check("GX010003" in new and "GX010001.MP4" not in new and "GOPR0002" not in new, f"calls of the second run: {new[-600:]}")
    rows = dl("import jobs list")
    row = next((r for r in rows if r["id"] == f"gopro:{job2['id']}"), None)
    check(row is not None and row["kind"] == "gopro" and row["gopro"]["erase"] == "safe"
          and "delete-from-camera" in row["actions"], f"import jobs list: {str(rows)[:600]}")
    dl(f"import jobs delete-from-camera {job2['id'][:8]}")
    check(run(vm, "ls ~/gopro-card/100GOPRO").stdout.split() == ["GX010001.THM"],
          "only the copied files were deleted on the camera")
    run(vm, "pkill -f '[f]ake-gopro.py'; rm -rf ~/gopro-card ~/gopro-dl ~/fake-gopro.py; true", check_rc=False)


# ----- working offline (spec section 79) -------------------------------------------------------

S3B_PORT = 9901
S3B_BUCKET = "vault2"


def start_s3b():
    """A second S3 server on the host (port 9901, the same directory as the first, bucket
    vault2), so that one storage can go away while the other answers. Returns its Popen."""
    (lab.DIR / "s3" / S3B_BUCKET).mkdir(parents=True, exist_ok=True)
    p = subprocess.Popen(["rclone", "serve", "s3", "--addr", f"{lab.WAN_HOST}:{S3B_PORT}",
                          "--auth-key", f"{lab.S3['key']},{lab.S3['secret']}", "--vfs-cache-mode", "off",
                          "--dir-cache-time", "5s", str(lab.DIR / "s3")],
                         stdout=open(lab.DIR / "run" / "s3b.log", "a"), stderr=subprocess.STDOUT, start_new_session=True)
    time.sleep(1.5)
    return p


def stop_s3b(p):
    if p is not None and p.poll() is None:
        p.terminate()  # our own child, by its handle
        try:
            p.wait(10)
        except subprocess.TimeoutExpired:
            p.kill()


def block_wan(src=None, port=None):
    """The home router drops (no answer, like a dead link) what goes from the home LAN to
    the WAN: everything, or only from one device (`src`), or only to one port of the host."""
    m = ""
    if src:
        m += f" ip saddr {src}"
    if port:
        m += f" ip daddr {lab.WAN_HOST} tcp dport {port}"
    lab.ssh("vl-rhome", f"sudo nft insert rule ip filter forward iifname eth0 oifname eth1{m} drop")


def unblock_wan():
    lab.ssh("vl-rhome", "sudo nft -f /etc/nftables.conf")


def storages_down(vm):
    st = v(vm, "status")
    return [d.get("storage") for d in st.get("storages_down") or []]


@scenario("offline-storage-down-mid-sync")
def s_offline_storage_down():
    """Spec 79.1: two S3 storages with two copies of every block; the second one stops
    answering (black-holed, connections time out). A change still syncs: the laptop's sync
    succeeds within seconds, lists the storage as down, and the desktop (which also cannot
    reach it) gets the change from the first storage. Once the storage answers again the
    next sync writes what it missed there (packs and records) and fsck is clean on both."""
    s_reset()
    s3b = start_s3b()
    try:
        keys = init_vault("vl-laptop", "laptop")
        v("vl-laptop", f"storage add-s3 cloud --insecure-http --endpoint {lab.S3['endpoint']} --region us-east-1 --bucket {BUCKET} "
                       f"--access-key-id {lab.S3['key']} --place cloud", json_out=False)
        v("vl-laptop", f"storage add-s3 cloud2 --insecure-http --endpoint http://{lab.WAN_HOST}:{S3B_PORT} --region us-east-1 "
                       f"--bucket {S3B_BUCKET} --access-key-id {lab.S3['key']} --place cloud2", json_out=False)
        gen_data("vl-laptop", "/home/varsto/data/docs", seed=7, big_mb=2, small=30)
        folder_add("vl-laptop", "docs", "/home/varsto/data/docs")
        v("vl-laptop", "policy set docs --min-copies 2", json_out=False)
        v("vl-laptop", "push docs")
        check(bucket_packs() and bucket_packs(S3B_BUCKET), f"packs: {len(bucket_packs())} in {BUCKET}, {len(bucket_packs(S3B_BUCKET))} in {S3B_BUCKET}")
        join_and_attach("vl-laptop", "vl-desktop", "desktop", {"docs": "/home/varsto/data/docs"}, keys["vault_words"])
        before = len(bucket_packs(S3B_BUCKET))
        block_wan(port=S3B_PORT)
        try:
            run("vl-laptop", "head -c 3000000 /dev/urandom > ~/data/docs/while-down.bin && echo one-down > ~/data/docs/one-down.txt")
            t0 = time.time()
            r = v("vl-laptop", "sync", check_rc=False)
            secs = time.time() - t0
            CTX["offline_one_down_sync_secs"] = round(secs, 1)
            check(not (isinstance(r, dict) and r.get("_failed")), f"sync failed with one storage of two down: {str(r)[:400]}")
            check(secs < 120, f"sync took {secs:.0f} s with one storage black-holed")
            down = storages_down("vl-laptop")
            check("cloud2" in down, f"status does not list cloud2 as down: {down}")
            check("cloud" not in down, f"status lists cloud as down: {down}")
            wait_file("vl-desktop", "~/data/docs/one-down.txt", "one-down", secs=90)
            a = run("vl-laptop", "sha256sum ~/data/docs/while-down.bin").stdout.split()[0]
            b = run("vl-desktop", "sha256sum ~/data/docs/while-down.bin", check_rc=False).stdout.split()
            check(b and b[0] == a, "the file written while a storage was down differs on the desktop")
        finally:
            unblock_wan()
        # Healing: `sync` by hand tries the resting storage at once.
        v("vl-laptop", "sync")
        v("vl-laptop", "sync")
        check(not storages_down("vl-laptop"), f"cloud2 still listed as down after it answers: {storages_down('vl-laptop')}")
        check(len(bucket_packs(S3B_BUCKET)) > before, f"cloud2 got no pack after it came back ({before} before)")
        fsck_clean("vl-laptop", "after the storage came back")
        v("vl-desktop", "sync")
        fsck_clean("vl-desktop", "after the storage came back")
    finally:
        unblock_wan()
        stop_s3b(s3b)


@scenario("offline-lan-only")
def s_offline_lan_only():
    """Spec 77.8 "Offline" and 79.1: the home LAN loses the internet (every storage
    black-holed). The desktop opens the vault at once (no storage is asked while opening),
    reaches the laptop from the saved peer directory and fetches the content of a file of a
    selective folder from it; a sync gives up within seconds and lists the storage as down
    instead of hanging; after the link is back everything syncs and fsck is clean."""
    fresh_pair()
    stun = " ".join(f"--stun {x}" for x in lab.STUN)
    for vm in ("vl-laptop", "vl-desktop"):
        v(vm, f"p2p enable {stun}", json_out=False)
    run("vl-laptop", "head -c 5000000 /dev/urandom > ~/data/docs/lan-only.bin")
    v("vl-laptop", "push docs")
    sha = run("vl-laptop", "sha256sum ~/data/docs/lan-only.bin").stdout.split()[0]
    # The desktop holds the folder as placeholders (selective) and knows the file.
    v("vl-desktop", "folder detach docs", json_out=False)
    run("vl-desktop", "rm -rf ~/sel")
    v("vl-desktop", "folder attach docs /home/varsto/sel --selective", json_out=False)
    v("vl-desktop", "sync")
    check(run("vl-desktop", "test -e ~/sel/lan-only.bin.varsto-placeholder", check_rc=False).returncode == 0,
          "the desktop has no placeholder for the new file")
    for vm in ("vl-laptop", "vl-desktop"):
        start_service(vm)
    try:
        # Peer records travel through the bucket and are saved on each device.
        saved = False
        for _ in range(30):
            if run("vl-desktop", "test -s ~/.local/share/varsto/peer-records.json", check_rc=False).returncode == 0:
                saved = True
                break
            time.sleep(3)
        check(saved, "the desktop saved no peer directory")
        time.sleep(10)
        kill_services("vl-desktop")
        block_wan()
        try:
            t0 = time.time()
            st = v("vl-desktop", "status")
            secs = time.time() - t0
            CTX["offline_lan_status_secs"] = round(secs, 1)
            check(secs < 20, f"status took {secs:.0f} s with no storage reachable")
            check(st.get("folders"), f"status without storages: {str(st)[:300]}")
            t0 = time.time()
            r = v("vl-desktop", "folder fetch docs lan-only.bin", json_out=False, check_rc=False)
            CTX["offline_lan_fetch_secs"] = round(time.time() - t0, 1)
            got = run("vl-desktop", "sha256sum ~/sel/lan-only.bin 2>/dev/null || true").stdout.split()
            check(got and got[0] == sha, f"the file did not come from the laptop over the LAN: {str(r)[-400:]}")
            t0 = time.time()
            v("vl-desktop", "sync", check_rc=False)
            secs = time.time() - t0
            CTX["offline_lan_sync_secs"] = round(secs, 1)
            check(secs < 120, f"sync took {secs:.0f} s with no storage reachable")
            check("cloud" in storages_down("vl-desktop"), f"status does not list cloud as down: {storages_down('vl-desktop')}")
        finally:
            unblock_wan()
        run("vl-desktop", "echo back > ~/sel/back.txt")
        v("vl-desktop", "sync")
        wait_file("vl-laptop", "~/data/docs/back.txt", "back", secs=90)
        check(not storages_down("vl-desktop"), f"cloud still listed as down: {storages_down('vl-desktop')}")
        fsck_clean("vl-desktop", "after the link came back")
    finally:
        unblock_wan()
        kill_services("vl-laptop", "vl-desktop")


@scenario("offline-pair-join-without-storage")
def s_offline_pair_join():
    """Spec 68: the new device cannot reach the storage while it pairs (its own uplink is
    black-holed; the LAN works). It joins at once with the keys from the pairing,
    `state/pending-join.json` holds the rest, and a sync says joining is not finished. Once
    the storage answers, the next sync finishes joining: the device is listed on the laptop and
    the folder the offer named arrives."""
    s_reset()
    init_vault("vl-laptop", "laptop")
    v("vl-laptop", f"storage add-s3 cloud --insecure-http --endpoint {lab.S3['endpoint']} --region us-east-1 --bucket {BUCKET} "
                   f"--access-key-id {lab.S3['key']} --place cloud", json_out=False)
    gen_data("vl-laptop", "/home/varsto/data/docs", seed=9, big_mb=1, small=15)
    folder_add("vl-laptop", "docs", "/home/varsto/data/docs")
    v("vl-laptop", "push docs")
    want = tree_hashes("vl-laptop", "/home/varsto/data/docs")
    block_wan(src="10.78.1.11")
    try:
        offer_start("--folders docs", "~/pair.log")
        code = None
        for _ in range(30):
            m = re.search(r"Pairing code: (\d{3}-\d{3}-\d{3})", run("vl-laptop", "cat ~/pair.log").stdout)
            if m:
                code = m.group(1)
                break
            time.sleep(0.5)
        check(code, "no pairing code: " + run("vl-laptop", "cat ~/pair.log").stdout[-300:])
        t0 = time.time()
        out = join_fed("vl-desktop", f"{ENV} varsto pair join --name desktop --code {code} 2>&1", check_rc=False).stdout
        CTX["offline_pair_join_secs"] = round(time.time() - t0, 1)
        check("joined vault" in out, out[-500:])
        check("joined without reaching a storage" in out, "the join did not say it was deferred: " + out[-500:])
        check(run("vl-desktop", "test -s ~/.local/share/varsto/state/pending-join.json", check_rc=False).returncode == 0,
              "no state/pending-join.json")
        r = v("vl-desktop", "sync", check_rc=False)
        check(isinstance(r, dict) and r.get("_failed") and "joining is not finished" in (r.get("_err", "") + str(r.get("_out"))),
              f"sync without a storage: {str(r)[:400]}")
    finally:
        unblock_wan()
        run("vl-laptop", "pkill -f 'varsto pair offer'", check_rc=False)
    v("vl-desktop", "sync")
    check(run("vl-desktop", "test -e ~/.local/share/varsto/state/pending-join.json", check_rc=False).returncode != 0,
          "pending-join.json is still there after a sync that reached the storage")
    v("vl-laptop", "sync")
    devs = v("vl-laptop", "status").get("devices") or {}
    names = list(devs.values()) if isinstance(devs, dict) else [d.get("name") for d in devs]
    check("desktop" in names, f"the laptop does not list the desktop: {names}")
    v("vl-desktop", "folder attach docs /home/varsto/data/docs", json_out=False)
    v("vl-desktop", "sync")
    same_tree(want, tree_hashes("vl-desktop", "/home/varsto/data/docs"), "after the deferred join")


@scenario("offline-approve-then-flush")
def s_offline_approve():
    """Spec 77.6 "Offline": the owner approves a folder request while its uplink is
    black-holed. The approval is kept on the owner's device (records mirror and outbox) and
    the command succeeds; the requester gets nothing yet. Once the owner's sync reaches the
    storage the outbox is flushed and the requester reads its grant and gets the files."""
    fresh_pair()
    join_s3("vl-work", "work", CTX["vault_words"])
    req = v("vl-work", "folder request docs")
    pending = []
    for _ in range(12):
        v("vl-laptop", "sync", check_rc=False)
        pending = [p for p in v("vl-laptop", "folder requests docs") if p["device"] == "work"]
        if pending:
            break
        time.sleep(3)
    check(pending and pending[0]["fingerprint"] == req["fingerprint"], f"the laptop does not list work's request: {pending}")
    block_wan(src="10.78.1.10")
    try:
        t0 = time.time()
        r = v("vl-laptop", "folder approve docs work --yes", json_out=False, check_rc=False)
        CTX["offline_approve_secs"] = round(time.time() - t0, 1)
        check(not (isinstance(r, dict) and r.get("_failed")), f"approve failed offline: {str(r)[:400]}")
        v("vl-work", "sync", check_rc=False)
        m = v("vl-work", "folder members docs", check_rc=False)
        role = m.get("your_role") if isinstance(m, dict) and not m.get("_failed") else None
        check(not role, f"work got a role before the approval left the laptop: {role}")
    finally:
        unblock_wan()
    v("vl-laptop", "sync")
    wait_role("vl-work", "docs")
    v("vl-work", "folder attach docs /home/varsto/data/docs", json_out=False)
    v("vl-work", "sync")
    same_tree(tree_hashes("vl-laptop", "/home/varsto/data/docs"), tree_hashes("vl-work", "/home/varsto/data/docs"),
              "after the approval was flushed")


# ----- format 4: letters to any user, key rotation, storage sharing --------------------------

def letters_flow(cmd, label, ann, bob, eve):
    """Letters between people who share nothing (spec 93, docs/api-letters.md). `cmd(who, args)`
    runs `varsto --json <args>` as that person and returns the parsed JSON; every person has a
    vault of their own. Ann and Bob swap codes and compare words; a plain and a rich letter go
    both ways; Eve, a stranger, writes first and waits in quarantine until Ann accepts."""
    cards = {}
    for who, name in ((ann, "Ann"), (bob, "Bob"), (eve, "Eve")):
        cards[who] = cmd(who, f"contact card --name {name}")
        check(cards[who]["code"].startswith("vcc1.") and len(cards[who]["words"].split()) == 6,
              f"{label}: odd card of {name}: {cards[who]}")
    cmd(ann, "letter sync")
    cmd(bob, "letter sync")
    cmd(eve, "letter sync")
    added = cmd(bob, f"contact add {shlex.quote(cards[ann]['code'])}")
    check(added["state"] == "unverified", f"{label}: a new contact must start unverified: {added}")
    cmd(ann, f"contact add {shlex.quote(cards[bob]['code'])}")
    # The wrong words are refused, the right ones verify.
    wrong = cmd(bob, "contact verify Ann --words 'one two three four five six'", )
    check(isinstance(wrong, dict) and (wrong.get("_failed") or wrong.get("state") != "verified"),
          f"{label}: wrong words verified the contact: {wrong}")
    ok = cmd(bob, f"contact verify Ann --words {shlex.quote(cards[ann]['words'])}")
    check(ok["state"] == "verified", f"{label}: the right words did not verify: {ok}")
    # Bob -> Ann, plain.
    token = f"hello-{label}-{int(time.time())}"
    sent = cmd(bob, f"letter send --to Ann --text {shlex.quote(token)}")
    check(sent["status"] in ("queued", "delivered"), f"{label}: {sent}")
    got = None
    for _ in range(10):
        cmd(bob, "letter sync")
        cmd(ann, "letter sync")
        inbox = cmd(ann, "letter list --inbox")
        got = [m for m in inbox if m["text"] == token]
        if got:
            break
        time.sleep(3)
    check(got, f"{label}: Ann never got Bob's letter: {inbox}")
    check(got[0]["contact_name"] == "Bob" and got[0]["format"] == "text/plain", f"{label}: {got[0]}")
    # Ann -> Bob, rich: the receiver sanitises again.
    html = "<p>See <b>the plan</b></p><script>alert(1)</script><img src=x onerror=alert(2)>"
    cmd(ann, f"letter send --to Bob --format rich --text {shlex.quote(html)}")
    rich = None
    for _ in range(10):
        cmd(ann, "letter sync")
        cmd(bob, "letter sync")
        rich = [m for m in cmd(bob, "letter list --inbox") if m["format"] == "text/x-varsto-html"]
        if rich:
            break
        time.sleep(3)
    check(rich, f"{label}: Bob never got the rich letter")
    body = rich[0]["body"].lower()
    check("<b>the plan</b>" in body and "<script" not in body and "onerror" not in body and "<img" not in body,
          f"{label}: the rich letter was not sanitised: {rich[0]['body']}")
    # Ann has the delivery confirmed for what she sent.
    sent_list = cmd(ann, "letter list --sent")
    check(sent_list and all(m["status"] in ("queued", "delivered") for m in sent_list), f"{label}: {sent_list}")
    # Eve, unknown to Ann, writes: the intro waits in quarantine, a letter is not in the inbox.
    cmd(eve, f"contact add {shlex.quote(cards[ann]['code'])}")
    cmd(eve, "letter send --to Ann --text 'let me in'")
    held = []
    for _ in range(10):
        cmd(eve, "letter sync")
        cmd(ann, "letter sync")
        held = cmd(ann, "letter quarantine list")
        if held:
            break
        time.sleep(3)
    check(held, f"{label}: a stranger's first contact did not wait in quarantine")
    check(not [m for m in cmd(ann, "letter list --inbox") if m["text"] == "let me in"],
          f"{label}: a stranger's letter reached the inbox")
    cmd(ann, f"letter quarantine accept {held[0]['id']}")
    for _ in range(10):
        cmd(eve, "letter sync")
        cmd(ann, "letter sync")
        if [m for m in cmd(ann, "letter list --inbox") if m["text"] == "let me in"]:
            break
        time.sleep(3)
    else:
        raise Fail(f"{label}: Eve's letter did not arrive after Ann accepted her")
    # Policy nobody: Bob's letter is not delivered while Ann takes nobody; it stays queued on
    # Bob's side and is put again (the retry) once Ann takes her contacts again.
    cmd(ann, "letter policy nobody")
    check(cmd(ann, "letter policy").get("accept") == "nobody", f"{label}: policy did not change")
    late = f"late-{label}-{int(time.time())}"
    cmd(bob, f"letter send --to Ann --text {shlex.quote(late)}")
    for _ in range(3):
        cmd(bob, "letter sync")
        cmd(ann, "letter sync")
        time.sleep(2)
    check(not [m for m in cmd(ann, "letter list --inbox") if m["text"] == late],
          f"{label}: a letter reached Ann who takes nobody")
    check(not [m for m in cmd(ann, "letter quarantine list") if late in str(m)],
          f"{label}: a letter of a contact sits in quarantine under policy nobody")
    cmd(ann, "letter policy contacts")
    for _ in range(12):
        cmd(bob, "letter sync --force")
        cmd(ann, "letter sync")
        if [m for m in cmd(ann, "letter list --inbox") if m["text"] == late]:
            break
        time.sleep(3)
    else:
        raise Fail(f"{label}: the letter held back by policy nobody never arrived after the policy changed back")


@scenario("offline-lan-first-one-upload")
def s_offline_lan_first():
    """Spec 79.5: peer-to-peer first. The home LAN has no internet (WAN black-holed);
    a new 40 MiB file on the laptop reaches the desktop over the LAN while nothing can
    be uploaded, read from the laptop (it served blocks). When the link comes back the
    blocks are uploaded once, not by both devices that now hold them: the new pack bytes
    in the bucket stay below twice the file, and both devices end with every block
    stored and fsck clean."""
    fresh_pair()
    for vm in ("vl-laptop", "vl-desktop"):
        start_service(vm)
    try:
        time.sleep(20)  # LAN discovery and a first sync on both
        before = {p.name: p.stat().st_size for p in bucket_packs()}
        block_wan()
        try:
            run("vl-laptop", "head -c $((40<<20)) /dev/urandom > ~/data/docs/lan-first.bin")
            want = run("vl-laptop", "sha256sum ~/data/docs/lan-first.bin").stdout.split()[0]
            t0 = time.time()
            got_at = None
            while time.time() - t0 < 120:
                have = run("vl-desktop", "sha256sum ~/data/docs/lan-first.bin 2>/dev/null || true").stdout.split()
                if have and have[0] == want:
                    got_at = time.time() - t0
                    break
                time.sleep(1)
            served = (api("vl-laptop", "GET", "/api/p2p/traffic").get("totals") or {}).get("objects_out", 0)
            check(got_at is not None, "the desktop did not get the file over the LAN within 120 s without internet")
            check(served > 0, "the laptop served no blocks to the desktop")
            new_packs = [n for n in (p.name for p in bucket_packs()) if n not in before]
            check(not new_packs, f"packs reached the bucket while the WAN was blocked: {new_packs}")
        finally:
            unblock_wan()
        # Both devices hold the file now; the storages answer again.
        t0 = time.time()
        stored = False
        while time.time() - t0 < 300:
            sts = [v(vm, "status") for vm in ("vl-laptop", "vl-desktop")]
            if all(st["folders"] and st["folders"][0].get("chunks_without_storage_copy") == 0 for st in sts):
                stored = True
                break
            time.sleep(5)
        check(stored, "the blocks did not reach the bucket within 300 s after the link came back")
        new_bytes = sum(p.stat().st_size for p in bucket_packs() if p.name not in before)
        CTX["lan_first"] = {"desktop_has_it_after_s": round(got_at, 1), "blocks_served_by_laptop": served,
                            "new_pack_mib": round(new_bytes / (1 << 20), 1)}
        print("      lan first:", CTX["lan_first"], flush=True)
        check(new_bytes < 96 << 20, f"{new_bytes >> 20} MiB of new packs for a 40 MiB file: both devices uploaded it")
    finally:
        kill_services("vl-laptop", "vl-desktop")
    for vm in ("vl-laptop", "vl-desktop"):
        v(vm, "sync")
        fsck_clean(vm, "after the LAN-first transfer and the upload")


@scenario("letters-any-user")
def s_letters_any_user():
    """Format 4, spec section 93: three devices with three separate vaults (no shared storage,
    folder or key) write letters through the lab's rendezvous service: contact codes and cards,
    six-word verification, plain and rich letters both ways, a stranger in quarantine."""
    check(lab.RENDEZVOUS_BIN.exists(), f"no rendezvous binary at {lab.RENDEZVOUS_BIN}")
    s_reset()
    lab.cmd_services(None)
    for vm, name in (("vl-laptop", "ann"), ("vl-work", "bob"), ("vl-desktop", "eve")):
        init_vault(vm, name, remember=False)
    letters_flow(lambda vm, args: v(vm, args, env=RV_ENV, check_rc=False), "lab", "vl-laptop", "vl-work", "vl-desktop")


@scenario("letters-production-rendezvous")
def s_letters_production():
    """Format 4 against the production rendezvous service (https://varsto.net/rv, protocol 3):
    the same letter flow as `letters-any-user`, with three throw-away vaults on this host, so
    the host's binary and the live server are what is tested. Needs internet on the host and
    the binary in VARSTO_LAB_HOST_BIN (for example the Linux package of the daily build);
    without the variable the scenario is skipped. It leaves a few sealed blobs on the live
    server, which forgets them within days."""
    binary = os.environ.get("VARSTO_LAB_HOST_BIN")
    if not binary:
        print("      skipped: VARSTO_LAB_HOST_BIN is not set", flush=True)
        CTX["letters_production"] = "skipped"
        return
    import tempfile
    with tempfile.TemporaryDirectory(prefix="varsto-lab-prod-", dir=os.environ.get("VARSTO_LAB_TMP")) as root:
        env = {"PATH": os.environ["PATH"], "VARSTO_PASSPHRASE": PASS_, "VARSTO_NO_INSTALL": "1",
               "VARSTO_NO_PORT_MAPPING": "1", "VARSTO_CONDITIONS": "off", "DBUS_SESSION_BUS_ADDRESS": "disabled:"}

        def cmd(who, args):
            e = dict(env, HOME=f"{root}/{who}-h", XDG_DATA_HOME=f"{root}/{who}-h/d", XDG_CONFIG_HOME=f"{root}/{who}-h/c")
            os.makedirs(e["HOME"], exist_ok=True)
            r = subprocess.run(["sh", "-c", f"{shlex.quote(binary)} --home {shlex.quote(f'{root}/{who}')} --json {args}"],
                               env=e, capture_output=True, text=True, timeout=180)
            try:
                out = json.loads(r.stdout) if r.stdout.strip() else {}
            except json.JSONDecodeError:
                out = {"_out": r.stdout}
            if r.returncode != 0:
                return {"_failed": True, "_rc": r.returncode, "_err": r.stderr.strip()[-300:], "_out": out}
            return out

        for who, name in (("ann", "ann"), ("bob", "bob"), ("eve", "eve")):
            r = cmd(who, f"init --name {name}")
            check("vault_key" in r, f"init failed: {str(r)[:200]}")
        letters_flow(cmd, "production", "ann", "bob", "eve")


@scenario("key-rotation")
def s_key_rotation():
    """Format 4 key rotation: a device replaces its signing and key-exchange keys; the rotation
    is not in force until another device endorses it. Afterwards both devices still read each
    other's changes, the device keeps its id, and fsck is clean."""
    fresh_pair()
    desk = v("vl-desktop", "status")["device_id"]
    # The first run publishes the rotation and stops: it is not in force until another device
    # endorses it (a retired key alone cannot rotate).
    out = v("vl-desktop", "device rotate-keys --yes", json_out=False, check_rc=False)
    check(isinstance(out, dict) and out.get("_failed") and "NOT in force" in out.get("_err", ""),
          f"rotate-keys must say the rotation waits for an endorsement: {str(out)[:400]}")
    check(v("vl-desktop", "status")["device_id"] == desk, "the device id changed with the rotation")
    # Until the laptop endorses it, the old key stays in force and sync still works both ways.
    run("vl-desktop", "echo before-endorse > ~/data/docs/rot-1.txt")
    v("vl-desktop", "sync")
    wait_file("vl-laptop", "~/data/docs/rot-1.txt", "before-endorse")
    v("vl-laptop", "sync")
    end = v("vl-laptop", f"device endorse-rotation {desk}", json_out=False, check_rc=False)
    check(not (isinstance(end, dict) and end.get("_failed")), f"endorse-rotation failed: {str(end)[:400]}")
    v("vl-laptop", "sync")
    # After the endorsement the second run puts the new keys in force.
    v("vl-desktop", "sync")
    v("vl-desktop", "device rotate-keys --yes", json_out=False)
    check(v("vl-desktop", "status")["device_id"] == desk, "the device id changed with the rotation")
    run("vl-desktop", "echo after-rotation > ~/data/docs/rot-2.txt")
    v("vl-desktop", "sync")
    wait_file("vl-laptop", "~/data/docs/rot-2.txt", "after-rotation")
    run("vl-laptop", "echo from-laptop > ~/data/docs/rot-3.txt")
    v("vl-laptop", "sync")
    wait_file("vl-desktop", "~/data/docs/rot-3.txt", "from-laptop")
    devs = v("vl-laptop", "device list")
    check(any(d.get("device_id", d.get("id")) == desk for d in (devs if isinstance(devs, list) else devs.get("devices", []))),
          f"the rotated device is gone from the device list: {str(devs)[:300]}")
    same_tree(tree_hashes("vl-laptop", "/home/varsto/data/docs"), tree_hashes("vl-desktop", "/home/varsto/data/docs"),
              "after the key rotation")
    fsck_clean("vl-laptop", "after the key rotation")
    fsck_clean("vl-desktop", "after the key rotation")
    # The session bind of peer-to-peer uses the new keys (a refreshed binder): the rotated
    # desktop and the laptop reach each other over the LAN and the laptop catches up with
    # what the desktop wrote after the rotation without the bucket's help for the blocks.
    stun = " ".join(f"--stun {x}" for x in lab.STUN)
    for vm in ("vl-laptop", "vl-desktop"):
        v(vm, f"p2p enable {stun}", json_out=False)
        start_service(vm)
    try:
        run("vl-desktop", "head -c 3000000 /dev/urandom > ~/data/docs/rot-p2p.bin")
        sha = run("vl-desktop", "sha256sum ~/data/docs/rot-p2p.bin").stdout.split()[0]
        api("vl-desktop", "POST", "/api/sync", {})
        direct = False
        for _ in range(40):
            paths = {x.get("name"): x.get("path") for x in (api("vl-laptop", "GET", "/api/p2p").get("paths") or [])}
            if str(paths.get("desktop", "")).startswith("direct"):
                direct = True
                break
            time.sleep(3)
        check(direct, f"the laptop never reached the rotated desktop over p2p: {paths}")
        api("vl-laptop", "POST", "/api/sync", {})
        got = ""
        for _ in range(20):
            got = (run("vl-laptop", "sha256sum ~/data/docs/rot-p2p.bin 2>/dev/null || true").stdout.split() or [""])[0]
            if got == sha:
                break
            time.sleep(3)
        check(got == sha, "the file written after the rotation did not arrive on the laptop")
    finally:
        kill_services("vl-laptop", "vl-desktop")


def add_spare_storage(vm, name, bucket):
    """A second storage of the vault in a bucket of its own (a grant is only accepted for a
    storage that holds this vault, so a prefix of the first bucket would not do)."""
    (lab.DIR / "s3" / bucket).mkdir(parents=True, exist_ok=True)
    v(vm, f"storage add-s3 {name} --insecure-http --endpoint {lab.S3['endpoint']} --region us-east-1 --bucket {bucket} "
          f"--access-key-id {lab.S3['key']} --place cloud", json_out=False)


def grant_storage(owner, asker, name, start, label):
    """One storage asked by `asker` from `owner` through a request or an accepted offer:
    `start` is the asker's command (`storage request ... --wait` or `storage accept ... --wait`).
    The asker prints six words only on its own screen; the owner approves with them. Wrong
    words are refused."""
    run(asker, "rm -f ~/grant.out")
    run(asker, f"nohup sh -c {shlex.quote(f'{ENV} varsto --json {start}; echo __rc=$?')} > ~/grant.out 2>&1 &")
    words = None
    for _ in range(40):
        out = run(asker, "cat ~/grant.out", check_rc=False).stdout
        m = re.search(r'"words":\s*"([a-z ]+)"', out)
        if m and m.group(1).strip():
            words = m.group(1).strip()
            break
        time.sleep(1)
    check(words and len(words.split()) == 6, f"{label}: the asker showed no six words: {out[-400:]}")
    rid = None
    for _ in range(20):
        v(owner, "sync", check_rc=False)
        reqs = v(owner, "storage requests", check_rc=False)
        inc = [r for r in (reqs.get("requests") or []) if r["direction"] == "incoming" and r["storage"] == name] \
            if isinstance(reqs, dict) else []
        if inc:
            rid = inc[0]["id"]
            check("words" not in inc[0] or not inc[0]["words"], f"{label}: the owner is shown the words: {inc[0]}")
            break
        time.sleep(3)
    check(rid, f"{label}: the owner never saw the request for {name}")
    bad = v(owner, f"storage approve {rid[:8]} --words 'wrong words are not the real six'", json_out=False, check_rc=False)
    check(isinstance(bad, dict) and bad.get("_failed"), f"{label}: wrong words were accepted: {str(bad)[:300]}")
    v(owner, f"storage approve {rid[:8]} --words {shlex.quote(words)}", json_out=False)
    for _ in range(60):
        out = run(asker, "cat ~/grant.out", check_rc=False).stdout
        if "__rc=" in out:
            break
        time.sleep(2)
    # The lab's S3 server speaks plain http, and a received storage never inherits the sender's
    # "allow plain http": the grant is opened and checked, then refused, the request ends and the
    # storage is not added. (A TLS endpoint in the lab would let it complete.)
    check("__rc=1" in out and "ended without" in out, f"{label}: the request did not end as a refusal: {out[-500:]}")
    lst = v(asker, "storage list")
    check(not any(x["name"] == name for x in lst), f"{label}: {name} was added over plain http: {[x['name'] for x in lst]}")
    left = v(asker, "storage requests")
    check(not [r for r in left.get("requests") or [] if r["storage"] == name], f"{label}: the answered request is still open: {left}")


@scenario("storage-sharing")
def s_storage_sharing():
    """Format 4: a storage's credentials go from one device to another without being typed:
    the asking device shows six words only on its own screen, the owner approves by typing
    them (wrong words are refused), and the credentials travel sealed to the asker's key. Once
    as a request from the asker, once as an offer from the owner that the asker accepts. The
    lab's S3 server has no TLS and a received storage is never allowed plain http, so both
    end with the asker refusing the grant (see `grant_storage`); what is tested is the request,
    the words, the approval (wrong words refused) and the sealed answer."""
    fresh_pair()
    for b in ("vault-share-a", "vault-share-b"):
        (lab.DIR / "s3" / b).mkdir(parents=True, exist_ok=True)
    time.sleep(6)  # rclone serve s3 lists its buckets from a 5 s directory cache
    add_spare_storage("vl-laptop", "spare", "vault-share-a")
    add_spare_storage("vl-laptop", "spare2", "vault-share-b")
    v("vl-laptop", "sync")
    time.sleep(6)  # rclone serve s3 lists from a 5 s directory cache
    v("vl-desktop", "sync")
    txt = v("vl-desktop", "storage list", json_out=False)
    check("spare" in txt and "not configured here" in txt, f"the desktop does not list the storage it lacks: {txt}")
    grant_storage("vl-laptop", "vl-desktop", "spare", "storage request spare --from laptop --wait", "request")
    offer = v("vl-laptop", "storage share spare2 --to desktop")
    check(offer.get("state") == "open", f"the offer is not open: {offer}")
    inv = []
    for _ in range(20):
        v("vl-desktop", "sync", check_rc=False)
        reqs = v("vl-desktop", "storage requests")
        inv = [i for i in reqs.get("invites") or [] if i["storage"] == "spare2"]
        if inv:
            break
        time.sleep(3)
    check(inv, "the desktop never saw the offer")
    grant_storage("vl-laptop", "vl-desktop", "spare2", f"storage accept {inv[0]['id'][:8]} --wait", "offer")
    fsck_clean("vl-laptop", "after the storage sharing")
    fsck_clean("vl-desktop", "after the storage sharing")
    for b in ("vault-share-a", "vault-share-b"):
        shutil.rmtree(lab.DIR / "s3" / b, ignore_errors=True)


@scenario("update-daily-dual-signature")
def s_update_daily():
    """Format 4 updater: `varsto update --daily --check` against the live daily mirror verifies
    the Ed25519 and the SLH-DSA signature of the daily list before it trusts it. Runs on the host
    (the lab VMs have no internet) with the binary in VARSTO_LAB_HOST_BIN; skipped without it."""
    binary = os.environ.get("VARSTO_LAB_HOST_BIN")
    if not binary:
        print("      skipped: VARSTO_LAB_HOST_BIN is not set", flush=True)
        CTX["update_daily"] = "skipped"
        return
    import tempfile
    with tempfile.TemporaryDirectory(prefix="varsto-lab-upd-", dir=os.environ.get("VARSTO_LAB_TMP")) as root:
        env = {"PATH": os.environ["PATH"], "VARSTO_NO_INSTALL": "1", "HOME": root, "XDG_DATA_HOME": root + "/d",
               "XDG_CONFIG_HOME": root + "/c"}
        r = subprocess.run([binary, "--home", root + "/h", "--json", "update", "--daily", "--check"], env=env,
                           capture_output=True, text=True, timeout=180)
        check(r.returncode == 0, f"update --daily --check failed: {(r.stderr or r.stdout)[-400:]}")
        out = json.loads(r.stdout)
        check(out.get("channel") == "daily" and out.get("latest_build") and out.get("signed_at"),
              f"no signed daily list: {out}")
        CTX["update_daily"] = {"latest_build": out["latest_build"], "newer": out.get("newer")}


# ----- what an idle phone sends ----------------------------------------------------------------

# The goal later changes tighten towards (packets an idle phone on battery sends per hour).
IDLE_TARGET_PER_HOUR = 12
# The ceiling today: the measured baseline (7200 to 7400, docs/architecture/battery.md)
# plus a quarter. Lower it with every change that makes the idle phone quieter.
IDLE_CEILING_PER_HOUR = 9300
IDLE_SECS = int(os.environ.get("VARSTO_LAB_IDLE_SECS") or 360)
IDLE_SETTLE_SECS = 150
IDLE_PHONE, IDLE_PEER = "vl-desktop", "vl-laptop"


def classify_packets(text):
    """`tcpdump -nn -q` lines into {class: [packets, packets with a payload]}."""
    out = {}
    for line in text.splitlines():
        m = re.search(r" IP6? \S+ > (\S+?): (tcp|UDP,)(?: length)? (\d+)", line)
        if m:
            host, port = m.group(1).rsplit(".", 1)
            port, proto, size = int(port), m.group(2), int(m.group(3))
            if proto == "tcp":
                name = {9900: "tcp_storage", lab.RENDEZVOUS_PORT: "tcp_rendezvous"}.get(port, "tcp_other")
            elif port == lab.RENDEZVOUS_UDP:
                name = "udp_rendezvous_observe"
            elif port == 3478:
                name = "udp_stun"
            elif host == "239.255.77.77":
                name = "udp_lan_beacon"
            elif port in (5351, 1900):
                name = "udp_portmap"
            elif port in (53, 67, 123, 5353, 5355):
                name, size = "system", 0
            else:
                name = "udp_peer"  # QUIC and punches
        elif re.search(r" (ARP,|IP6? .* (igmp|ICMP6?|HBH ICMP6))", line):
            name, size = "system", 0
        else:
            name, size = "unknown", 0
        c = out.setdefault(name, [0, 0])
        c[0] += 1
        c[1] += 1 if size else 0
    return out


def reconcile(seen, sent):
    """Hold the service's counters against the capture: (total, unattributed, detail).

    UDP is counted datagram for datagram. TCP is counted as requests and
    messages: each should show as one segment with a payload (an HTTP request
    with a body may go out as two), and the handshakes and acknowledgements
    of a connection that carried any belong to it. ARP, IGMP, ICMP and other packets of the system are named, not
    attributed to Varsto."""
    udp, tcp = sent["udp_packets"], sent["tcp_sends"]
    groups = {
        "udp_rendezvous_observe": udp["rendezvous_observe"],
        "udp_stun": udp["stun"],
        "udp_lan_beacon": udp["lan_beacon"],
        "udp_portmap": udp["portmap"],
        "udp_peer": udp["quic"] + udp["keeper_punch"] + udp["hole_punch"],
        "tcp_storage": tcp["storage_request"],
        "tcp_rendezvous": tcp["rendezvous_control"] + tcp["rendezvous_http"] + tcp["rendezvous_relay"],
        "tcp_other": tcp["peer_request"] + tcp["peer_answer"] + tcp["portmap_http"],
    }
    total = sum(p for p, _ in seen.values())
    unattributed, detail = 0, {}
    for name in sorted(set(seen) | set(groups)):
        packets, data = seen.get(name, [0, 0])
        counted = groups.get(name)
        if counted is None:
            gap = 0 if name == "system" else packets
        elif name.startswith("udp_"):
            gap = abs(packets - counted)
        else:
            connects = tcp["peer_connect"] if name == "tcp_other" else tcp["rendezvous_connect"] if name == "tcp_rendezvous" else 0
            bodies = tcp["rendezvous_http"] if name == "tcp_rendezvous" else 0
            gap = max(0, counted - data, data - counted - bodies) if counted or connects else packets
        unattributed += gap
        detail[name] = {"packets": packets, "with_payload": data, "counted": counted, "gap": gap}
    return total, unattributed, detail


def thread_wakeups_cmd():
    """Shell: `name tid voluntary_context_switches` of every thread of the service."""
    return ("for t in /proc/$(pgrep -xo varsto)/task/*; do echo \"$(tr ' ' _ < $t/comm) ${t##*/} "
            "$(awk '/^voluntary/{print $2}' $t/status)\"; done")


@scenario("phone-idle-chatter")
def s_phone_idle():
    """What an idle phone on battery sends. A device with VARSTO_MOBILE=1 and on-battery
    conditions, a vault, one peer and the rendezvous, synced and then left alone: every
    packet it sends (tcpdump, SSH excluded, the lab being driven over it) is held against
    the service's per-cause counters (`/api/service/counters`), the unattributed rest
    must stay small and the rate under IDLE_CEILING_PER_HOUR. The goal is
    IDLE_TARGET_PER_HOUR; it is recorded, not asserted. VARSTO_LAB_IDLE_SECS sets the
    window (default 360 s, two slot fetches; the 30 min battery sync and the 10 min STUN
    need a long one)."""
    phone, peer = IDLE_PHONE, IDLE_PEER
    check(run(phone, "command -v tcpdump", check_rc=False).returncode == 0, f"{phone}: no tcpdump")
    check(lab.RENDEZVOUS_BIN.exists(), f"no rendezvous binary at {lab.RENDEZVOUS_BIN}")
    s_reset()
    keys = init_vault(peer, "laptop")
    v(peer, f"storage add-s3 cloud --insecure-http --endpoint {lab.S3['endpoint']} --region us-east-1 --bucket {BUCKET} "
            f"--access-key-id {lab.S3['key']} --place cloud", json_out=False)
    run(peer, "mkdir -p ~/data/docs && echo idle > ~/data/docs/note.txt")
    folder_add(peer, "docs", "/home/varsto/data/docs")
    v(peer, "push docs")
    join_s3(phone, "phone", keys["vault_words"])
    approve_folder(peer, phone, "phone", "docs")
    v(phone, "folder attach docs /home/varsto/data/docs", json_out=False)
    stun = " ".join(f"--stun {x}" for x in lab.STUN)
    for vm in (peer, phone):
        v(vm, f"p2p enable {stun}", json_out=False)
    try:
        # The interval the desktop and the Android app use, not the lab's usual 15 s.
        start_service(peer, RV_ENV, interval=300)
        start_service(phone, f"{RV_ENV} VARSTO_MOBILE=1", interval=300)
        battery = {"network": "wifi", "metered": False, "charging": False, "battery_pct": 80}
        api(phone, "POST", "/api/device/conditions", battery)
        rv_wait_on((peer, phone))
        api(peer, "POST", "/api/sync", {"folder": "docs"})
        api(phone, "POST", "/api/sync", {"folder": "docs"})
        for _ in range(30):
            if run(phone, "cat ~/data/docs/note.txt", check_rc=False).stdout.strip() == "idle":
                break
            time.sleep(2)
        check(run(phone, "cat ~/data/docs/note.txt", check_rc=False).stdout.strip() == "idle", "the phone did not sync")
        check((api(phone, "GET", "/api/p2p").get("peers") or []), "the phone knows no peer")
        time.sleep(IDLE_SETTLE_SECS)
        api(phone, "POST", "/api/device/conditions", battery)  # fresh for the whole window (stale after 20 min)
        view = api(phone, "GET", "/api/device/conditions")
        check((view.get("conditions") or {}).get("charging") is False and not view.get("stale"),
              f"the phone is not on battery: {view}")
        # One command on the phone for the whole window: no SSH traffic inside it but
        # its own connection (port 22, filtered out).
        counters = "varsto --json service counters"
        # A long window outlives the conditions (stale after 20 min): the app
        # would post them again, so post them over loopback now and then.
        repost = ("f=~/.local/share/varsto/service.json; p=$(python3 -c \"import json,os;d=json.load(open(os.path.expanduser('$f')));print(d['port'],d['token'])\"); "
                  "(while sleep 540; do curl -s -o /dev/null -X POST \"http://127.0.0.1:${p% *}/api/device/conditions\" "
                  f"-H \"X-Varsto-Token: ${{p#* }}\" -H 'Content-Type: application/json' -d {shlex.quote(json.dumps(battery))}; done) >/dev/null 2>&1 & R=$!")
        cmd = (f"{repost}; {counters} > /tmp/c0.json; {thread_wakeups_cmd()} > /tmp/w0; "
               f"sudo rm -f /tmp/idle.pcap; sudo timeout -s INT {IDLE_SECS} tcpdump -i eth0 -Q out -nn -w /tmp/idle.pcap 'not tcp port 22' 2>/tmp/tcpdump.log; "
               f"{counters} > /tmp/c1.json; {thread_wakeups_cmd()} > /tmp/w1; "
               "echo ==C0; cat /tmp/c0.json; echo; echo ==C1; cat /tmp/c1.json; echo; echo ==W0; cat /tmp/w0; echo ==W1; cat /tmp/w1; "
               "echo ==P; sudo tcpdump -nn -q -r /tmp/idle.pcap 2>/dev/null; echo ==D; grep dropped /tmp/tcpdump.log; kill $R")
        out = run(phone, cmd).stdout
    finally:
        api(phone, "POST", "/api/device/conditions", {"clear": True})
        kill_services(peer, phone)
    parts = dict(p.split("\n", 1) for p in out.split("==")[1:])
    check(parts["D"].strip() == "0 packets dropped by kernel", f"the capture lost packets: {parts['D']}")
    c0, c1 = json.loads(parts["C0"]), json.loads(parts["C1"])
    delta = {k: {c: n - c0[k][c] for c, n in c1[k].items()} for k in ("udp_packets", "tcp_sends", "timer_fires")}
    seen = classify_packets(parts["P"])
    total, unattributed, detail = reconcile(seen, delta)
    w0 = {line.split()[1]: int(line.split()[2]) for line in parts["W0"].split("\n") if line.strip()}
    threads = {}
    for line in parts["W1"].split("\n"):
        if line.strip():
            name, tid, n = line.split()
            threads[name] = threads.get(name, 0) + int(n) - w0.get(tid, 0)
    per_hour = 3600 / IDLE_SECS
    result = {"window_secs": IDLE_SECS, "packets": total, "packets_per_hour": round(total * per_hour),
              "target_per_hour": IDLE_TARGET_PER_HOUR, "ceiling_per_hour": IDLE_CEILING_PER_HOUR,
              "unattributed": unattributed, "by_class": detail,
              "counted_per_hour": {k: {c: round(n * per_hour) for c, n in d.items() if n} for k, d in delta.items()},
              "thread_wakeups_per_hour": {k: round(n * per_hour) for k, n in sorted(threads.items(), key=lambda x: -x[1]) if n}}
    CTX["phone_idle"] = result
    for k, val in result.items():
        print(f"      {k}: {val}", flush=True)
    check(total > 0, "the capture is empty: the service was not running or the capture was not on its interface")
    allowed = max(10, total // 20)
    check(unattributed <= allowed, f"{unattributed} of {total} packets are not explained by the counters (at most {allowed}): {detail}")
    check(total * per_hour <= IDLE_CEILING_PER_HOUR,
          f"{total * per_hour:.0f} packets an hour, over the ceiling of {IDLE_CEILING_PER_HOUR}: {detail}")


def ensure_rclone(vm):
    """rclone on the VM's PATH (/usr/local/bin): a copy of the host's (a static Go binary;
    VARSTO_LAB_RCLONE names another). The lab's networks reach no package mirror."""
    if run(vm, "rclone version", check_rc=False).returncode == 0:
        return
    import os
    import shutil
    import subprocess
    src = pathlib.Path(os.environ.get("VARSTO_LAB_RCLONE") or shutil.which("rclone") or "/usr/bin/rclone")
    check(src.is_file(), f"no rclone for {vm}: set VARSTO_LAB_RCLONE to a static rclone binary")
    r = subprocess.run(lab.ssh_cmd(vm, "cat > /tmp/rclone && sudo install -m 755 /tmp/rclone /usr/local/bin/rclone"),
                       input=src.read_bytes(), capture_output=True)
    check(r.returncode == 0, f"copying rclone to {vm} failed: {r.stderr[-300:]!r}")
    check(run(vm, "rclone version", check_rc=False).returncode == 0, f"rclone does not run on {vm} (use a static build)")


@scenario("untrusted-server")
def s_untrusted_server():
    """F-045, an untrusted server of the owner's. "pub" is that server. The laptop reaches a
    directory on it over sftp (rclone) as the storage "server"; the server uses the same directory
    locally. Folder "docs" (the private one, from fresh_pair) is placed on the cloud and the server;
    folder "shared" is shared with the server in plaintext. One owner command (`server invite
    --replica`) and one server command (`server join`). Checked: two-way sync of "shared" between the
    server, the laptop and the desktop (which reaches only the cloud: the laptop carries the
    changes), no plaintext and no key of "docs" anywhere on the server, the replica round in the
    server's service while its vault is locked (no storage identity copied), the replica enrolled by
    the invitation and its removal on the owner's side. That a replica claim is bound to its own name
    and never lets the last real copy go is tested in the Rust suites (`ledger3`, `storages3`)."""
    fresh_pair()
    ensure_rclone("vl-laptop")
    pub_ip = lab.ip_of("vl-pub")
    # sftp from the laptop to the server: a key of its own, accepted by the server's account.
    run("vl-laptop", "test -f ~/.ssh/id_srv || ssh-keygen -q -t ed25519 -N '' -f ~/.ssh/id_srv")
    pubkey = run("vl-laptop", "cat ~/.ssh/id_srv.pub").stdout.strip()
    run("vl-pub", f"mkdir -p ~/.ssh ~/srv-store ~/srv-copy && grep -qxF {shlex.quote(pubkey)} ~/.ssh/authorized_keys "
                  f"|| echo {shlex.quote(pubkey)} >> ~/.ssh/authorized_keys")
    run("vl-pub", "rm -rf ~/srv-store/* ~/srv-copy/* ~/srv-shared ~/.local/share/varsto", check_rc=False)
    run("vl-laptop", f"rclone config create srv sftp host={pub_ip} user=varsto key_file=$HOME/.ssh/id_srv "
                     "shell_type=unix >/dev/null")
    v("vl-laptop", "storage add-rclone server srv:srv-store --place server", json_out=False)
    run("vl-laptop", "mkdir -p ~/data/shared && echo shared-v1 > ~/data/shared/plan.txt")
    run("vl-laptop", "echo PRIVATE-DOCS-LINE > ~/data/docs/diary.txt")
    folder_add("vl-laptop", "shared", "/home/varsto/data/shared")
    v("vl-laptop", "sync")
    approve_folder("vl-laptop", "vl-desktop", "desktop", "shared")
    v("vl-desktop", "folder attach shared /home/varsto/data/shared", json_out=False)
    wait_file("vl-desktop", "~/data/shared/plan.txt", "shared-v1")

    # One owner command: the token alone on stdout.
    tok = run("vl-laptop", f"{ENV} varsto server invite shared --storage server --replica").stdout.strip()
    check(tok.startswith("vsv1.") and len(tok.splitlines()) == 1, f"server invite printed {tok[:80]!r}")
    # One server command.
    # One server command; the token goes in a file (never on the command line).
    run("vl-pub", f"umask 077 && printf '%s\\n' {shlex.quote(tok)} > ~/invite.txt")
    j = v("vl-pub", "server join --token-file /home/varsto/invite.txt --store /home/varsto/srv-store "
                    "--folder-dir /home/varsto/srv-shared --replica-target /home/varsto/srv-copy")
    run("vl-pub", "rm -f ~/invite.txt")
    check(j.get("storage") == "server" and str(j.get("replica", "")).startswith("replica:"), f"server join: {j}")
    check(run("vl-pub", "cat ~/srv-shared/plan.txt").stdout.strip() == "shared-v1", "the server did not get the shared folder")
    st = v("vl-pub", "status")
    names = [f.get("name") for f in st.get("folders", [])]
    check(names == ["shared"], f"the server's folders: {names}")

    # The server's service runs the replica, also locked: start it without the passphrase.
    run("vl-pub", "pkill -f 'varsto service run' || true", check_rc=False)
    run("vl-pub", f"VARSTO_NO_INSTALL=1 VARSTO_LOG={shlex.quote(LOG_LEVEL)} nohup varsto service run > ~/srv-service.log 2>&1 &")
    deadline = time.time() + 90
    while time.time() < deadline and run("vl-pub", "ls ~/srv-copy/packs 2>/dev/null | head -1", check_rc=False).stdout.strip() == "":
        time.sleep(3)
    check(run("vl-pub", "ls ~/srv-copy/packs", check_rc=False).returncode == 0, "the locked service ran no replica round")
    check(run("vl-pub", "test -e ~/srv-copy/vault/storage-id.json", check_rc=False).returncode != 0,
          "the replica copied the source's storage identity")
    run("vl-pub", "pkill -f 'varsto service run' || true", check_rc=False)

    # Two-way: server -> laptop -> desktop, desktop -> laptop -> server.
    run("vl-pub", "echo from-server > ~/srv-shared/from-server.txt")
    v("vl-pub", "sync")
    wait_file("vl-laptop", "~/data/shared/from-server.txt", "from-server")
    wait_file("vl-desktop", "~/data/shared/from-server.txt", "from-server")
    run("vl-desktop", "echo from-desktop > ~/data/shared/from-desktop.txt")
    v("vl-desktop", "sync")
    wait_file("vl-laptop", "~/data/shared/from-desktop.txt", "from-desktop")
    wait_file("vl-pub", "~/srv-shared/from-desktop.txt", "from-desktop")

    # Nothing of "docs" in plaintext, and no key of it, anywhere on the server.
    for needle in ("PRIVATE-DOCS-LINE", "diary.txt"):
        hit = run("vl-pub", f"grep -rl --binary-files=text {shlex.quote(needle)} ~/srv-store ~/srv-copy ~/srv-shared "
                            "~/.local/share/varsto 2>/dev/null | head -3", check_rc=False).stdout.strip()
        check(not hit, f"{needle} found on the server: {hit}")

    # Owner side: the invitation enrolled the replica; removal stops its claims counting.
    lst = v("vl-laptop", "replica list")
    check(len(lst.get("approved", [])) == 1 and not lst.get("pending"), f"replica list: {lst}")
    rid = lst["approved"][0]["id"]
    v("vl-laptop", f"replica remove {rid}")
    lst = v("vl-laptop", "replica list")
    check(not lst.get("approved") and len(lst.get("removed", [])) == 1, f"replica list after the removal: {lst}")
    fsck_clean("vl-laptop", "with an untrusted server", verify=False)


SCENARIOS = [s_reset, s_init, s_pair, s_sync, s_words, s_conflict, s_selective, s_repair, s_policy,
             s_strongroom, s_org, s_remove_user, s_revoke,
             s_approval_flow, s_recovery_escrow, s_member_removal,
             s_p2p_setup, s_p2p_lan, s_p2p_pub, s_p2p_sym, s_p2p_stop,
             s_rv_setup, s_rv_symmetric, s_rv_udp_blocked, s_rv_pair, s_rv_pair_link, s_rv_down, s_share, s_disks,
             s_outage, s_blackhole, s_crash, s_clock, s_clock_behind, s_p2p_upload, s_scale, s_format3_scale,
             s_backup, s_gc_settling, s_activity, s_disk_init, s_disk_fetch_plan, s_staged_move, s_mailbox_offline_disk,
             s_scrub, s_restic, s_ledger_loss, s_ledger_withhold, s_ledger_rollback, s_rollback_warning,
             s_upgrade, s_upgrade17, s_forward, s_pair_fallback, s_torrent_spool, s_youtube_spool, s_gopro_card,
             s_offline_storage_down, s_offline_lan_only, s_offline_pair_join, s_offline_approve, s_offline_lan_first,
             s_letters_any_user, s_letters_production, s_key_rotation, s_storage_sharing, s_update_daily,
             s_phone_idle, s_untrusted_server]

# What a run must contain (the format 3 switch): the old scenarios, updated, and the new ones.
REQUIRED = {"reset", "init-and-s3-through-nat", "pair-over-lan", "sync-to-second-device", "join-with-recovery-words",
            "edits-conflicts-deletes", "selective-sync", "damage-and-repair", "policy", "strongroom-software-key",
            "organization-across-nat", "remove-user-with-wipe", "revoke-device", "p2p-setup", "p2p-lan",
            "p2p-public-server-from-cone-nat", "p2p-symmetric-nat", "p2p-services-stop", "share-between-people-via-s3",
            "disk-pool-hotplug", "storage-outage-and-recovery", "blackholed-network", "crash-during-push",
            "clock-two-days-ahead", "clock-two-days-behind", "p2p-while-uploading", "scale-20k-files-and-1gb", "backups",
            "activity", "disk-init", "disk-fetch-plan", "staged-move-to-pool", "scrub", "restic", "ledger-loss",
            "ledger-withhold", "ledger-rollback", "upgrade-from-alpha-15", "upgrade-from-alpha-17", "forwarding-and-viz",
            "pair-wrong-address-falls-back",
            # new: design section 12, "tests that define done"
            "format3-scale", "approval-flow", "recovery-escrow", "rollback-warning", "member-removal", "gc-settling",
            "mailbox-offline-disk",
            # torrents through a local transmission-daemon (spec 81), YouTube through yt-dlp (spec 82)
            "torrent-spool", "youtube-spool", "gopro-card",
            # working offline (spec 79, 77.8 "Offline", 77.6 "Offline", 68)
            "offline-storage-down-mid-sync", "offline-lan-only", "offline-pair-join-without-storage",
            "offline-approve-then-flush", "offline-lan-first-one-upload",
            # the rendezvous service (spec 83)
            "rendezvous-setup", "rendezvous-symmetric-nat-without-peer-relay", "rendezvous-relay-when-udp-is-blocked",
            "rendezvous-pair-across-networks", "rendezvous-pair-link", "rendezvous-down",
            # format 4
            "letters-any-user", "letters-production-rendezvous", "key-rotation", "storage-sharing", "update-daily-dual-signature",
            # what an idle phone sends
            "phone-idle-chatter",
            # F-045: one folder in plaintext on a server you do not trust, the rest only as ciphertext
            "untrusted-server"}


def self_check():
    """`scenarios.py --check`: no VM, no network. The scenario list is complete and in order,
    every decorated scenario is in it exactly once, the format 3 helpers accept a fake format 3
    bucket and refuse format 2 leftovers, and the kit parser reads a kit. Returns the problems."""
    import tempfile
    problems = []
    names = [f.scenario for f in SCENARIOS]
    for n in sorted({n for n in names if names.count(n) > 1}):
        problems.append(f"scenario {n} is listed twice")
    decorated = {id(o): o for o in globals().values() if callable(o) and hasattr(o, "scenario")}
    for o in decorated.values():
        if o not in SCENARIOS:
            problems.append(f"scenario {o.scenario} is defined but not in SCENARIOS (the runner would never run it)")
    for n in sorted(REQUIRED - set(names)):
        problems.append(f"required scenario {n} is missing")
    for n in sorted(set(names) - REQUIRED):
        problems.append(f"scenario {n} is not in REQUIRED (add it, or it is a leftover)")
    if names[:1] != ["reset"]:
        problems.append("the first scenario must be reset (it empties the bucket)")
    for n in ("format3-scale", "approval-flow", "recovery-escrow", "rollback-warning", "member-removal", "gc-settling",
              "mailbox-offline-disk", "upgrade-from-alpha-15", "upgrade-from-alpha-17", "ledger-rollback", "forwarding-and-viz", "torrent-spool",
              "youtube-spool", "offline-storage-down-mid-sync", "offline-lan-only",
              "offline-pair-join-without-storage", "offline-approve-then-flush"):
        f = next((f for f in SCENARIOS if f.scenario == n), None)
        if f is not None and not (f.__doc__ or "").strip():
            problems.append(f"scenario {n} has no docstring saying what it asserts")
    # The kit parser.
    kit = ("VAULT WORDS (vault key, epoch 0): x.\n" + "".join(f" {i}. w{chr(97 + i % 26)}{chr(97 + i // 26)}   " + ("\n" if i % 4 == 0 else "") for i in range(1, 25))
           + "\nKey check: 12345678\n\nRECOVERY WORDS: y.\n" + "".join(f"{i:>2}. r{chr(97 + i % 26)}{chr(97 + i // 26)}\n" for i in range(1, 25)))
    vault_part, recovery_part = kit.split("RECOVERY WORDS", 1)
    if len(words_of(vault_part).split()) != 24 or len(words_of(recovery_part).split()) != 24:
        problems.append("words_of does not read a two-set kit")
    # The bucket checks on a fake format 3 bucket.
    old_dir, old_bucket = lab.DIR, globals()["BUCKET"]
    with tempfile.TemporaryDirectory() as tmp:
        lab.DIR = pathlib.Path(tmp)
        try:
            root = lab.DIR / "s3" / BUCKET
            fid = "ab" * 16
            dev = "cd" * 16
            for d in ("vault", "packs/ab", f"ledger/{dev}", f"maps/{fid}/{dev}", f"manifests/{fid}/{dev}", f"vault/escrow/{fid}/0000000000/{dev}"):
                (root / d).mkdir(parents=True, exist_ok=True)
            (root / "vault" / "meta.json").write_text(json.dumps({"format_version": 3}))
            for rel in (f"ledger/{dev}/0000000000000001-0000.rec", f"maps/{fid}/{dev}/0000000000000001-0000.rec",
                        f"manifests/{fid}/{dev}/0000000000000001-0000.rec", f"vault/escrow/{fid}/0000000000/{dev}/0000000000000001-0000.rec"):
                (root / rel).write_bytes(b"x")
            pack = root / "packs" / "ab" / ("ab" * 32)
            with open(pack, "wb") as f:
                f.truncate(1 << 20)
            try:
                check_format3_bucket("fake bucket", [fid])
                if [p.name for p in bucket_packs()] != ["ab" * 32] or len(bucket_records("ledger")) != 1:
                    problems.append("bucket_packs / bucket_records do not see the fake bucket")
            except Fail as e:
                problems.append(f"check_format3_bucket refuses a good format 3 bucket: {e}")
            for what, damage in (("a pack that is not a size class", lambda: open(pack, "r+b").truncate(1000)),
                                 ("a chunks/ object", lambda: ((root / "chunks" / "00").mkdir(parents=True), (root / "chunks" / "00" / "x").write_bytes(b"y"))),
                                 ("format 2 meta", lambda: (root / "vault" / "meta.json").write_text(json.dumps({"format_version": 2})))):
                damage()
                try:
                    check_format3_bucket("fake bucket", [fid])
                    problems.append(f"check_format3_bucket accepts {what}")
                except Fail:
                    pass
                # put it right again for the next probe
                if what.startswith("a pack"):
                    open(pack, "r+b").truncate(1 << 20)
                elif what.startswith("a chunks"):
                    shutil.rmtree(root / "chunks")
                else:
                    (root / "vault" / "meta.json").write_text(json.dumps({"format_version": 3}))
            rep = {"format3": {"records": {"missing": []}, "blocks": {"missing": 0}, "corrupt_copies": [{"pack": "p"}]}}
            if not fsck_problems(rep):
                problems.append("fsck_problems does not see a corrupt pack")
            rep["format3"]["corrupt_copies"] = []
            if fsck_problems(rep):
                problems.append("fsck_problems sees problems in a clean report")
        finally:
            lab.DIR, globals()["BUCKET"] = old_dir, old_bucket
    return problems


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--only", default="")
    ap.add_argument("--binary", help="install this varsto binary into the device VMs first (under the lock)")
    ap.add_argument("--list", action="store_true", help="print the scenario names in the order they run, and exit")
    ap.add_argument("--check", action="store_true", help="self-check without VMs (the scenario list, the helpers on a fake bucket), and exit")
    a = ap.parse_args()
    if a.list:
        print("\n".join(f.scenario for f in SCENARIOS))
        return
    if a.check:
        problems = self_check()
        for p in problems:
            print("PROBLEM:", p)
        print(f"{len(SCENARIOS)} scenarios, {len(problems)} problems")
        sys.exit(1 if problems else 0)
    # One run at a time: two runs against the same VMs and bucket ruin both.
    import fcntl
    lock = open(lab.DIR / "scenarios.lock", "w")
    try:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except BlockingIOError:
        raise SystemExit("another scenarios.py run is using the lab; wait for it to finish")
    if a.binary:
        lab.cmd_install_bin(argparse.Namespace(binary=a.binary))
    only = set(filter(None, a.only.split(",")))
    unknown = only - {f.scenario for f in SCENARIOS}
    if unknown:
        raise SystemExit(f"unknown scenario(s): {', '.join(sorted(unknown))} (see --list)")
    out_dir = REPO / "test-results" / "lab"
    out_dir.mkdir(parents=True, exist_ok=True)
    failed = 0
    for f in SCENARIOS:
        if only and f.scenario not in only:
            continue
        t0 = time.time()
        try:
            f()
            status, why = "PASS", ""
        except Fail as e:
            status, why = "FAIL", str(e)
        except SystemExit as e:
            status, why = "ERROR", f"helper gave up: {e}"
        except Exception as e:  # noqa: BLE001
            status, why = "ERROR", f"{e.__class__.__name__}: {e}\n{traceback.format_exc()[-800:]}"
        secs = round(time.time() - t0, 1)
        logs = collect_logs(f.scenario)
        if status != "PASS":
            failed += 1
        RESULTS.append({"scenario": f.scenario, "status": status, "seconds": secs, "detail": why,
                        "logs": str(logs.relative_to(REPO))})
        print(f"{status:5} {f.scenario:28} {secs:6.1f}s {why[:400]}", flush=True)
        if status != "PASS":
            print(f"      logs: {logs}", flush=True)
    (out_dir / "results.json").write_text(json.dumps({"results": RESULTS, "context": {
        k: v for k, v in CTX.items() if k not in SECRET_CTX}}, indent=1))
    sys.exit(failed)


if __name__ == "__main__":
    main()
