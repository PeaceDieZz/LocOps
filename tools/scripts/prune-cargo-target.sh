#!/usr/bin/env bash
# Graph-exact Cargo target cache pruner for LocOps (Linux / WSL).
# 1) Debug profile: queries Cargo's active build graph (check, clippy, test --no-run)
#    via --message-format=json to preserve 100% of active dev/clippy/test artifacts
#    while sweeping dead duplicate hashes and stale incremental sessions.
# 2) Release profile (Option B default): removes transient release/bundle and
#    release/incremental, then traverses the exact offline .fingerprint/ dependency
#    DAG from the newest locops-desktop / locops-helper binaries without triggering
#    any recompilation (fail-closed on any unresolved edge). Pass --clean-release to
#    remove release/ completely.

set -euo pipefail

export PATH="$HOME/.cargo/bin:$PATH"

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/../.." && pwd)"

TARGET_DIR="${CARGO_TARGET_DIR:-${HOME}/.cargo-target/locops}"
KEEP_INCREMENTAL_DIRS=2
DRY_RUN=0
CLEAN_RELEASE=0
DROP_TEST_BINS=0

while [ "$#" -gt 0 ]; do
  case "$1" in
    --target-dir)
      TARGET_DIR="$2"
      shift 2
      ;;
    --keep-incremental)
      KEEP_INCREMENTAL_DIRS="$2"
      shift 2
      ;;
    --dry-run)
      DRY_RUN=1
      shift
      ;;
    --clean-release)
      CLEAN_RELEASE=1
      shift
      ;;
    --drop-test-bins)
      DROP_TEST_BINS=1
      shift
      ;;
    *)
      echo "Unknown option: $1" >&2
      exit 2
      ;;
  esac
done

if [ ! -d "$TARGET_DIR" ]; then
  echo "[cargo:prune] Target directory '$TARGET_DIR' does not exist; nothing to prune."
  exit 0
fi

cd "$REPO_ROOT"
export CARGO_TARGET_DIR="$TARGET_DIR"

python3 - "$REPO_ROOT" "$TARGET_DIR" "$KEEP_INCREMENTAL_DIRS" "$DRY_RUN" "$CLEAN_RELEASE" "$DROP_TEST_BINS" <<'PY'
import glob
import json
import os
import re
import shutil
import subprocess
import sys

repo_root = sys.argv[1]
target_dir = sys.argv[2]
keep_inc_dirs = int(sys.argv[3])
dry_run = sys.argv[4] == "1"
clean_release = sys.argv[5] == "1"
drop_test_bins = sys.argv[6] == "1"

HASH_RE = re.compile(r"-([0-9a-f]{16})(?:[/\\.]|$)")
SUFFIX_HASH_RE = re.compile(r"-([0-9a-f]{16})$")
INC_DIR_RE = re.compile(r"^(.+)-[0-9a-zA-Z]+$")
HEX16_RE = re.compile(r"^[0-9a-f]{16}$")


def dir_size_bytes(path: str) -> int:
    if not os.path.exists(path):
        return 0
    if os.path.isfile(path) or os.path.islink(path):
        try:
            return os.lstat(path).st_size
        except OSError:
            return 0
    total = 0
    for root, _, files in os.walk(path, followlinks=False):
        for fn in files:
            fp = os.path.join(root, fn)
            try:
                total += os.lstat(fp).st_size
            except OSError:
                pass
    return total


def fmt_bytes(b: int) -> str:
    if b >= 1024 ** 3:
        return f"{b / (1024 ** 3):.2f} GB"
    if b >= 1024 ** 2:
        return f"{b / (1024 ** 2):.2f} MB"
    if b >= 1024:
        return f"{b / 1024:.2f} KB"
    return f"{b} B"


removed_files = 0
removed_dirs = 0
freed_bytes = 0


def remove_file(path: str) -> None:
    global removed_files, freed_bytes
    try:
        sz = os.lstat(path).st_size
    except OSError:
        sz = 0
    removed_files += 1
    freed_bytes += sz
    if not dry_run:
        try:
            os.unlink(path)
        except OSError:
            pass


def remove_dir(path: str) -> None:
    global removed_dirs, freed_bytes
    sz = dir_size_bytes(path)
    removed_dirs += 1
    freed_bytes += sz
    if not dry_run:
        shutil.rmtree(path, ignore_errors=True)


def add_hashes_from_text(text: str, out: set) -> None:
    if not text:
        return
    for m in HASH_RE.finditer(text):
        out.add(m.group(1).lower())


def add_top_level_hardlinks(profile_dir: str, out: set) -> None:
    deps_dir = os.path.join(profile_dir, "deps")
    if not os.path.isdir(deps_dir):
        return
    top_inodes = set()
    try:
        for entry in os.scandir(profile_dir):
            if entry.is_file(follow_symlinks=False) and os.access(entry.path, os.X_OK):
                try:
                    st = entry.stat(follow_symlinks=False)
                    top_inodes.add((st.st_dev, st.st_ino))
                except OSError:
                    pass
    except OSError:
        return

    if not top_inodes:
        return

    try:
        for entry in os.scandir(deps_dir):
            if entry.is_file(follow_symlinks=False):
                try:
                    st = entry.stat(follow_symlinks=False)
                    if (st.st_dev, st.st_ino) in top_inodes:
                        stem = os.path.splitext(entry.name)[0]
                        m = SUFFIX_HASH_RE.search(stem)
                        if m:
                            out.add(m.group(1).lower())
                except OSError:
                    pass
    except OSError:
        pass


def collect_graph_hashes(commands: list) -> set:
    hashes = set()
    for cmd in commands:
        proc = subprocess.run(
            cmd,
            cwd=repo_root,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            encoding="utf-8",
            errors="replace",
        )
        if proc.returncode != 0:
            raise RuntimeError(
                f"Cargo graph query failed (exit {proc.returncode}): {' '.join(cmd)}"
            )
        for line in proc.stdout.splitlines():
            if not line.startswith("{"):
                continue
            try:
                obj = json.loads(line)
            except json.JSONDecodeError:
                continue
            reason = obj.get("reason")
            if reason not in ("compiler-artifact", "build-script-executed"):
                continue
            for fn in obj.get("filenames") or ():
                add_hashes_from_text(str(fn), hashes)
            if obj.get("executable"):
                add_hashes_from_text(str(obj["executable"]), hashes)
            if obj.get("out_dir"):
                add_hashes_from_text(str(obj["out_dir"]), hashes)
    return hashes


def collect_release_hashes_from_fingerprints(release_dir: str):
    fp_dir = os.path.join(release_dir, ".fingerprint")
    if not os.path.isdir(fp_dir):
        return None

    swap_map = {}
    for entry in os.scandir(fp_dir):
        if not entry.is_dir(follow_symlinks=False):
            continue
        m = SUFFIX_HASH_RE.search(entry.name)
        if not m:
            continue
        dir_hash = m.group(1).lower()
        for f in os.scandir(entry.path):
            if not f.is_file(follow_symlinks=False):
                continue
            if "." in f.name or f.name.startswith("dep-"):
                continue
            try:
                if f.stat(follow_symlinks=False).st_size != 16:
                    continue
                with open(f.path, "r", encoding="utf-8", errors="ignore") as fh:
                    val = fh.read().strip().lower()
            except OSError:
                continue
            if not HEX16_RE.match(val):
                continue
            swapped = "".join(val[i : i + 2] for i in range(14, -1, -2))
            swap_map.setdefault(swapped, []).append((dir_hash, f.path + ".json"))

    visited = set()
    queue = []
    add_top_level_hardlinks(release_dir, visited)
    for seed_hash in list(visited):
        for d in glob.glob(os.path.join(fp_dir, f"*-{seed_hash}")):
            queue.extend(glob.glob(os.path.join(d, "*.json")))

    for dir_pat, json_name in (
        ("locops-desktop-*", "bin-locops-desktop.json"),
        ("locops-helper-*", "bin-locops-helper.json"),
    ):
        matches = glob.glob(os.path.join(fp_dir, dir_pat, json_name))
        if matches:
            matches.sort(key=lambda p: os.path.getmtime(p), reverse=True)
            newest = matches[0]
            dm = SUFFIX_HASH_RE.search(os.path.basename(os.path.dirname(newest)))
            if dm:
                visited.add(dm.group(1).lower())
            queue.append(newest)

    if not queue:
        return None

    seen_json = set()
    edge_misses = 0
    idx = 0
    while idx < len(queue):
        jp = queue[idx]
        idx += 1
        if jp in seen_json or not os.path.isfile(jp):
            continue
        seen_json.add(jp)
        try:
            with open(jp, "r", encoding="utf-8", errors="ignore") as fh:
                obj = json.load(fh)
        except Exception:
            continue
        for dep in obj.get("deps") or ():
            if len(dep) < 4:
                continue
            hex_tok = f"{int(dep[3]):016x}"
            nodes = swap_map.get(hex_tok)
            if nodes:
                for dir_hash, child_json in nodes:
                    visited.add(dir_hash)
                    if os.path.isfile(child_json):
                        queue.append(child_json)
            else:
                edge_misses += 1

    if edge_misses > 0 or len(visited) < 50:
        raise RuntimeError(
            f"Release fingerprint DAG incomplete (visited={len(visited)}, edgeMisses={edge_misses}); refusing to prune release cache."
        )
    return visited


def sweep_profile_by_hashes(profile_dir: str, live_hashes: set, drop_active_tests: bool) -> None:
    if not os.path.isdir(profile_dir):
        return

    deps_dir = os.path.join(profile_dir, "deps")
    if os.path.isdir(deps_dir):
        for entry in os.scandir(deps_dir):
            if not entry.is_file(follow_symlinks=False):
                continue
            stem, ext = os.path.splitext(entry.name)
            m = SUFFIX_HASH_RE.search(stem)
            if not m:
                continue
            is_dead = m.group(1).lower() not in live_hashes
            is_active_test = (
                drop_test_bins
                and drop_active_tests
                and ext == ""
                and not entry.name.startswith(("build_script", "build-script"))
                and os.access(entry.path, os.X_OK)
            )
            if is_dead or is_active_test:
                remove_file(entry.path)

    for sub in ("build", ".fingerprint"):
        sub_dir = os.path.join(profile_dir, sub)
        if not os.path.isdir(sub_dir):
            continue
        for entry in os.scandir(sub_dir):
            if not entry.is_dir(follow_symlinks=False):
                continue
            m = SUFFIX_HASH_RE.search(entry.name)
            if m and m.group(1).lower() not in live_hashes:
                remove_dir(entry.path)


def prune_incremental(inc_dir: str) -> None:
    if not os.path.isdir(inc_dir):
        return
    groups = {}
    for entry in os.scandir(inc_dir):
        if not entry.is_dir(follow_symlinks=False):
            continue
        m = INC_DIR_RE.match(entry.name)
        if not m:
            continue
        try:
            mtime = entry.stat(follow_symlinks=False).st_mtime
        except OSError:
            mtime = 0.0
        groups.setdefault(m.group(1), []).append((mtime, entry.path))

    for _, items in groups.items():
        items.sort(key=lambda x: x[0], reverse=True)
        for _, old_path in items[keep_inc_dirs:]:
            remove_dir(old_path)
        for _, kept_path in items[:keep_inc_dirs]:
            sessions = []
            try:
                for sub in os.scandir(kept_path):
                    if sub.is_dir(follow_symlinks=False) and sub.name.startswith("s-"):
                        try:
                            mt = sub.stat(follow_symlinks=False).st_mtime
                        except OSError:
                            mt = 0.0
                        sessions.append((mt, sub.path))
            except OSError:
                continue
            sessions.sort(key=lambda x: x[0], reverse=True)
            for _, old_sess in sessions[1:]:
                remove_dir(old_sess)


tag = " [DRY-RUN]" if dry_run else ""
before_bytes = dir_size_bytes(target_dir)
print(f"[cargo:prune]{tag} Target dir: {target_dir}")
print(f"[cargo:prune]{tag} Size before: {fmt_bytes(before_bytes)}")

try:
    debug_dir = os.path.join(target_dir, "debug")
    if os.path.isdir(debug_dir):
        live_debug = collect_graph_hashes(
            [
                ["cargo", "clippy", "--workspace", "--all-targets", "--message-format=json", "--", "-D", "warnings"],
                ["cargo", "test", "--workspace", "--no-run", "--message-format=json"],
            ]
        )
        add_top_level_hardlinks(debug_dir, live_debug)
        if len(live_debug) < 50:
            raise RuntimeError(f"Refusing to prune debug cache: only {len(live_debug)} live hashes found.")
        print(f"[cargo:prune]{tag} Live debug graph hashes: {len(live_debug)}")
        sweep_profile_by_hashes(debug_dir, live_debug, drop_test_bins)
        prune_incremental(os.path.join(debug_dir, "incremental"))

    release_dir = os.path.join(target_dir, "release")
    if os.path.isdir(release_dir):
        if clean_release:
            remove_dir(release_dir)
        else:
            for transient in ("bundle", "incremental", "nsis"):
                tp = os.path.join(release_dir, transient)
                if os.path.isdir(tp):
                    remove_dir(tp)
            live_rel = collect_release_hashes_from_fingerprints(release_dir)
            if live_rel is not None:
                print(f"[cargo:prune]{tag} Live release DAG hashes: {len(live_rel)}")
                sweep_profile_by_hashes(release_dir, live_rel, False)
except Exception as exc:
    print(f"[cargo:prune] WARNING: {exc} -- aborted without partial pruning.", file=sys.stderr)
    sys.exit(1)

after_bytes = max(0, before_bytes - freed_bytes) if dry_run else dir_size_bytes(target_dir)
actual_freed = max(0, before_bytes - after_bytes)
print(f"[cargo:prune]{tag} Removed files: {removed_files}, directories: {removed_dirs}")
if dry_run:
    print(f"[cargo:prune] [DRY-RUN] Projected size after: {fmt_bytes(after_bytes)} (would free {fmt_bytes(freed_bytes)})")
else:
    print(f"[cargo:prune] Size after: {fmt_bytes(after_bytes)} (freed {fmt_bytes(actual_freed)})")
PY
