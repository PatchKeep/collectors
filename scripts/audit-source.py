"""Review staged file names before refreshing. Audit extracted trees without Git."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import stat
import subprocess
import tempfile

ROOT = Path(__file__).resolve().parents[1]
MANIFEST = "source-manifest.json"
MODULE = "github.com/PatchKeep/collectors"
TARGETS = ["darwin/amd64", "darwin/arm64", "linux/amd64", "linux/arm64", "windows/amd64"]
ALLOWED = {"cmd/patkp", "internal/agentwire", "internal/collect", "internal/container", "internal/k8s",
           "internal/mcp", "internal/reportwire", "internal/diagwire", "internal/ecosystem", "scripts"}


def entry(data, mode):
    return {"sha256": hashlib.sha256(data).hexdigest(), "mode": mode}


def check_path(name):
    parts = name.casefold().split("/")
    if any(p in {"", ".", "..", ".patkp", ".patchkeep", ".git", ".env", ".ssh", ".aws",
                  "source.json", "credentials", "credentials.json"}
           or p.startswith(".env.") or p.endswith((".token", ".pem", ".key", ".p12", ".p8",
                                                  ".pfx", ".dsn", ".log"))
           for p in parts) or "\\" in name:
        raise ValueError("refusing private or unsafe path: " + name)


def refresh():
    def git(*args):
        return subprocess.check_output(["git", *args], cwd=ROOT)
    files = {}
    for item in git("ls-files", "--stage", "-z").decode().split("\0"):
        if not item:
            continue
        meta, name = item.split("\t", 1)
        mode, blob, stage = meta.split()
        if stage != "0" or mode not in ("100644", "100755"):
            raise ValueError(f"unmerged or unsupported entry: {name}")
        check_path(name)
        if name != MANIFEST:
            files[name] = entry(git("cat-file", "blob", blob), mode)
    (ROOT / MANIFEST).write_text(json.dumps(files, indent=2, sort_keys=True) + "\n")


def verify_tree(root):
    # Use a fresh export. Even ignored files and symlinks cannot enter the archive.
    manifest = root / MANIFEST
    if manifest.is_symlink() or not manifest.is_file():
        raise ValueError("missing regular manifest")
    expected = json.loads(manifest.read_text())
    seen = {}
    for p in root.rglob("*"):
        name = p.relative_to(root).as_posix()
        check_path(name)
        if p.is_symlink():
            raise ValueError("link: " + name)
        if p.is_dir() or name == MANIFEST:
            continue
        if not p.is_file() or name not in expected:
            raise ValueError("unexpected path: " + name)
        mode = "100755" if p.stat().st_mode & stat.S_IXUSR else "100644"
        seen[name] = entry(p.read_bytes(), mode)
        if seen[name] != expected[name]:
            raise ValueError("changed bytes or mode: " + name)
    if seen != expected:
        raise ValueError(f"missing: {sorted(expected.keys() - seen.keys())}")
    if seen["scripts/patchkeep-inventory.sh"]["mode"] != "100755":
        raise ValueError("inventory helper is not executable")
    print(f"Verified {len(seen)} source files")


def check_package(pkg):
    path = pkg["ImportPath"].split(" [")[0]
    if path in ("database/sql", "database/sql/driver"):
        raise ValueError(path)
    if pkg.get("Standard"):
        return
    if path.endswith(".test"):
        path = path[:-5]
    if path not in {MODULE + "/" + p for p in ALLOWED}:
        raise ValueError("unapproved import: " + path)
    mod = pkg.get("Module", {})
    if mod and (mod.get("Path") != MODULE or not mod.get("Main") or mod.get("Replace")):
        raise ValueError("external module: " + path)
    embeds = ["patchkeep-inventory.sh"] if path == MODULE + "/scripts" else []
    if pkg.get("EmbedFiles", []) != embeds or pkg.get("TestEmbedFiles") or pkg.get("XTestEmbedFiles"):
        raise ValueError("unexpected embeds: " + path)
    if path == MODULE + "/scripts" and pkg.get("GoFiles") != ["embed.go"]:
        raise ValueError("unexpected Go file in scripts")


def graphs(root):
    with tempfile.TemporaryDirectory() as tmp:
        for target in TARGETS:
            system, arch = target.split("/")
            env = dict(os.environ, GOENV="off", GOPROXY="off", GOWORK="off", GOMODCACHE=tmp,
                       GOTOOLCHAIN="local", GOOS=system, GOARCH=arch, CGO_ENABLED="0", GOFLAGS="")
            for args in (["./cmd/patkp"], ["-test", "./..."]):
                raw = subprocess.check_output(["go", "list", "-mod=readonly", "-deps", "-json", *args],
                                              cwd=root, env=env, text=True)
                decoder = json.JSONDecoder()
                offset = 0
                while offset < len(raw):
                    pkg, offset = decoder.raw_decode(raw, offset)
                    check_package(pkg)
                    while offset < len(raw) and raw[offset].isspace():
                        offset += 1
            print(f"{target}: CLI and test dependencies verified")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--refresh-index", action="store_true", help="write manifest from reviewed, staged paths")
    parser.add_argument("--graph-only", action="store_true")
    opt = parser.parse_args()
    if opt.refresh_index:
        refresh()
    else:
        if not opt.graph_only:
            verify_tree(ROOT)
        graphs(ROOT)
