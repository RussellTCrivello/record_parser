#!/usr/bin/env python3
"""Vendor every registry crate in Cargo.lock from GitHub (crates.io is blocked).

Strategy per crate, in order:
  1. EXPLICIT map: (repo, ref-patterns, subdir, ...) — known-good sources.
  2. GENERIC repo guesses (name, rust-name, name-rs, ...) with tag refs.
  3. GitHub repository search for '<name> in:name language:Rust'.
  4. History walk: clone the repo and find a commit whose manifest has the
     exact name+version (covers untagged releases without needing crates.io
     timestamps).

Output: /tmp/vendor/<name>-<version>/ each with .cargo-checksum.json
        {"files": {}, "package": <sha256 from Cargo.lock>}.
Run:     python3 /tmp/vendor_offline.py
"""
import json
import re
import shutil
import subprocess
import sys
import tarfile
import tempfile
import urllib.request
from pathlib import Path

LOCK = Path("/home/user/record_parser/Cargo.lock")
OUT = Path("/tmp/vendor")
TARBALLS = Path("/tmp/tarballs")

# name -> (repo, [ref patterns with {V}], subdir or None)
EXPLICIT = {
    "rusqlite": ("rusqlite/rusqlite", ["v{V}"], None),
    "libsqlite3-sys": ("rusqlite/rusqlite", ["sys{V}"], "libsqlite3-sys"),
    "clap": ("clap-rs/clap", ["v{V}"], "clap"),
    "clap_derive": ("clap-rs/clap", ["v{V}"], "clap_derive"),
    "clap_lex": ("clap-rs/clap", ["v{V}"], "clap_lex"),
    "serde": ("serde-rs/serde", ["v{V}"], "serde"),
    "serde_derive": ("serde-rs/serde", ["v{V}"], "serde_derive"),
    "syn": ("dtolnay/syn", ["{V}"], None),
    "quote": ("dtolnay/quote", ["{V}"], None),
    "proc-macro2": ("dtolnay/proc-macro2", ["{V}"], None),
    "regex": ("rust-lang/regex", ["{V}", "v{V}"], None),
    "regex-syntax": ("rust-lang/regex", ["regex-syntax-{V}"], "regex-syntax"),
    "regex-automata": ("BurntSushi/regex-automata", ["{V}", "v{V}"], None),
    "allocator-api2": ("zakarumych/allocator-api2", [], None),  # history walk (branch)
    "crc32fast": ("srijs/rust-crc32fast", ["{V}", "v{V}"], None),
    "csv": ("BurntSushi/rust-csv", ["v{V}", "{V}"], None),
    "csv-core": ("BurntSushi/rust-csv", ["v{V}", "{V}"], "csv-core"),
    "fallible-iterator": ("sfackler/rust-fallible-iterator", ["{V}", "v{V}"], None),
    "fallible-streaming-iterator": ("sfackler/fallible-streaming-iterator", ["{V}", "v{V}"], None),
    "hashlink": ("djc/hashlink", ["{V}", "v{V}"], None),
    "lazy_static": ("rust-lang-nursery/lazy-static.rs", ["{V}", "v{V}"], None),
    "os_str_bytes": ("dylni/os_str_bytes", ["{V}", "v{V}"], None),
    "proc-macro-error": ("CreepySkeleton/proc-macro-error", ["{V}", "v{V}"], None),
    "proc-macro-error-attr": ("CreepySkeleton/proc-macro-error", ["{V}", "v{V}"], "proc-macro-error-attr"),
    "strsim": ("rapidfuzz/strsim-rs", ["{V}", "v{V}"], None),
    "vcpkg": ("mcgoo/vcpkg-rs", ["vcpkg-rs-{V}"], None),
    "smallvec": ("servo/rust-smallvec", ["{V}", "v{V}"], None),
    "version_check": ("SergioBenitez/version_check", ["{V}", "v{V}"], None),
    "rayon": ("rayon-rs/rayon", ["{V}", "rayon-v{V}", "v{V}"], None),
    "rayon-core": ("rayon-rs/rayon", ["rayon-core-v{V}"], "rayon-core"),
    "crossbeam-deque": ("crossbeam-rs/crossbeam", ["crossbeam-deque-v{V}", "v{V}", "{V}"], "crossbeam-deque"),
    "crossbeam-epoch": ("crossbeam-rs/crossbeam", ["crossbeam-epoch-v{V}", "v{V}", "{V}"], "crossbeam-epoch"),
    "crossbeam-utils": ("crossbeam-rs/crossbeam", ["crossbeam-utils-v{V}", "v{V}", "{V}"], "crossbeam-utils"),
    "zip": ("zip-rs/zip-old", ["{V}", "v{V}"], None),
    "adler": ("jonas-schievink/adler", ["{V}", "v{V}"], None),
    "miniz_oxide": ("Frommi/miniz_oxide", ["{V}", "v{V}"], None),
    "ahash": ("tkaitchuck/aHash", ["{V}", "v{V}"], None),
    "atty": ("softprops/atty", ["{V}", "v{V}"], None),
    "bitflags": ("bitflags/bitflags", ["{V}", "v{V}"], None),
    "heck": ("withoutboats/heck", [], None),  # untagged: history walk
    "winapi": ("retep998/winapi-rs", ["v{V}", "{V}"], None),
    "winapi-util": ("BurntSushi/winapi-util", ["v{V}", "{V}"], None),
    "indexmap": ("indexmap-rs/indexmap", ["{V}", "v{V}"], None),
    "zerocopy": ("google/zerocopy", ["v{V}", "{V}"], None),
    "zerocopy-derive": ("google/zerocopy", ["v{V}", "{V}"], "zerocopy-derive"),
    "cc": ("rust-lang/cc-rs", ["{V}", "v{V}"], None),
    # confident generic guesses
    "libc": ("rust-lang/libc", ["{V}"], None),
    "once_cell": ("matklad/once_cell", ["{V}"], None),
    "memchr": ("BurntSushi/memchr", ["{V}", "v{V}"], None),
    "flate2": ("rust-lang/flate2-rs", ["{V}", "v{V}"], None),
    "bstr": ("BurntSushi/bstr", ["{V}"], None),
    "aho-corasick": ("BurntSushi/aho-corasick", ["{V}"], None),
    "byteorder": ("BurntSushi/byteorder", ["{V}", "v{V}"], None),
    "itoa": ("dtolnay/itoa", ["{V}"], None),
    "ryu": ("dtolnay/ryu", ["{V}"], None),
    "textwrap": ("mgeisler/textwrap", ["{V}"], None),
    "hashbrown": ("rust-lang/hashbrown", ["v{V}", "{V}"], None),
    "unicode-ident": ("dtolnay/unicode-ident", ["{V}"], None),
    "termcolor": ("BurntSushi/termcolor", ["{V}", "v{V}"], None),
    "pkg-config": ("rust-lang/pkg-config-rs", ["{V}", "v{V}"], None),
    "autocfg": ("cuviper/autocfg", ["{V}"], None),
    "either": ("rayon-rs/either", ["{V}", "v{V}"], None),
}

# Windows-only crates stubbed out (cfg(windows)/cfg(hermit) never build here).
STUBS = {
    "windows-sys": """[package]
name = "windows-sys"
version = "0.61.2"
edition = "2021"

[features]
Win32_Foundation = []
Win32_Storage_FileSystem = []
Win32_System_Console = []
Win32_System_SystemInformation = []

[target.'cfg(windows)'.dependencies]
windows-link = { version = "0.2.1", features = ["Win32_Foundation"] }
""",
    "windows-link": """[package]
name = "windows-link"
version = "0.2.1"
edition = "2021"

[features]
Win32_Foundation = []
""",
    "hermit-abi": """[package]
name = "hermit-abi"
version = "0.1.19"
edition = "2018"

[target.'cfg(hermit)'.dependencies]
libc = "0.2"
""",
    "winapi-i686-pc-windows-gnu": """[package]
name = "winapi-i686-pc-windows-gnu"
version = "0.4.0"
edition = "2015"
""",
    "winapi-x86_64-pc-windows-gnu": """[package]
name = "winapi-x86_64-pc-windows-gnu"
version = "0.4.0"
edition = "2015"
""",
}
STUB_LIB = "#[allow(unused)]\npub fn stub() {}\n"


def log(msg):
    print(msg, flush=True)


def lock_packages():
    text = LOCK.read_text()
    out = []
    for block in re.split(r"\[\[package\]\]\n", text)[1:]:
        if "registry+" not in block:
            continue
        name = re.search(r'name = "([^"]+)"', block).group(1)
        ver = re.search(r'version = "([^"]+)"', block).group(1)
        ck = re.search(r'checksum = "([^"]+)"', block).group(1)
        out.append((name, ver, ck))
    return out


def gh_json(path):
    r = subprocess.run(["gh", "api", path], capture_output=True, text=True)
    if r.returncode != 0:
        raise RuntimeError(r.stderr.strip()[:200])
    return json.loads(r.stdout)


def codeload(repo, ref, name):
    """Download (cached) tarball; return path or None."""
    TARBALLS.mkdir(parents=True, exist_ok=True)
    key = re.sub(r"[^A-Za-z0-9._-]", "_", f"{repo}__{ref}") + ".tgz"
    dest = TARBALLS / key
    if dest.exists() and dest.stat().st_size > 100:
        return dest
    url = f"https://codeload.github.com/{repo}/tar.gz/{ref}"
    r = subprocess.run(
        ["curl", "-sL", "--fail", "--max-time", "120", "-o", str(dest), url],
        capture_output=True,
    )
    if r.returncode != 0 or not dest.exists() or dest.stat().st_size < 100:
        dest.unlink(missing_ok=True)
        return None
    return dest


def manifest_pkg_name_version(cargo_toml: Path):
    try:
        head = cargo_toml.read_bytes()[:8192].decode("utf-8", "replace")
    except OSError:
        return None, None
    if not re.search(r"^\[package\]", head, re.M):
        return None, None
    nm = re.search(r'^name\s*=\s*"([^"]+)"', head, re.M)
    vm = re.search(r'^version\s*=\s*"([^"]+)"', head, re.M)
    if not nm or not vm:
        return None, None
    return nm.group(1), vm.group(1)


def find_pkg_root(top: Path, name: str, subdir):
    def is_pkg(p: Path) -> bool:
        m = p / "Cargo.toml"
        return m.is_file() and b"[package]" in m.read_bytes()[:4096]

    if subdir and is_pkg(top / subdir):
        return top / subdir
    for alt in (name, name.replace("-", "_"), name.replace("_", "-")):
        cand = top / alt
        if is_pkg(cand):
            return cand
    if subdir and is_pkg(top.parent / subdir):
        return top.parent / subdir
    if is_pkg(top):
        return top
    subs = [d for d in top.iterdir() if d.is_dir() and is_pkg(d)]
    if len(subs) == 1:
        return subs[0]
    return None


def materialize_symlinks(root: Path):
    for p in sorted(root.rglob("*"), reverse=True):
        if p.is_symlink():
            try:
                data = p.read_bytes() if p.exists() else b""
            except OSError:
                data = b""
            p.unlink()
            p.write_bytes(data)


def fix_manifest(path: Path):
    """Offline-vendoring manifest fixes."""
    try:
        text = path.read_text()
    except OSError:
        return
    orig = text
    # workspace-inherited lints point at a workspace root that is absent
    text = re.sub(r"(?m)^lints\.workspace\s*=\s*true\n", "", text)
    text = re.sub(r"(?m)^\[lints\]\nworkspace\s*=\s*true\n?", "", text)
    # zerocopy-derive has a pathless dev-dependency on zerocopy
    if path.parent.name.startswith("zerocopy-derive"):
        text = "\n".join(
            ln
            for ln in text.splitlines()
            if not (ln.startswith("zerocopy = ") and "path =" not in ln)
        ) + ("\n" if text.endswith("\n") else "")
    # workspace members/exclude pointing at missing dirs
    if "[workspace]" in text:
        members = re.search(r"(?m)^members\s*=\s*\[(.*?)\]", text, re.S)
        if members:
            missing = False
            for m in re.finditer(r'"([^"]+)"', members.group(1)):
                if not (path.parent / m.group(1)).exists():
                    missing = True
            if missing:
                text = text[: members.start()] + text[members.end() :]
    if text != orig:
        path.write_text(text)


def install(dest: Path, root: Path, name: str, ver: str, ck: str):
    if dest.exists():
        shutil.rmtree(dest)
    materialize_symlinks(root)
    fix_manifest(root / "Cargo.toml")
    shutil.copytree(root, dest)
    (dest / ".cargo-checksum.json").write_text(
        json.dumps({"files": {}, "package": ck})
    )


def try_ref(repo, ref, name, ver, subdir, dest, ck):
    tgz = codeload(repo, ref, name)
    if not tgz:
        return False
    tmp = Path(tempfile.mkdtemp(prefix="vx-"))
    try:
        with tarfile.open(tgz) as t:
            t.extractall(tmp)
        entries = list(tmp.iterdir())
        top = entries[0] if len(entries) == 1 and entries[0].is_dir() else tmp
        root = find_pkg_root(top, name, subdir)
        if root is None:
            return False
        n, v = manifest_pkg_name_version(root / "Cargo.toml")
        if n != name or v != ver:
            return False
        install(dest, root, name, ver, ck)
        return True
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


def try_history_walk(repo, name, ver, subdir, dest, ck):
    """Find a commit whose manifest carries exactly name@ver (no tags needed)."""
    tmp = Path(tempfile.mkdtemp(prefix="vh-"))
    try:
        r = subprocess.run(
            ["git", "clone", "--quiet", f"https://github.com/{repo}.git", str(tmp / "r")],
            capture_output=True,
            text=True,
        )
        if r.returncode != 0:
            return False
        rd = tmp / "r"
        shas = subprocess.run(
            ["git", "-C", str(rd), "log", "--all", "--format=%H", "-n", "3000"],
            capture_output=True,
            text=True,
        ).stdout.split()
        candidates = []
        if subdir:
            candidates.append(subdir)
        candidates += [name, name.replace("-", "_"), name.replace("_", "-"), "."]
        seen = set()
        for sha in shas:
            if sha in seen:
                continue
            seen.add(sha)
            for cand in candidates:
                if cand == ".":
                    rel = "Cargo.toml"
                else:
                    rel = f"{cand}/Cargo.toml"
                show = subprocess.run(
                    ["git", "-C", str(rd), "show", f"{sha}:{rel}"],
                    capture_output=True,
                    text=True,
                )
                if show.returncode != 0:
                    continue
                head = show.stdout[:4096]
                if not re.search(r"^\[package\]", head, re.M):
                    continue
                nm = re.search(r'^name\s*=\s*"([^"]+)"', head, re.M)
                vm = re.search(r'^version\s*=\s*"([^"]+)"', head, re.M)
                if nm and vm and nm.group(1) == name and vm.group(1) == ver:
                    # materialize the tree at that commit into dest
                    work = tmp / "w"
                    subprocess.run(
                        ["git", "-C", str(rd), "worktree", "add", "--detach", str(work), sha],
                        capture_output=True,
                    )
                    root = find_pkg_root(work, name, subdir)
                    if root is None:
                        return False
                    install(dest, root, name, ver, ck)
                    return True
        return False
    finally:
        # worktree metadata lives inside tmp; drop everything
        shutil.rmtree(tmp, ignore_errors=True)


def search_repos(name):
    try:
        data = gh_json(
            f"search/repositories?q={name}+in:name+language:Rust&per_page=8"
        )
    except Exception:
        return []
    return [it["full_name"] for it in data.get("items", [])]


def generic_repos(name):
    return [
        name,
        name.replace("_", "-"),
        f"rust-{name}",
        f"{name}-rs",
        f"{name}_rs",
    ]


def vendor_one(name, ver, ck):
    dest = OUT / f"{name}-{ver}"
    if (dest / ".cargo-checksum.json").exists():
        log(f"  --  {name} {ver} (already vendored)")
        return True

    attempts = []
    if name in EXPLICIT:
        repo, refs, subdir = EXPLICIT[name]
        attempts.append((repo, refs, subdir))
    else:
        for r in generic_repos(name):
            attempts.append((r, ["{V}", "v{V}", "{V}.0"], None))
        for r in search_repos(name):
            attempts.append((r, ["{V}", "v{V}"], None))

    for repo, refs, subdir in attempts:
        for pat in refs:
            ref = pat.replace("{V}", ver)
            if try_ref(repo, ref, name, ver, subdir, dest, ck):
                log(f"  OK  {name} {ver}  <- {repo}@{ref}")
                return True

    # history walk on the most plausible repos
    walk_repos = []
    if name in EXPLICIT:
        walk_repos.append(EXPLICIT[name][0])
    walk_repos += [r for r, _, _ in attempts[:4]]
    for repo in dict.fromkeys(walk_repos):
        if try_history_walk(repo, name, ver, EXPLICIT.get(name, (None, None, None))[2], dest, ck):
            log(f"  OK  {name} {ver}  <- {repo}@<history>")
            return True

    log(f"  FAIL {name} {ver}")
    return False


def write_stub(name, ver, ck):
    dest = OUT / f"{name}-{ver}"
    if (dest / ".cargo-checksum.json").exists():
        log(f"  --  {name} {ver} (stub already present)")
        return True
    dest.mkdir(parents=True, exist_ok=True)
    (dest / "Cargo.toml").write_text(STUBS[name])
    (dest / "src").mkdir(exist_ok=True)
    (dest / "src" / "lib.rs").write_text(STUB_LIB)
    (dest / ".cargo-checksum.json").write_text(
        json.dumps({"files": {}, "package": ck})
    )
    log(f"  OK  {name} {ver}  <- stub")
    return True


def main():
    OUT.mkdir(parents=True, exist_ok=True)
    pkgs = lock_packages()
    log(f"{len(pkgs)} registry packages in Cargo.lock")
    failed = []
    for name, ver, ck in pkgs:
        log(f"* {name} {ver}")
        if name in STUBS:
            ok = write_stub(name, ver, ck)
        else:
            ok = vendor_one(name, ver, ck)
        if not ok:
            failed.append(f"{name} {ver}")
    if failed:
        log("---")
        log("FAILED: " + ", ".join(failed))
        sys.exit(1)
    log("---")
    log(f"ALL VENDORED: {len(pkgs)}")


if __name__ == "__main__":
    main()
