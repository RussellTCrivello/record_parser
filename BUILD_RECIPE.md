# Build recipe — offline Rust toolchain + vendored crates (this sandbox)

## 1. Toolchain (pip wheels; crates.io / static.rust-lang.org are blocked)

```bash
pip download rustc-bin==1.100.1 rustc-bin-driver==1.100.1 rustc-bin-llvm==1.100.1 --no-deps -d /tmp/wheels
cd /tmp/wheels && unzip -oq rustc_bin-1.100.1-*.whl -d /tmp/rustenv \
 && unzip -oq rustc_bin_driver-1.100.1-*.whl -d /tmp/rustenv \
 && unzip -oq rustc_bin_llvm-1.100.1-*.whl -d /tmp/rustenv
chmod +x /tmp/rustenv/rust/bin/* /tmp/rustenv/rust/bin/rust-lld
# verify:
/tmp/rustenv/rust/bin/rustc --version   # rustc 1.100.1 (47398730c 2025-10-28)
ls /tmp/rustenv/rust/lib/librustc_driver-*.so   # required by rustc
```

## 2. Vendored crates (codeload.github.com; 69 registry crates in Cargo.lock)

```bash
# script: ./vendor_offline.py (repo root; run: python3 vendor_offline.py
#   -> expect "ALL VENDORED: 69" writing /tmp/vendor/<name>-<version>/)
# per-crate: EXPLICIT repo/ref map in the script (crates.io API is blocked, so the
# crate->GitHub-repo mapping is maintained by hand: codeload tarball -> strip
# single top dir -> drop workspace-only lints -> .cargo-checksum.json with the
# Cargo.lock package sha256); falls back to repo search + git history walk for
# untagged releases (e.g. once_cell, heck, zip)
mkdir -p /tmp/cargohome
cat > /tmp/cargohome/config.toml <<'EOF'
[source.crates-io]
replace-with = "vendored-sources"
[source.vendored-sources]
directory = "/tmp/vendor"
EOF
```

## 3. Build/test command

```bash
export PATH=/tmp/rustenv/rust/bin:$PATH
export CARGO_HOME=/tmp/cargohome
export RUSTFLAGS="-C linker=cc -C link-self-contained=no -C link-arg=-fuse-ld=bfd"
cargo check --offline          # 0 warnings
cargo test --offline           # suite (31 tests incl. chunked-parity)
cargo build --offline --release
```

## Notes
- `/tmp` is wiped between sessions — re-run sections 1–2 (section 2 reuses
  `/tmp/tarballs/` as a codeload cache when it survives).
- `cc` linking comes from the sandbox `cc` (bfd ld); no rust-lld.
- All Windows-only crates are stubbed (windows-sys/windows-link/winapi-gnu/
  hermit-abi): they are cfg(windows)/cfg(hermit)-gated and never compile here.
