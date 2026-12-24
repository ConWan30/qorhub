#!/usr/bin/env python3
"""Size gate for the RV64IM projection (T-0259 / T-0263 recipe).

Builds `qor-verify-rv64im` for `riscv64imac-unknown-none-elf` under the
`rv64im` cargo profile (opt-level=z, lto=fat, codegen-units=1, panic=abort,
strip=symbols; `RUSTFLAGS=-C target-feature=-c,-a -C link-arg=--gc-sections`),
then links a minimal no_std boot binary that references every exported
`qor_rv64im_*` entrypoint and asserts the stripped ELF's
`.text + .rodata <= 40,960` bytes.

ISA caveat (documented per T-0263): the precompiled `core` for
`riscv64imac-unknown-none-elf` is built for rv64imac; `-C target-feature=-c,-a`
stops rustc/lld from *emitting* A/C instructions in our crates but cannot
strip them from libcore. A true rv64im core would need `-Zbuild-std`; the
measured section sizes are nonetheless the honest upper bound for the
compressed-instruction build.

Exit 0 = PASS, 1 = FAIL.
"""

import os
import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

TARGET = "riscv64imac-unknown-none-elf"
PROFILE = "rv64im"
BUDGET = 40960
RUSTFLAGS = "-C target-feature=-c,-a -C link-arg=--gc-sections"

ROOT = Path(__file__).resolve().parent.parent
LIB_RS = ROOT / "crates" / "qor-verify-rv64im" / "src" / "lib.rs"

FN_RE = re.compile(
    r"pub unsafe extern \"C\" fn (qor_rv64im_\w+)\((.*?)\)\s*->\s*([^\s{]+)",
    re.S,
)
ARG_RE = re.compile(r"(\w+)\s*:\s*([^,]+)")

DUMMY = {
    "*const u8": "s",
    "*mut u8": "s",
    "usize": "0",
    "u16": "1",
    "u64": "0",
    "i32": "0",
    "*const QorBytes": "core::ptr::null()",
}

BOOT_TMPL = """\
#![no_std]
#![no_main]
use core::panic::PanicInfo;

#[panic_handler]
fn ph(_: &PanicInfo) -> ! {{ loop {{}} }}

#[no_mangle]
static mut SCRATCH: [u8; 16384] = [0u8; 16384];

#[no_mangle]
pub extern "C" fn _start() -> ! {{
    unsafe {{
        let s = core::ptr::addr_of_mut!(SCRATCH).cast::<u8>();
        let mut acc: i64 = 0;
{calls}
        core::hint::black_box(acc);
        loop {{}}
    }}
}}
"""


def run(cmd, env_extra=None, **kw):
    env = dict(os.environ)
    if env_extra:
        env.update(env_extra)
    return subprocess.run(cmd, capture_output=True, text=True, env=env, **kw)


def main() -> int:
    src = LIB_RS.read_text(encoding="utf-8")
    calls = []
    for name, params, _ret in FN_RE.findall(src):
        args = []
        for m in ARG_RE.finditer(params):
            ty = m.group(2).strip()
            if ty not in DUMMY:
                sys.exit(f"check_rv64im_size: unmapped arg type {ty!r} in {name}")
            args.append(DUMMY[ty])
        calls.append(
            f'        acc += qor_verify_rv64im::{name}({", ".join(args)}) as i64;'
        )
    if not calls:
        sys.exit("check_rv64im_size: no qor_rv64im_* exports found")

    # 1. Build the rlib for the target under the rv64im profile.
    r = run(
        [
            "cargo", "build", "-p", "qor-verify-rv64im",
            "--profile", PROFILE, "--target", TARGET,
        ],
        env_extra={"RUSTFLAGS": RUSTFLAGS},
        cwd=ROOT,
    )
    if r.returncode != 0:
        sys.stdout.write(r.stdout)
        sys.stderr.write(r.stderr)
        sys.exit("check_rv64im_size: cargo build failed")

    prof_dir = ROOT / "target" / TARGET / PROFILE
    rlib = prof_dir / "libqor_verify_rv64im.rlib"
    if not rlib.exists():
        sys.exit(f"check_rv64im_size: missing {rlib}")

    # 2. Collect dependency artifacts (rlibs for the target; host proc-macro
    #    .so files live under target/<profile>/build for cross builds).
    tmp = Path(tempfile.mkdtemp(prefix="rv64im-size-"))
    libdir = tmp / "libdir"
    libdir.mkdir()
    dep_roots = [prof_dir, ROOT / "target" / PROFILE]
    for dep_root in dep_roots:
        if not dep_root.is_dir():
            continue
        for art in dep_root.rglob("*"):
            if art.suffix in {".rlib", ".so"} and "qor_verify_rv64im" not in art.name:
                dst = libdir / art.name
                if not dst.exists():
                    os.link(art, dst)

    boot = tmp / "boot.rs"
    boot.write_text(BOOT_TMPL.format(calls="\n".join(calls)), encoding="utf-8")

    # 3. Link the measurement ELF (same flags as the spike's winning run).
    elf = tmp / "boot.elf"
    r = run(
        [
            "rustc", "--edition", "2021", "-O", "--crate-type", "bin",
            "--target", TARGET,
            "-C", "opt-level=z", "-C", "lto=fat", "-C", "codegen-units=1",
            "-C", "panic=abort", "-C", "strip=symbols",
            "-C", "target-feature=-c,-a", "-C", "link-arg=--gc-sections",
            str(boot), "-o", str(elf),
            "--extern", f"qor_verify_rv64im={rlib}",
            "-L", str(libdir),
        ]
    )
    if r.returncode != 0:
        sys.stderr.write(r.stderr)
        sys.exit("check_rv64im_size: rustc link failed")

    # 4. Sum .text + .rodata via `size -A`.
    size_bin = shutil.which("size") or shutil.which("llvm-size")
    if not size_bin:
        sys.exit("check_rv64im_size: `size`/`llvm-size` not found")
    r = run([size_bin, "-A", str(elf)])
    if r.returncode != 0:
        sys.stderr.write(r.stderr)
        sys.exit("check_rv64im_size: size failed")

    text = rodata = 0
    for line in r.stdout.splitlines():
        m = re.match(r"^\.(\S+)\s+(\d+)", line.strip())
        if not m:
            continue
        sec, n = m.group(1), int(m.group(2))
        if sec == "text":
            text = n
        elif sec.startswith("rodata"):
            rodata += n
    total = text + rodata
    status = "PASS" if total <= BUDGET else "FAIL"
    print(f"{status}: .text={text} .rodata={rodata} total={total} budget={BUDGET}")
    print(f"target={TARGET} profile={PROFILE} exports={len(calls)}")
    print("note: precompiled libcore is rv64imac; -C target-feature=-c,-a strips")
    print("A/C from our crates only (see docstring).")
    shutil.rmtree(tmp, ignore_errors=True)
    return 0 if status == "PASS" else 1


if __name__ == "__main__":
    sys.exit(main())
