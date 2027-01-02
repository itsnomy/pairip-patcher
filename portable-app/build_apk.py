#!/usr/bin/env python3
# PairIP Patcher — on-device PairIP/IdentityCrisis workflow and portable builder
# Copyright (C) 2026-2027 itsnomy and PairIP Patcher contributors
# SPDX-License-Identifier: AGPL-3.0-or-later
#
# This file is part of PairIP Patcher. It is licensed under the GNU AGPL v3
# or later; see LICENSE and NOTICE. AGPL Section 7 terms for bundled Reseam
# and Identity Crisis material apply to that upstream material and are
# reproduced in NOTICE and THIRD_PARTY_NOTICES.md.

"""build_apk.py — rebuild PairIPPatcher-portable.apk from the local Termux tree.

Stages a trimmed relocated CPython runtime (without ssl/crypto), the patcher
scripts, reseam + bundle + libtagfree, pdelta and zipalign into assets/payload.zip,
compiles MainActivity against android.* stubs, dexes with d8, links the manifest
with aapt2, appends classes.dex + payload.zip, aligns with zipalign and signs
with the pure-Python v2/v3 signer.
"""

import hashlib
import os
import posixpath
import shutil
import struct
import subprocess
import sys
import zipfile
from pathlib import Path

APP = Path(__file__).resolve().parent
ROOT = APP.parent
PREFIX = Path(os.environ.get("PREFIX", "/data/user/0/ai.antigem/files/usr"))
JAVA_HOME = Path(os.environ.get("JAVA_HOME", str(PREFIX / "lib" / "jvm" / "java-21-openjdk")))
if not (JAVA_HOME / "bin" / "javac").exists():
    for cand in sorted((PREFIX / "lib" / "jvm").glob("java-21*")):
        JAVA_HOME = cand
        break
D8_JAR = Path(os.environ.get("D8_JAR", str(PREFIX / "share" / "java" / "d8.jar")))
AAPT2 = shutil.which("aapt2") or str(PREFIX / "bin" / "aapt2")
ZIPALIGN = shutil.which("zipalign") or str(PREFIX / "bin" / "zipalign")
FRAMEWORK = "/system/framework/framework-res.apk"
RESEAM_SRC = Path(os.environ.get(
    "RESEAM_SRC",
    "/data/user/0/ai.antigem/files/home/bin/reseam-1.8.2-termux-arm64-v8a",
))
PYTHON_SRC = PREFIX / "bin" / "python3.14"
NC = PREFIX / "lib" / "python3.14"
META = APP / "build" / "payload-meta.txt"

SKIP_STDLIB_DIRS = {
    "site-packages", "__pycache__", "test", "tests", "idlelib", "tkinter",
    "turtledemo", "ensurepip", "pydoc_data", "venv", "lib2to3", "unittest",
}
PRUNE_DYNLOAD_PREFIXES = (
    "_test", "xx", "_ctypes_test", "_curses", "_sqlite3", "_dbm", "_gdbm",
    "_ssl", "_hashlib", "_asyncio", "_multiprocessing", "_posixshmem",
    "_interpreter", "_interp", "_remote_debugging",
)
PRUNE_DYNLOAD_NAMES = {
    "readline", "_decimal", "_codecs_cn", "_codecs_hk", "_codecs_iso2022",
    "_codecs_jp", "_codecs_kr", "_codecs_tw", "_multibytecodec", "pyexpat",
    "_elementtree", "_lsprof", "syslog", "termios", "resource", "_zoneinfo",
    "_csv", "_xxtestfuzz",
}
LIBS = [
    "libpython3.14.so", "libandroid-support.so", "libz.so.1", "libc++_shared.so",
    "libbz2.so.1.0", "liblzma.so.5", "libffi.so", "libzstd.so.1",
    "libandroid-shmem.so",
]
SCRIPTS = [
    "pairipk_ui.py", "apk_merge.py", "arsc_merge.py", "apksign.py", "gdiff.py",
    "apks2apk.py", "axml_edit.py", "dex_patch.py", "integrity_scan.py",
]
LEGAL_FILES = ["LICENSE", "NOTICE", "THIRD_PARTY_NOTICES.md"]
RESEAM_RUNTIME_SHA256 = "50a979db146a3f0fe09c5c7da133c63d0d7df55e9833ea54582e7b655c17fa94"


def extract_runtime_jar(binary, out):
    """Extract the patch runtime.jar embedded in the reseam binary.

    The desktop host embeds it with include_bytes! and extracts it at runtime
    to $TMPDIR/reseam/<version>/<sha256>/runtime.jar. We locate the embedded
    ZIP by its EOCD/central-directory geometry and verify its exact SHA-256.
    """
    data = binary.read_bytes()
    pos = 0
    while True:
        i = data.find(b"PK\x05\x06", pos)
        if i < 0:
            break
        pos = i + 4
        if i + 22 > len(data):
            continue
        cd_size, cd_off = struct.unpack_from("<II", data, i + 12)
        comment_len = struct.unpack_from("<H", data, i + 20)[0]
        if i - cd_size < 0 or i + 22 + comment_len > len(data):
            continue
        cd_pos = i - cd_size
        if data[cd_pos:cd_pos + 4] != b"PK\x01\x02":
            continue
        start = cd_pos - cd_off
        if start < 0 or data[start:start + 4] != b"PK\x03\x04":
            continue
        cand = data[start:i + 22 + comment_len]
        if hashlib.sha256(cand).hexdigest() == RESEAM_RUNTIME_SHA256:
            out.write_bytes(cand)
            return len(cand)
    raise SystemExit(f"embedded reseam runtime.jar ({RESEAM_RUNTIME_SHA256[:16]}…) not found in {binary}")


def _elf_dyn_info(data):
    """Return (needed_list, runpath_string, runpath_file_offset, runpath_max_len) for ELF64."""
    if data[:4] != b"\x7fELF" or data[4] != 2 or data[5] not in (1, 2):
        return None
    e = "<" if data[5] == 1 else ">"
    phoff = struct.unpack_from(e + "Q", data, 0x20)[0]
    phentsize = struct.unpack_from(e + "H", data, 0x36)[0]
    phnum = struct.unpack_from(e + "H", data, 0x38)[0]
    loads = []
    dyn = None
    for i in range(phnum):
        off = phoff + i * phentsize
        p_type, _ = struct.unpack_from(e + "II", data, off)
        p_offset, p_vaddr, _paddr, p_filesz, p_memsz = struct.unpack_from(e + "QQQQQ", data, off + 8)
        if p_type == 1:
            loads.append((p_vaddr, p_offset, p_memsz))
        elif p_type == 2:
            dyn = (p_offset, p_filesz)
    if dyn is None:
        return None
    tags = []
    d_off, d_size = dyn
    for i in range(d_size // 16):
        tag, val = struct.unpack_from(e + "qQ", data, d_off + i * 16)
        if tag == 0:
            break
        tags.append((tag, val))
    strtab_vaddr = next((val for tag, val in tags if tag == 5), None)
    if strtab_vaddr is None:
        return None
    dynstr_off = None
    for va, fo, ms in loads:
        if va <= strtab_vaddr < va + ms:
            dynstr_off = fo + (strtab_vaddr - va)
            break
    if dynstr_off is None:
        return None

    def cstr(off):
        end = data.index(b"\x00", off)
        return data[off:end].decode("utf-8", "replace")

    needed = [cstr(dynstr_off + val) for tag, val in tags if tag == 1]
    run_off = run_len = None
    for tag, val in tags:
        if tag in (15, 29):  # DT_RPATH / DT_RUNPATH
            off = dynstr_off + val
            run_off = off
            run_len = len(cstr(off))
            break
    return needed, run_off, run_len


def _rel_origin(target_dir, from_dir):
    rel = posixpath.relpath(target_dir or ".", from_dir or ".")
    if rel == ".":
        return "$ORIGIN"
    return "$ORIGIN/" + rel


def patch_elf_runpaths(stage):
    """Rewrite bundled ELF DT_RUNPATH strings to $ORIGIN-relative paths.

    Termux binaries carry absolute /data/data/... RUNPATHs that do not exist on
    a fresh device; this makes every bundled library resolve solely from the
    extracted runtime, independent of LD_LIBRARY_PATH.
    """
    files = [p for p in sorted(stage.rglob("*")) if p.is_file()]
    by_name = {}
    for p in files:
        by_name.setdefault(p.name, []).append(p.relative_to(stage).as_posix())
    all_dirs = sorted({str(Path(rel).parent).replace("\\", "/") for rel in
                       [p.relative_to(stage).as_posix() for p in files]})
    all_dirs = [d for d in all_dirs if d != "."] + ["."]
    patched = 0
    for p in files:
        if p.read_bytes()[:4] != b"\x7fELF":
            continue
        data = bytearray(p.read_bytes())
        info = _elf_dyn_info(bytes(data))
        if info is None:
            continue
        needed, run_off, run_len = info
        rel_path = p.relative_to(stage).as_posix()
        rel_dir = posixpath.dirname(rel_path) or "."
        local_dirs = []
        missing = []
        for n in needed:
            cands = by_name.get(n)
            if not cands:
                if n.startswith(("lib",)) and not n.startswith(("libc.so", "libm.so", "libdl.so",
                                                                "liblog.so", "libandroid.so", "libstdc++.so")):
                    missing.append(n)
                continue
            pick = rel_dir if rel_dir in cands else sorted(
                cands, key=lambda c: (len(posixpath.relpath(c, rel_dir)), c))[0]
            d = posixpath.dirname(pick) or "."
            if d not in local_dirs:
                local_dirs.append(d)
        if missing:
            raise SystemExit(f"unbundled dependency for {rel_path}: {missing}")
        if not local_dirs and run_off is None:
            continue
        ordered = []
        for d in [rel_dir] + local_dirs + all_dirs:
            e = _rel_origin(d, rel_dir)
            if e not in ordered:
                ordered.append(e)
        # Always include every direct dependency directory; fill the rest up to the original string budget.
        required = [e for e in (_rel_origin(d, rel_dir) for d in local_dirs) if e]
        chosen = [e for e in ordered if e in required]
        for e in ordered:
            if e not in chosen:
                cand = chosen + [e]
                if len(":".join(cand)) <= run_len:
                    chosen = cand
        rp = ":".join(chosen)
        if len(rp) > run_len:
            # Shrink to only local dirs if extra own-dir addition overflowed
            chosen = required
            rp = ":".join(chosen)
        if len(rp) > run_len:
            raise SystemExit(f"RUNPATH for {rel_path} needs {len(rp)} bytes, only {run_len} available: {rp}")
        if run_off is None:
            raise SystemExit(f"{rel_path} has no DT_RUNPATH slot for {rp}")
        raw = rp.encode()
        data[run_off:run_off + run_len] = raw + b"\x00" * (run_len - len(raw))
        p.write_bytes(bytes(data))
        patched += 1
    print(f"patched RUNPATH on {patched} ELF files")


def run(cmd, **kw):
    print("+", " ".join(str(c) for c in cmd[:6]), "..." if len(cmd) > 6 else "", flush=True)
    subprocess.run([str(c) for c in cmd], check=True, **kw)


def stage_payload(stage):
    if stage.exists():
        shutil.rmtree(stage)
    py = stage / "py"
    (py / "bin").mkdir(parents=True)
    (py / "lib").mkdir(parents=True)
    (stage / "lib").mkdir(parents=True)
    (stage / "bin").mkdir(parents=True)
    app = stage / "app"
    app.mkdir(parents=True)

    for name in SCRIPTS:
        shutil.copy2(ROOT / name, app / name)
    for name in LEGAL_FILES:
        legal_src = ROOT / name
        if legal_src.is_file():
            shutil.copy2(legal_src, app / name)
    legal_dir = app / "legal"
    legal_dir.mkdir(exist_ok=True)
    runtime_licenses = [
        (PREFIX / "lib/python3.14/LICENSE.txt", "python-LICENSE.txt"),
        (PREFIX / "share/doc/libandroid-spawn/LICENSE", "libandroid-spawn-LICENSE"),
        (PREFIX / "share/doc/libandroid-support/LICENSE.txt", "libandroid-support-LICENSE"),
    ]
    for src, dst_name in runtime_licenses:
        if src.is_file():
            shutil.copy2(src, legal_dir / dst_name)
    shutil.copytree(ROOT / "reseam-files", app / "reseam-files")
    shutil.copy2(ROOT / "libtagfree.so", app / "libtagfree.so")
    jar_size = extract_runtime_jar(Path(RESEAM_SRC), app / "reseam-runtime.jar")
    print(f"reseam runtime.jar: {jar_size} bytes sha256={RESEAM_RUNTIME_SHA256[:16]}…")
    if (ROOT / "pdelta").exists():
        shutil.copy2(ROOT / "pdelta", stage / "bin" / "pdelta")
    else:
        subprocess.run(["cc", "-O2", "-o", str(stage / "bin" / "pdelta"),
                        str(ROOT / "pdelta.c")], check=True)
    shutil.copy2(RESEAM_SRC, stage / "bin" / "reseam")
    shutil.copy2(ZIPALIGN, stage / "bin" / "zipalign")
    shutil.copy2(PYTHON_SRC, py / "bin" / "python3.14")
    for lib in LIBS:
        shutil.copy2(PREFIX / "lib" / lib, py / "lib" if lib.startswith("libpython") or "android-support" in lib else stage / "lib")

    # Rebuild libandroid-spawn from the vendored Termux source so it has 16 KB
    # page alignment (the packaged .so is 4 KB aligned and fails on 16 KB devices).
    spawn_src = APP / "libandroid-spawn" / "posix_spawn.cpp"
    cxx = shutil.which("c++") or str(PREFIX / "bin" / "c++")
    run([cxx, "-O2", "-fPIC", "-shared", "-I", APP / "libandroid-spawn",
         spawn_src, "-o", stage / "lib" / "libandroid-spawn.so"])

    # Trimmed JRE for reseam's embedded JNI runtime (bundle patches run on a JVM).
    # jdk.crypto.ec supplies SunEC: apksig's KeyFactory needs it to verify APKs signed
    # with EC/EdDSA keys (java.base alone throws "EC KeyFactory not available").
    jre = stage / "jre"
    jlink = JAVA_HOME / "bin" / "jlink"
    if not jlink.exists():
        raise SystemExit(f"jlink not found at {jlink}; set JAVA_HOME to a full JDK")
    run([jlink, "--add-modules", "java.base,jdk.crypto.ec", "--strip-debug", "--no-header-files",
         "--no-man-pages", "--compress=zip-6", "--output", jre])

    dst = py / "lib" / "python3.14"
    dst.mkdir(parents=True)
    for cur, dirs, files in os.walk(NC):
        rel = Path(cur).relative_to(NC)
        dirs[:] = sorted(
            d for d in dirs
            if d not in SKIP_STDLIB_DIRS and not d.startswith(("test", "__pycache__", "config-"))
        )
        out = dst / rel
        out.mkdir(parents=True, exist_ok=True)
        for fn in sorted(files):
            if fn.endswith((".pyc", ".pyo")):
                continue
            if (rel == Path(".") or str(rel).startswith("lib-dynload")
                    or str(rel).startswith("encodings")
                    or fn.endswith((".py", ".so", ".txt", ".dat", ".json", ".cfg"))):
                shutil.copy2(Path(cur) / fn, out / fn)

    dyn = dst / "lib-dynload"
    for f in sorted(dyn.iterdir()):
        base = f.name.split(".")[0]
        if base.startswith(PRUNE_DYNLOAD_PREFIXES) or base in PRUNE_DYNLOAD_NAMES:
            f.unlink()

    exec_files = list((stage / "bin").iterdir()) + list((jre / "bin").iterdir())
    exec_files += [py / "bin" / "python3.14", app / "libtagfree.so"]
    if (jre / "lib" / "jspawnhelper").exists():
        exec_files.append(jre / "lib" / "jspawnhelper")
    patch_elf_runpaths(stage)
    for p in exec_files:
        p.chmod(0o700)
    for f in stage.rglob("*.so"):
        f.chmod(0o700)


def make_payload_zip(stage, out):
    if out.exists():
        out.unlink()
    n = total = 0
    with zipfile.ZipFile(out, "w", zipfile.ZIP_DEFLATED, compresslevel=9) as z:
        for cur, dirs, files in os.walk(stage):
            dirs.sort()
            for fn in sorted(files):
                p = Path(cur) / fn
                rel = p.relative_to(stage).as_posix()
                zi = zipfile.ZipInfo(rel, date_time=(2026, 1, 1, 0, 0, 0))
                zi.compress_type = zipfile.ZIP_DEFLATED
                zi.external_attr = 0o700 << 16
                data = p.read_bytes()
                z.writestr(zi, data)
                n += 1
                total += len(data)
    print(f"payload.zip: {out.stat().st_size} bytes compressed, {total} raw, {n} files")
    return out.stat().st_size


# payload-content hash marker checked by MainActivity: change PAYLOAD_VERSION in
# MainActivity when the payload changes or the app will keep the old extraction.
def payload_version():
    import hashlib
    h = hashlib.sha256()
    for name in SCRIPTS + LEGAL_FILES + [
        "libtagfree.so",
        "reseam-files/identity-crisis-patched.reseam",
        "reseam-runtime.jar",
    ]:
        p = ROOT / name
        h.update(name.encode())
        h.update(p.read_bytes())
    meta = ROOT / "portable-app" / "payload-version.txt"
    if meta.exists():
        return meta.read_text().strip()
    return "1"


def main():
    build = APP / "build"
    stage = build / "stage"
    build.mkdir(exist_ok=True)
    import gen_icon
    gen_icon.generate(APP / "res")
    stage_payload(stage)
    payload_zip = build / "payload.zip"
    make_payload_zip(stage, payload_zip)

    stubs_out = build / "stubs"
    classes = build / "classes"
    dex = build / "dex"
    for d in (stubs_out, classes, dex):
        if d.exists():
            shutil.rmtree(d)
        d.mkdir(parents=True)
    stub_srcs = sorted(str(p) for p in (APP / "stubs").rglob("*.java"))
    run([JAVA_HOME / "bin" / "javac", "--release", "8", "-d", stubs_out] + stub_srcs)
    run([JAVA_HOME / "bin" / "javac", "--release", "8", "-cp", stubs_out, "-d", classes,
         APP / "src" / "com" / "pairipk" / "portable" / "MainActivity.java"])
    app_classes = sorted(str(p) for p in classes.rglob("*.class"))
    run([JAVA_HOME / "bin" / "java", "-cp", D8_JAR, "com.android.tools.r8.D8",
         "--release", "--min-api", "24", "--lib", stubs_out, "--output", dex] + app_classes)

    res_dir = APP / "res"
    res_zip = None
    if res_dir.is_dir() and any(res_dir.rglob("*")):
        res_zip = build / "res.zip"
        run([AAPT2, "compile", "--dir", res_dir, "-o", res_zip])

    base = build / "base.apk"
    link_cmd = [AAPT2, "link", "-o", base, "-I", FRAMEWORK, "--manifest", APP / "AndroidManifest.xml"]
    if res_zip is not None:
        link_cmd.append(res_zip)
    run(link_cmd)
    raw = build / "app-unsigned-raw.apk"
    shutil.copyfile(base, raw)
    with zipfile.ZipFile(raw, "a", zipfile.ZIP_DEFLATED) as z:
        z.write(dex / "classes.dex", "classes.dex")
        zi = zipfile.ZipInfo("assets/payload.zip", date_time=(2026, 1, 1, 0, 0, 0))
        zi.compress_type = zipfile.ZIP_STORED
        zi.external_attr = 0o644 << 16
        z.writestr(zi, payload_zip.read_bytes())

    aligned = build / "app-unsigned-aligned.apk"
    run([ZIPALIGN, "-f", "-P", "16", "4", raw, aligned])
    apk = APP / "PairIPPatcher-portable.apk"
    sys.path.insert(0, str(ROOT))
    from apksign import sign_apk_file, verify_apk
    sign_apk_file(aligned, apk, ROOT / "reseam-files" / "patched.pk8",
                  ROOT / "reseam-files" / "patched.der", min_sdk=24)
    res = verify_apk(apk)
    print(f"built {apk} size={apk.stat().st_size} schemes={res['schemes']} cert={res['cert_sha256']}")


if __name__ == "__main__":
    main()
