#!/usr/bin/env python3
# PairIP Patcher — on-device PairIP/IdentityCrisis workflow and portable builder
# Copyright (C) 2026-2027 itsnomy and PairIP Patcher contributors
# SPDX-License-Identifier: AGPL-3.0-or-later
#
# This file is part of PairIP Patcher. It is licensed under the GNU AGPL v3
# or later; see LICENSE and NOTICE. AGPL Section 7 terms for bundled Reseam
# and Identity Crisis material apply to that upstream material and are
# reproduced in NOTICE and THIRD_PARTY_NOTICES.md.

"""
pairipk_ui.py — local web UI for the Easy Urdu PairIP pipeline.

Flow:
  1. select an original .apks / .apk
  2. pipeline extracts it, runs reseam (pairipVmIntegrity + IdentityCrisis), stages base.apk for MT Manager
  3. edit DEX in MT, attach the modified base.apk
  4. pipeline rebuilds assets/IdentityCrisis delta from the modified base, signs all
     components with one key, verifies every runtime delta reconstructs the pristine
     original byte-for-byte, packs the final .apks

Runs entirely on-device (Python 3 stdlib + already-installed java/apksigner/zipalign/reseam).
"""

import base64
import hashlib
import html
import json
import os
import re
import shutil
import struct
import subprocess
import sys
import threading
import time
import traceback
import urllib.parse
import uuid
import zipfile
import zlib
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

ROOT = Path(__file__).resolve().parent
PORTABLE = os.environ.get("PAIRIPK_PORTABLE", "0") == "1"
PREFIX = Path(os.environ.get("PAIRIPK_PREFIX") or os.environ.get("PREFIX", "/data/user/0/ai.antigem/files/usr"))
TMP = Path(os.environ.get("TMPDIR", str(PREFIX / "tmp")))
if not TMP.exists():
    try:
        TMP.mkdir(parents=True, exist_ok=True)
    except OSError:
        pass
if not TMP.exists():
    TMP = Path("/data/user/0/ai.antigem/files/usr/tmp")
if PORTABLE:
    # Keep one canonical path view: on devices where /data/user/0 is a symlink to
    # /data/data (or the reverse), mixed spellings break some JVM/linker paths.
    try:
        TMP = TMP.resolve()
    except OSError:
        pass

JOBS_DIR = TMP / "pairipk-jobs"
SHARED_ROOT = Path(os.environ.get("PAIRIPK_SHARED_ROOT", "/sdcard/pairipk-test"))
SHARED_WORK = Path(os.environ.get("PAIRIPK_WORK", str(SHARED_ROOT / "work")))
SHARED_OUT = Path(os.environ.get("PAIRIPK_OUT", str(SHARED_ROOT / "easyurdu")))

BUNDLE = ROOT / "reseam-files" / "identity-crisis-patched.reseam"
TRUST_FILE = ROOT / "reseam-files" / "bundle-signing.pub"
SIGN_KEY = ROOT / "reseam-files" / "patched.pk8"
SIGN_CERT = ROOT / "reseam-files" / "patched.der"
# Imported signing keys live outside the extracted runtime so they survive
# portable-app payload updates. Only custom.pk8 + custom.der are active.
KEYS_DIR = Path(os.environ.get("PAIRIPK_KEYS_DIR") or str(SHARED_ROOT / "keys"))
CUSTOM_SIGN_KEY = KEYS_DIR / "custom.pk8"
CUSTOM_SIGN_CERT = KEYS_DIR / "custom.der"
LEGAL_DOCS = {
    "license": ROOT / "LICENSE",
    "notice": ROOT / "NOTICE",
    "third-party": ROOT / "THIRD_PARTY_NOTICES.md",
}
TAGFREE_SO = ROOT / "libtagfree.so"
TAGFREE_C = ROOT / "tagfree.c"
DELTA_TOOL = ROOT / "deltatool"
DELTA_LIB = ROOT / "delta-lib"
# reseam extracts its embedded patch runtime jar to
# $TMPDIR/reseam/<engine-version>/<sha256(runtime.jar)>/runtime.jar. Pre-stage it
# ourselves so reseam never depends on tempfile rename/hardlink behavior.
RESEAM_RUNTIME_JAR = ROOT / "reseam-runtime.jar"
RESEAM_RUNTIME_SHA256 = "50a979db146a3f0fe09c5c7da133c63d0d7df55e9833ea54582e7b655c17fa94"
RESEAM_CACHE_VERSION = "1.8.2"

PAIRIP_PATCH = "top.madkarma.patches.universal.pairip.pairipVmIntegrity"
# Fallback patch set for apps whose Pairip VM key is Play-managed: pairipVmIntegrity
# ("Keep the Pairip VM") refuses those outright, so strip Pairip instead.
PATCH_REMOVE_PAIRIP = "top.madkarma.patches.universal.pairip.removePairip"
PATCH_IDENTITY_CRISIS = "top.madkarma.patches.universal.signature.identityCrisis"
PATCH_SPOOF_APK_ACCESS = "top.madkarma.patches.universal.signature.spoofApkFileAccess"
# Presence of this dex method is exactly the condition that makes pairipVmIntegrity
# throw "the VM is encrypted with a key only Google Play imports".
PLAY_VM_KEY_METHOD = b"isEncryptionKeyPresent"
ANSI_RE = re.compile(r"\x1b\[[0-9;]*[A-Za-z]")

DEFAULT_JAVA_HOME = "/data/user/0/ai.antigem/files/usr/lib/jvm/java-21-openjdk"

jobs = {}
jobs_lock = threading.Lock()
server_url = ""


def find_bin(name, *fallbacks):
    p = shutil.which(name)
    if p:
        return p
    for fb in fallbacks:
        if Path(fb).exists():
            return fb
    return name


RESEAM = os.environ.get("RESEAM_BIN") or find_bin(
    "reseam",
    "/data/user/0/ai.antigem/files/home/bin/reseam",
    str(ROOT / "bin" / "reseam"),
    str(ROOT.parent / "bin" / "reseam"),
    str(PREFIX / "bin" / "reseam"),
)
APKSIGNER = find_bin("apksigner", str(PREFIX / "bin" / "apksigner"))
ZIPALIGN = find_bin("zipalign", str(PREFIX / "bin" / "zipalign"), str(ROOT / "bin" / "zipalign"), str(ROOT.parent / "bin" / "zipalign"))
JAVA = find_bin("java", str(PREFIX / "bin" / "java"))
JAVAC = find_bin("javac", str(PREFIX / "bin" / "javac"))
CC = find_bin("cc", str(PREFIX / "bin" / "cc"))
JAVA_HOME = os.environ.get("JAVA_HOME", DEFAULT_JAVA_HOME)
if PORTABLE:
    for bundled_jre in (ROOT.parent / "jre", PREFIX / "jre"):
        if (bundled_jre / "bin" / "java").exists():
            JAVA_HOME = str(bundled_jre)
            break
if not Path(JAVA_HOME, "bin", "java").exists():
    for cand in sorted((PREFIX / "lib" / "jvm").glob("java-21*")):
        JAVA_HOME = str(cand)
        break
if PORTABLE and Path(JAVA_HOME).exists():
    try:
        JAVA_HOME = str(Path(JAVA_HOME).resolve())
    except OSError:
        pass


def strip_ansi(s):
    return ANSI_RE.sub("", s)


def md5_file(path, limit=None):
    h = hashlib.md5()
    with open(path, "rb") as f:
        while True:
            b = f.read(1024 * 1024)
            if not b:
                break
            h.update(b)
    return h.hexdigest()


def fmt_size(n):
    if n >= 1024 * 1024:
        return f"{n / (1024 * 1024):.1f} MB"
    if n >= 1024:
        return f"{n / 1024:.1f} KB"
    return f"{n} B"


def job_log(job, line):
    line = strip_ansi(str(line)).rstrip("\r\n")
    if not line:
        return
    with jobs_lock:
        job["log"].append(line)
        if len(job["log"]) > 600:
            job["log"] = job["log"][-400:]


def job_set(job, stage=None, message=None, **kw):
    with jobs_lock:
        if stage is not None:
            job["stage"] = stage
        if message is not None:
            job["message"] = message
        for k, v in kw.items():
            job[k] = v


def job_snapshot(job):
    with jobs_lock:
        snap = dict(job)
        snap["log"] = list(job["log"])
    return snap


def run_cmd(cmd, log=None, env=None, timeout=None, cwd=None):
    if log is not None:
        log("$ " + " ".join(str(c) for c in cmd))
    proc = subprocess.run(
        [str(c) for c in cmd],
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=True,
        encoding="utf-8",
        errors="replace",
        env=env,
        timeout=timeout,
        cwd=str(cwd) if cwd else None,
    )
    out = strip_ansi(proc.stdout or "")
    if log is not None:
        for line in out.splitlines():
            log(line)
    return proc.returncode, out


def _key_cert_sha256(key_path, cert_path):
    try:
        import apksign
        return apksign.load_key(key_path, cert_path).get("cert_sha256")
    except Exception:
        return None


def active_signing_key():
    """Return (key_path, cert_path, source, cert_sha256).

    A validated custom.pk8/custom.der pair in KEYS_DIR wins; otherwise the
    bundled default patched.pk8/patched.der is used.
    """
    if CUSTOM_SIGN_KEY.is_file() and CUSTOM_SIGN_CERT.is_file():
        sha = _key_cert_sha256(CUSTOM_SIGN_KEY, CUSTOM_SIGN_CERT)
        if sha:
            return CUSTOM_SIGN_KEY, CUSTOM_SIGN_CERT, "custom", sha
    sha = _key_cert_sha256(SIGN_KEY, SIGN_CERT)
    return SIGN_KEY, SIGN_CERT, "default", sha


def signing_key_info():
    key, cert, source, sha = active_signing_key()
    custom_present = CUSTOM_SIGN_KEY.is_file() and CUSTOM_SIGN_CERT.is_file()
    return {
        "source": source,
        "cert_sha256": sha,
        "key_path": str(key),
        "cert_path": str(cert),
        "custom_present": custom_present,
    }


def import_signing_key(key_bytes, cert_bytes):
    """Validate an EC P-256 PKCS#8 .pk8 + X.509 .der pair and activate it."""
    if not key_bytes or not cert_bytes:
        raise ValueError("both a .pk8 private key and a .der certificate are required")
    if len(key_bytes) > 64 * 1024 or len(cert_bytes) > 64 * 1024:
        raise ValueError("key/cert file too large")
    import apksign
    KEYS_DIR.mkdir(parents=True, exist_ok=True)
    token = uuid.uuid4().hex[:10]
    tmp_key = KEYS_DIR / f".import-{token}.pk8"
    tmp_cert = KEYS_DIR / f".import-{token}.der"
    try:
        tmp_key.write_bytes(key_bytes)
        tmp_cert.write_bytes(cert_bytes)
        try:
            info = apksign.load_key(tmp_key, tmp_cert)
        except Exception as e:
            raise ValueError(f"invalid EC P-256/RSA .pk8/.der pair: {e}")
        os.replace(tmp_key, CUSTOM_SIGN_KEY)
        os.replace(tmp_cert, CUSTOM_SIGN_CERT)
        return {"source": "custom", "cert_sha256": info["cert_sha256"]}
    finally:
        for p in (tmp_key, tmp_cert):
            try:
                p.unlink()
            except OSError:
                pass


def reset_signing_key():
    for p in (CUSTOM_SIGN_KEY, CUSTOM_SIGN_CERT):
        try:
            p.unlink()
        except FileNotFoundError:
            pass
    return signing_key_info()


def ensure_tools(log=None):
    """Compile shims / DeltaTool if missing or stale; return (ok, missing_list)."""
    active_key, active_cert, _source, _sha = active_signing_key()
    if PORTABLE:
        from gdiff import find_pdelta
        missing = []
        for name, p in [
            ("reseam", RESEAM),
            ("bundle", BUNDLE),
            ("bundle trust key", TRUST_FILE),
            ("signing key", active_key),
            ("signing cert", active_cert),
            ("zipalign", ZIPALIGN),
            ("pdelta", find_pdelta()),
            ("libtagfree.so", TAGFREE_SO),
            ("reseam runtime jar", RESEAM_RUNTIME_JAR),
            ("bundled JVM", Path(JAVA_HOME) / "lib" / "server" / "libjvm.so"),
        ]:
            if not Path(p).exists():
                missing.append(f"{name} ({p})")
        return (not missing), missing

    missing = []
    for name, p in [
        ("reseam", RESEAM),
        ("bundle", BUNDLE),
        ("bundle trust key", TRUST_FILE),
        ("signing key", active_key),
        ("signing cert", active_cert),
        ("apksigner", APKSIGNER),
        ("zipalign", ZIPALIGN),
        ("java", Path(JAVA_HOME) / "bin" / "java"),
        ("javac", JAVAC),
        ("DeltaTool.java", ROOT / "DeltaTool.java"),
        ("delta-lib", DELTA_LIB / "com" / "nothome" / "delta" / "Delta.class"),
    ]:
        if not Path(p).exists():
            missing.append(f"{name} ({p})")
    if missing:
        return False, missing

    env = os.environ.copy()
    env["JAVA_HOME"] = JAVA_HOME
    env["PATH"] = f"{PREFIX / 'bin'}:/data/user/0/ai.antigem/files/home/bin:" + env.get("PATH", "")

    if not TAGFREE_SO.exists() or (TAGFREE_C.exists() and TAGFREE_C.stat().st_mtime > TAGFREE_SO.stat().st_mtime):
        rc, out = run_cmd(
            [CC, "-shared", "-fPIC", "-O1", "-o", TAGFREE_SO, TAGFREE_C, "-ldl"],
            log=log,
            env=env,
        )
        if rc != 0:
            return False, [f"failed to compile libtagfree.so: {out[-300:]}"]

    tool_cls = DELTA_TOOL / "DeltaTool.class"
    src = ROOT / "DeltaTool.java"
    if not tool_cls.exists() or (src.exists() and src.stat().st_mtime > tool_cls.stat().st_mtime):
        DELTA_TOOL.mkdir(parents=True, exist_ok=True)
        rc, out = run_cmd(
            [JAVAC, "-cp", DELTA_LIB, "-d", DELTA_TOOL, src],
            log=log,
            env=env,
        )
        if rc != 0:
            return False, [f"failed to compile DeltaTool: {out[-300:]}"]
    return True, []


def java_delta_cmd():
    return [str(Path(JAVA_HOME) / "bin" / "java"), "-cp", f"{DELTA_TOOL}:{DELTA_LIB}"]


def main_env():
    env = os.environ.copy()
    env["JAVA_HOME"] = JAVA_HOME
    env["TMPDIR"] = str(TMP)
    env["LD_PRELOAD"] = str(TAGFREE_SO)
    if PORTABLE:
        # Termux's libjvm bakes a Termux tmpdir; override it for embedded JNI use.
        home = env.get("HOME") or str(TMP / ".." / "home")
        try:
            home = str(Path(home).resolve())
        except OSError:
            pass
        env["JAVA_TOOL_OPTIONS"] = f"-Djava.io.tmpdir={TMP} -Duser.home={home}"
        env["TAGFREE_LOG"] = str(TMP / "tagfree.log")
        extra = f"{ROOT / 'bin'}:{PREFIX / 'bin'}"
    else:
        extra = f"{ROOT / 'bin'}:{ROOT.parent / 'bin'}:{PREFIX / 'bin'}:/data/user/0/ai.antigem/files/home/bin"
    env["PATH"] = extra + ":" + env.get("PATH", "")
    return env


def tool_env():
    env = os.environ.copy()
    env["JAVA_HOME"] = JAVA_HOME
    env["TMPDIR"] = str(TMP)
    if PORTABLE:
        extra = f"{ROOT / 'bin'}:{PREFIX / 'bin'}"
    else:
        extra = f"{ROOT / 'bin'}:{ROOT.parent / 'bin'}:{PREFIX / 'bin'}:/data/user/0/ai.antigem/files/home/bin"
    env["PATH"] = extra + ":" + env.get("PATH", "")
    return env


def sha256_file(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        while True:
            b = f.read(1024 * 1024)
            if not b:
                break
            h.update(b)
    return h.hexdigest()


def stage_reseam_runtime(env, log=None):
    """Place reseam's runtime.jar in its cache path before launch.

    reseam's desktop host extracts its embedded patch runtime jar to
    $TMPDIR/reseam/<engine-version>/<sha256>/runtime.jar using tempfile +
    persist_noclobber (renameat2/hard_link). Some Android devices fail that
    path with ENOENT; a pre-staged, hash-verified cache file skips it entirely.
    """
    def note(msg):
        if log:
            log(msg)
    tmp = Path(env.get("TMPDIR") or str(TMP))
    cache_root = tmp / "reseam" / RESEAM_CACHE_VERSION
    hash_dir = cache_root / RESEAM_RUNTIME_SHA256
    target = hash_dir / "runtime.jar"
    src = RESEAM_RUNTIME_JAR
    if not src.is_file():
        note(f"reseam runtime pre-stage: bundled jar missing ({src})")
        return False
    try:
        for d in (tmp / "reseam", cache_root, hash_dir):
            if d.is_symlink() or (d.exists() and not d.is_dir()):
                d.unlink()
            d.mkdir(parents=True, exist_ok=True)
        ok = False
        if target.is_file() and not target.is_symlink() and target.stat().st_size == src.stat().st_size:
            try:
                ok = sha256_file(target) == RESEAM_RUNTIME_SHA256
            except OSError:
                ok = False
        if not ok:
            if target.is_symlink() or (target.exists() and not target.is_file()):
                target.unlink()
            part = hash_dir / f".runtime.jar.part.{os.getpid()}"
            h = hashlib.sha256()
            with open(src, "rb") as fi, open(part, "wb") as fo:
                while True:
                    b = fi.read(1024 * 1024)
                    if not b:
                        break
                    h.update(b)
                    fo.write(b)
                fo.flush()
                os.fsync(fo.fileno())
            os.chmod(part, 0o644)
            if h.hexdigest() != RESEAM_RUNTIME_SHA256:
                try:
                    part.unlink()
                except OSError:
                    pass
                note(f"reseam runtime pre-stage: bundled jar hash mismatch {h.hexdigest()[:16]}")
                return False
            os.replace(part, target)
        ok = (target.is_file() and target.stat().st_size == src.stat().st_size
              and sha256_file(target) == RESEAM_RUNTIME_SHA256)
        note(f"reseam runtime cache: {target} ({target.stat().st_size} B, verified={ok})")
        return ok
    except OSError as e:
        note(f"reseam runtime pre-stage failed: {e}")
        return False


def log_reseam_diagnostics(env, log):
    """Dump reseam environment and cache state after a failure."""
    def note(msg):
        log(msg)
    for key in ("JAVA_HOME", "JAVA_TOOL_OPTIONS", "TMPDIR", "HOME", "TAGFREE_LOG", "LD_PRELOAD"):
        note(f"RESEAMENV {key}={env.get(key, '(unset)')}")
    ldp = env.get("LD_LIBRARY_PATH", "")
    note(f"RESEAMENV LD_LIBRARY_PATH={ldp[:300]}")
    jvm = Path(env.get("JAVA_HOME") or JAVA_HOME) / "lib" / "server" / "libjvm.so"
    try:
        note(f"RESEAMDIAG libjvm: {jvm} exists={jvm.exists()} size={jvm.stat().st_size if jvm.exists() else 0}")
    except OSError as e:
        note(f"RESEAMDIAG libjvm stat failed: {e}")
    tmp = Path(env.get("TMPDIR") or str(TMP))
    root = tmp / "reseam"
    lines = 0
    if root.exists():
        for cur, dirs, files in os.walk(root):
            rel = Path(cur).relative_to(tmp)
            if len(rel.parts) > 5 or lines > 100:
                dirs[:] = []
                continue
            dirs.sort()
            try:
                note(f"RESEAMDIAG dir {rel} mode={oct(os.stat(cur).st_mode & 0o777)}")
            except OSError as e:
                note(f"RESEAMDIAG dir {rel} stat failed: {e}")
            lines += 1
            for fn in sorted(files):
                if lines > 100:
                    break
                p = Path(cur) / fn
                try:
                    note(f"RESEAMDIAG file {p.relative_to(tmp)} size={p.stat().st_size} mode={oct(p.stat().st_mode & 0o777)}")
                except OSError as e:
                    note(f"RESEAMDIAG file {p} stat failed: {e}")
                lines += 1
    else:
        note(f"RESEAMDIAG {root} missing")
    tlog = Path(env.get("TAGFREE_LOG") or (tmp / "tagfree.log"))
    try:
        if tlog.is_file():
            data = tlog.read_text(errors="replace")
            note("TAGFREE LOG:\n" + "\n".join(data.splitlines()[-12:]))
        else:
            note(f"TAGFREE LOG missing ({tlog})")
    except OSError as e:
        note(f"TAGFREE LOG read failed: {e}")


# ----------------------------------------------------------------------------
# zip / apk helpers
# ----------------------------------------------------------------------------

def classify_file(path):
    path = Path(path)
    if not zipfile.is_zipfile(path):
        raise ValueError("not a zip/apk/apks file")
    with zipfile.ZipFile(path) as z:
        names = z.namelist()
        name_set = set(names)
        if "AndroidManifest.xml" in name_set and "base.apk" not in name_set:
            return "apk"
        apk_entries = [n for n in names if n.lower().endswith(".apk")]
        if apk_entries:
            return "apks"
        if "AndroidManifest.xml" in name_set:
            return "apk"
    raise ValueError("zip contains neither an APK nor an .apks component set")


def pick_base_entry(names):
    apks = [n for n in names if n.lower().endswith(".apk")]
    if "base.apk" in apks:
        return "base.apk"
    for n in apks:
        base = Path(n).name.lower()
        if base in ("base-master.apk", "base.apk"):
            return n
    candidates = [n for n in apks if Path(n).name.lower().startswith("base")]
    if candidates:
        return sorted(candidates, key=lambda x: (len(x), x))[0]
    if len(apks) == 1:
        return apks[0]
    raise ValueError("cannot locate base component inside container")


def split_component_name(entry_name):
    base = Path(entry_name).name
    if base.lower().endswith(".apk"):
        base = base[:-4]
    for prefix in ("split_config.", "config."):
        if base.startswith(prefix):
            return base[len(prefix):]
    return base


def is_sig_name(name):
    if not name.startswith("META-INF/"):
        return False
    rest = name[len("META-INF/"):]
    if "/" in rest:
        return False
    up = rest.upper()
    return (
        up == "MANIFEST.MF"
        or up.startswith("SIG-")
        or up.endswith(".SF")
        or up.endswith(".RSA")
        or up.endswith(".DSA")
        or up.endswith(".EC")
    )


def is_ic_asset(name):
    return name == "assets/IdentityCrisis" or name.startswith("assets/IdentityCrisis.")


def zip_entry_map(z):
    """name -> ZipInfo (last occurrence wins)."""
    m = {}
    for info in z.infolist():
        m[info.filename] = info
    return m


def extract_container_components(container_path, dest_dir):
    """Extract every *.apk entry from an .apks container; return {entry_name: file_path}."""
    dest_dir = Path(dest_dir)
    dest_dir.mkdir(parents=True, exist_ok=True)
    out = {}
    with zipfile.ZipFile(container_path) as z:
        for info in z.infolist():
            if not info.filename.lower().endswith(".apk"):
                continue
            bn = Path(info.filename).name
            fpath = dest_dir / bn
            with z.open(info) as src, open(fpath, "wb") as dst:
                shutil.copyfileobj(src, dst, 1024 * 1024)
            out[info.filename] = fpath
    if not out:
        raise ValueError("no APK components found in container")
    return out


def extract_zip_entry(z, name, dest_path):
    with z.open(name) as src, open(dest_path, "wb") as dst:
        shutil.copyfileobj(src, dst, 1024 * 1024)


def parse_eocd(data):
    idx = data.rfind(b"PK\x05\x06")
    if idx < 0 or idx + 22 > len(data):
        raise ValueError("EOCD not found")
    sig, disk, cd_disk, n_disk, n_total, cd_size, cd_offset, comment_len = struct.unpack_from(
        "<4sHHHHIIH", data, idx
    )
    if disk != 0 or cd_disk != 0:
        raise ValueError("multi-disk zip not supported")
    if cd_offset + cd_size > len(data):
        raise ValueError("central directory out of range")
    return {
        "eocd_offset": idx,
        "entries": n_total,
        "cd_size": cd_size,
        "cd_offset": cd_offset,
        "cd_bytes": data[cd_offset:cd_offset + cd_size],
    }


def build_unsigned_base(edited_base, reseam_base, orig_base, work_dir, job):
    """Rebuild base.apk from user's edited base:
       - copy entries (minus old signatures + old IdentityCrisis assets)
       - zipalign stripped apk -> compute new GDIFF delta -> pristine original base
       - append canonical config deltas + new delta, preserve prefix byte-for-byte
       Returns (unsigned_apk_path, delta_asset_bytes, stripped_prefix_len, changed_names)
    """
    work_dir = Path(work_dir)
    work_dir.mkdir(parents=True, exist_ok=True)
    log = lambda s: job_log(job, s)

    rmap = zip_entry_map(zipfile.ZipFile(reseam_base))
    with zipfile.ZipFile(edited_base) as ez, zipfile.ZipFile(reseam_base) as rz:
        bad = ez.testzip()
        if bad is not None:
            raise ValueError(f"edited base.apk zip CRC failure at entry {bad}")

        # canonical IdentityCrisis runtime files from the reseam build
        ic_lib_name = "lib/arm64-v8a/libIdentityCrisis.so"
        ic_lib_bytes = None
        if ic_lib_name in rmap:
            ic_lib_bytes = rz.read(rmap[ic_lib_name])
        config_assets = []
        for n in sorted(rmap):
            if n.startswith("assets/IdentityCrisis.config."):
                config_assets.append((n, rz.read(rmap[n])))
        if not config_assets:
            raise ValueError("reseam base has no IdentityCrisis.config.* assets")

        emap = zip_entry_map(ez)
        changed = []
        skipped = []
        # diff vs reseam base for the report
        all_names = set(emap) | set(rmap)
        for n in sorted(all_names):
            if is_sig_name(n) or is_ic_asset(n):
                continue
            if n == ic_lib_name:
                continue
            a = emap.get(n)
            b = rmap.get(n)
            if a is None or b is None:
                changed.append(n + (" (removed)" if a is None else " (added)"))
                continue
            if a.CRC != b.CRC or a.file_size != b.file_size:
                # CRC may match? compare bytes if sizes/crc differ
                changed.append(n)

        for n in changed:
            log(f"changed entry: {n}")

        # Build stripped unsigned apk preserving order, compression and metadata.
        stripped_raw = work_dir / "stripped-raw.apk"
        written = 0
        with zipfile.ZipFile(stripped_raw, "w", allowZip64=True) as zout:
            for info in ez.infolist():
                n = info.filename
                if is_sig_name(n) or is_ic_asset(n):
                    skipped.append(n)
                    continue
                data = ez.read(info)
                if n == ic_lib_name and ic_lib_bytes is not None and data != ic_lib_bytes:
                    log("restored canonical lib/arm64-v8a/libIdentityCrisis.so (edited copy differed)")
                    data = ic_lib_bytes
                dt = info.date_time
                if dt[0] < 1980:
                    dt = (1980, 1, 1, 0, 0, 0)
                zi = zipfile.ZipInfo(n, date_time=dt)
                zi.compress_type = zipfile.ZIP_STORED if info.compress_type == 0 else zipfile.ZIP_DEFLATED
                zi.external_attr = info.external_attr
                zi.internal_attr = info.internal_attr
                zi.create_system = info.create_system
                zout.writestr(zi, data)
                written += 1
            if ic_lib_name not in emap and ic_lib_bytes is not None:
                zi = zipfile.ZipInfo(ic_lib_name, date_time=(1980, 1, 1, 0, 0, 0))
                zi.compress_type = zipfile.ZIP_STORED
                zout.writestr(zi, ic_lib_bytes)
                log(f"injected missing {ic_lib_name}")
                written += 1

        stripped_aligned = work_dir / "stripped-aligned.apk"
        rc, out = run_cmd(
            [ZIPALIGN, "-f", "-P", "16", "4", stripped_raw, stripped_aligned],
            log=None,
            env=tool_env(),
        )
        if rc != 0:
            raise RuntimeError(f"zipalign on stripped base failed: {out[-300:]}")

        data = stripped_aligned.read_bytes()
        eocd = parse_eocd(data)
        cd_offset = eocd["cd_offset"]
        prefix = data[:cd_offset]

        # compute new IdentityCrisis delta against pristine original base
        delta_path = work_dir / "IdentityCrisis.delta"
        if PORTABLE:
            from gdiff import make_delta
            try:
                make_delta(stripped_aligned, cd_offset, orig_base, delta_path)
            except Exception as e:
                raise RuntimeError(f"pdelta make failed: {e}")
        else:
            rc, out = run_cmd(
                java_delta_cmd()
                + ["DeltaTool", "make", str(stripped_aligned), str(cd_offset), str(orig_base), str(delta_path)],
                log=log,
                env=tool_env(),
            )
            if rc != 0:
                raise RuntimeError(f"DeltaTool make failed: {out[-300:]}")
        delta_bytes = delta_path.read_bytes()
        log(f"computed assets/IdentityCrisis delta: {len(delta_bytes)} bytes (target original base {orig_base.stat().st_size} bytes)")

        # append delta entries after existing entries, preserving prefix bytes exactly
        assets = list(config_assets) + [("assets/IdentityCrisis", delta_bytes)]
        outbuf = bytearray(prefix)
        extra_cd = bytearray()
        dos_time, dos_date = 0, 0x21  # 1980-01-01
        for name, payload in assets:
            nb = name.encode("utf-8")
            crc = zlib.crc32(payload) & 0xFFFFFFFF
            co = zlib.compressobj(9, zlib.DEFLATED, -15)
            comp = co.compress(payload) + co.flush()
            off = len(outbuf)
            outbuf += struct.pack(
                "<4sHHHHHIIIHH",
                b"PK\x03\x04", 20, 0, 8, dos_time, dos_date, crc, len(comp), len(payload), len(nb), 0,
            )
            outbuf += nb
            outbuf += comp
            extra_cd += struct.pack(
                "<4sHHHHHHIIIHHHHHII",
                b"PK\x01\x02", 0x031E, 20, 0, 8, dos_time, dos_date,
                crc, len(comp), len(payload), len(nb), 0, 0, 0, 0, 0, off,
            )
            extra_cd += nb

        cd_bytes = bytes(eocd["cd_bytes"]) + bytes(extra_cd)
        new_cd_offset = len(outbuf)
        outbuf += cd_bytes
        total_entries = eocd["entries"] + len(assets)
        outbuf += struct.pack(
            "<4sHHHHIIH",
            b"PK\x05\x06", 0, 0, total_entries, total_entries,
            len(cd_bytes), new_cd_offset, 0,
        )

        unsigned_apk = work_dir / "base-unsigned.apk"
        unsigned_apk.write_bytes(bytes(outbuf))
        return unsigned_apk, delta_bytes, prefix, changed


def sign_apk(src, dst, log=None, signer=None):
    if signer is None:
        key_path, cert_path, key_source, _key_sha = active_signing_key()
    else:
        key_path, cert_path, key_source = signer
    if log is not None:
        log(f"signing with {key_source} key: {key_path}")
    if PORTABLE:
        from apksign import sign_apk_file
        try:
            sign_apk_file(src, dst, key_path, cert_path, min_sdk=28)
        except Exception as e:
            raise RuntimeError(f"sign failed for {Path(src).name}: {e}")
        if not Path(dst).exists() or Path(dst).stat().st_size == 0:
            raise RuntimeError(f"signer produced no output for {Path(src).name}")
        return
    rc, out = run_cmd(
        [
            APKSIGNER, "sign",
            "--alignment-preserved", "true",
            "--v1-signing-enabled", "false",
            "--v2-signing-enabled", "true",
            "--v3-signing-enabled", "true",
            "--v4-signing-enabled", "false",
            "--key", str(key_path),
            "--cert", str(cert_path),
            "--out", str(dst),
            str(src),
        ],
        log=None,
        env=tool_env(),
    )
    if rc != 0:
        raise RuntimeError(f"apksigner sign failed for {Path(src).name}: {out[-500:]}")
    if not Path(dst).exists() or Path(dst).stat().st_size == 0:
        raise RuntimeError(f"apksigner produced no output for {Path(src).name}")


def apk_min_sdk(apk_path, default=None):
    """minSdkVersion a component declares; `default` when its manifest has no uses-sdk.

    A split such as Mojo's split_templates carries no uses-sdk of its own, so the
    effective min SDK is the package's (from base.apk) -- not the apksigner
    fallback of 1, which would wrongly demand a JAR/v1 signature.
    """
    import axml_edit
    try:
        with zipfile.ZipFile(apk_path) as z:
            value = axml_edit.min_sdk(z.read("AndroidManifest.xml"))
    except Exception:
        value = None
    return default if value is None else value


def certs_sha256(apk_path, min_sdk=None):
    if PORTABLE:
        from apksign import verify_apk
        try:
            res = verify_apk(apk_path)
        except Exception as e:
            raise RuntimeError(f"signature verification failed for {Path(apk_path).name}: {e}")
        return res["cert_sha256_list"]
    cmd = [APKSIGNER, "verify", "--print-certs"]
    if min_sdk is not None:
        cmd += ["--min-sdk-version", str(min_sdk)]
    cmd.append(str(apk_path))
    rc, out = run_cmd(cmd, log=None, env=tool_env())
    if rc != 0:
        raise RuntimeError(f"apksigner verify failed for {Path(apk_path).name}: {out[-400:]}")
    return re.findall(r"certificate SHA-256 digest:\s*([0-9a-fA-F]+)", out)


def verify_apk_zip(path):
    with zipfile.ZipFile(path) as z:
        bad = z.testzip()
        if bad is not None:
            raise RuntimeError(f"zip CRC failure at {bad}")


def delta_verify(signed_apk, delta_bytes, original_apk, work_dir, tag):
    tmp_delta = Path(work_dir) / f"verify-{tag}.delta"
    tmp_out = Path(work_dir) / f"verify-{tag}.apk"
    if PORTABLE:
        from gdiff import verify_delta
        try:
            line = verify_delta(signed_apk, delta_bytes, original_apk, tmp_out)
        except Exception as e:
            raise RuntimeError(f"IdentityCrisis delta self-check FAILED for {tag}: {e}")
        ok = "equal=true" in line
    else:
        tmp_delta.write_bytes(delta_bytes)
        rc, out = run_cmd(
            java_delta_cmd()
            + ["DeltaTool", "verify", str(signed_apk), str(tmp_delta), str(original_apk), str(tmp_out)],
            log=None,
            env=tool_env(),
        )
        ok = rc == 0 and "equal=true" in out
        line = out.strip().splitlines()[-1] if out.strip() else "(no output)"
    try:
        tmp_delta.unlink()
        tmp_out.unlink()
    except OSError:
        pass
    if not ok:
        raise RuntimeError(f"IdentityCrisis delta self-check FAILED for {tag}: {line}")
    return line


# ----------------------------------------------------------------------------
# job pipeline
# ----------------------------------------------------------------------------

def new_job(name, input_path):
    jid = uuid.uuid4().hex[:10]
    jdir = JOBS_DIR / jid
    jdir.mkdir(parents=True, exist_ok=True)
    job = {
        "id": jid,
        "dir": str(jdir),
        "input_name": name,
        "created": time.time(),
        "stage": "running_reseam",
        "message": "Preparing input…",
        "log": [],
        "base_work_path": None,
        "result": None,
        "error": None,
        "kind": None,
        "starter_path": str(input_path),
        "pi_mode": "auto",
        "integrity_report": None,
    }
    with jobs_lock:
        jobs[jid] = job
    return job


def _rewrite_zip_replace_entry(src_zip, dst_zip, name, replacement_path):
    """Copy src_zip to dst_zip, substituting the entry `name` with the bytes of
    replacement_path. Every entry is streamed so large components never sit in RAM."""
    with zipfile.ZipFile(src_zip) as zin, zipfile.ZipFile(dst_zip, "w") as zout:
        for zi in zin.infolist():
            if zi.filename == name:
                with open(replacement_path, "rb") as fh, zout.open(zi, "w") as out:
                    shutil.copyfileobj(fh, out)
            else:
                with zin.open(zi) as fh, zout.open(zi, "w") as out:
                    shutil.copyfileobj(fh, out)


def _replace_zip_entry(src_zip, name, replacement_path):
    """Rewrite src_zip in place, substituting entry `name` with replacement_path."""
    tmp = Path(src_zip).with_name(Path(src_zip).name + ".new")
    _rewrite_zip_replace_entry(src_zip, tmp, name, replacement_path)
    tmp.replace(src_zip)


def _dex_has(apk_path, needle):
    """True when any dex in the apk contains `needle`."""
    with zipfile.ZipFile(apk_path) as z:
        return any(n.endswith(".dex") and needle in z.read(n) for n in z.namelist())


def prepare_reseam_input(input_copy, kind, log):
    """Make the input acceptable to reseam and pick the right patch set.

    1. Strip pairip components nested inside other pairip components. reseam's
       removePairip collects every pairip-named component into one list and deletes
       them in tag order (activity, activity-alias, service, receiver, provider,
       meta-data), so a pairip meta-data nested under a pairip service is already
       gone when .remove() runs on it -> "invalid or removed XML element".
    2. Re-sign the edited base. spoofApkFileAccess verifies the input is byte-intact
       ("Patch the APKs as distributed"), so the edit must carry a valid signature --
       we re-sign with the key we hold. orig_base is extracted before this runs and
       stays the pristine delta target; assets/IdentityCrisis is recomputed later
       against it, so reseam's embedded original is discarded either way.

    Returns the list of patch ids to --enable.
    """
    import axml_edit
    input_copy = Path(input_copy)
    tmpdir = input_copy.parent

    if kind == "apk":
        standalone = True
        base_entry = None
        base_src = input_copy
        with zipfile.ZipFile(base_src) as z:
            manifest = z.read("AndroidManifest.xml")
    else:
        standalone = False
        with zipfile.ZipFile(input_copy) as z:
            base_entry = pick_base_entry(z.namelist())
            base_src = tmpdir / "prepare-base.apk"
            extract_zip_entry(z, base_entry, base_src)
        with zipfile.ZipFile(base_src) as z:
            manifest = z.read("AndroidManifest.xml")

    edited = axml_edit.strip_nested_pairip(manifest)
    play_vm = _dex_has(base_src, PLAY_VM_KEY_METHOD)
    if play_vm:
        # removePairip kills the PairIP VM but leaves the manifest factory hooked
        # to KeyImportAppComponentFactory, which bounces to Play for the missing
        # VM key. Restore the stock factory so the app starts after killVM.
        edited = axml_edit.rewrite_pairip_factory(edited)

    if edited != manifest:
        mpath = tmpdir / "prepare-manifest.bin"
        mpath.write_bytes(edited)
        b1 = tmpdir / "prepare-base-edited.apk"
        _rewrite_zip_replace_entry(base_src, b1, "AndroidManifest.xml", mpath)
        b2 = tmpdir / "prepare-base-signed.apk"
        sign_apk(b1, b2)
        signed_size = b2.stat().st_size
        if standalone:
            shutil.move(str(b2), str(input_copy))
        else:
            _replace_zip_entry(input_copy, base_entry, b2)
        for p in (mpath, b1, b2, base_src if not standalone else None):
            if p is not None:
                Path(p).unlink(missing_ok=True)
        log(f"reseam input: stripped {len(manifest) - len(edited)} B of nested pairip "
            f"manifest elements, re-signed base ({fmt_size(signed_size)})")
    else:
        log("reseam input manifest: no nested pairip components")
        if not standalone:
            base_src.unlink(missing_ok=True)

    if play_vm:
        log("Play-managed Pairip VM key present (isEncryptionKeyPresent); 'Keep the Pairip "
            "VM' refuses such apps -> removing Pairip (killVM) and restoring stock "
            "appComponentFactory instead")
        return [PATCH_REMOVE_PAIRIP, PATCH_IDENTITY_CRISIS, PATCH_SPOOF_APK_ACCESS], True
    return [PAIRIP_PATCH], False


def job_thread(job):
    jid = job["id"]
    jdir = Path(job["dir"])
    log = lambda s: job_log(job, s)
    try:
        job_set(job, message="Copying input…")
        src = Path(job["starter_path"])
        if src.is_dir():
            apks_in = sorted(p for p in src.iterdir() if p.is_file() and p.suffix.lower() == ".apk")
            if not apks_in:
                raise ValueError(f"directory has no .apk components: {src}")
            base_pick = None
            for p in apks_in:
                if p.name == "base.apk":
                    base_pick = p
                    break
            if base_pick is None:
                cands = [p for p in apks_in if p.name.lower().startswith("base")]
                base_pick = sorted(cands, key=lambda x: (len(x.name), x.name))[0] if cands else apks_in[0]
            input_copy = jdir / "input.apks"
            with zipfile.ZipFile(input_copy, "w", allowZip64=True) as zc:
                ordered = [base_pick] + [p for p in apks_in if p != base_pick]
                for p in ordered:
                    name = "base.apk" if p == base_pick else p.name
                    zi = zipfile.ZipInfo(name, date_time=(1980, 1, 1, 0, 0, 0))
                    zi.compress_type = zipfile.ZIP_STORED
                    zc.writestr(zi, p.read_bytes())
            log(f"input directory: {src} ({len(apks_in)} components) -> {input_copy.name}")
        else:
            kind_in = classify_file(src)
            input_copy = jdir / ("input.apk" if kind_in == "apk" else "input.apks")
            if src.resolve() != input_copy.resolve():
                shutil.copyfile(src, input_copy)
            log(f"input: {src.name} ({fmt_size(src.stat().st_size)}) -> {input_copy.name}")

        kind = classify_file(input_copy)
        job_set(job, kind=kind)
        log(f"container component mode: {kind}")

        # pristine originals (delta reconstruction targets)
        orig_dir = jdir / "original"
        orig_dir.mkdir(exist_ok=True)
        orig_base = jdir / "orig-base.apk"
        orig_splits = {}
        if kind == "apk":
            shutil.copyfile(input_copy, orig_base)
        else:
            names = None
            with zipfile.ZipFile(input_copy) as z:
                names = z.namelist()
                base_entry = pick_base_entry(names)
                extract_zip_entry(z, base_entry, orig_base)
                for n in names:
                    if n.lower().endswith(".apk") and n != base_entry:
                        out_p = orig_dir / Path(n).name
                        extract_zip_entry(z, n, out_p)
                        orig_splits[Path(n).name] = out_p
            log(f"pristine original base: {base_entry} ({fmt_size(orig_base.stat().st_size)})")
            log(f"pristine original splits: {', '.join(orig_splits) or '(none)'}")

        # run reseam
        job_set(job, stage="running_reseam", message="Applying reseam patches…")
        reseam_out = jdir / ("reseam-out.apks" if kind == "apks" else "reseam-out.apk")
        env = main_env()
        stage_reseam_runtime(env, log)
        enables, play_vm = prepare_reseam_input(input_copy, kind, log)
        cmd = [
            RESEAM, "patch", str(input_copy),
            "--bundle", str(BUNDLE),
            "--trust", TRUST_FILE.read_text().strip(),
            "--preset", "none",
        ]
        for patch_id in enables:
            cmd += ["--enable", patch_id]
        if play_vm:
            cmd += ["--option", PATCH_REMOVE_PAIRIP + ".killVM=true"]
        cmd += ["--output", str(reseam_out)]

        def run_reseam(argv):
            log("$ " + " ".join(argv))
            proc = subprocess.Popen(
                argv,
                stdout=subprocess.PIPE,
                stderr=subprocess.STDOUT,
                text=True,
                encoding="utf-8",
                errors="replace",
                bufsize=1,
                env=env,
            )
            tail = []
            for line in proc.stdout:
                log(line)
                tail.append(strip_ansi(line).strip())
                if len(tail) > 80:
                    tail = tail[-80:]
            return proc.wait(), tail

        rc, tail = run_reseam(cmd)
        if (rc != 0 and not any(
                "--option" in c and c.endswith(PATCH_REMOVE_PAIRIP + ".spoofInstaller=false")
                for c in cmd) and any(
                "Pairip: multiple installer checks returning" in line for line in tail)):
            # removePairip's spoofInstaller scans every no-arg ()Z/()String method
            # referencing "com.android.vending" outside com.pairip and demands a
            # single match. Common SDKs (installreferrer, GMS, analytics) add more,
            # which aborts the whole patch even though LicenseClient's own checks
            # are already neutralized by removePairip. Skip only the global installer
            # spoof and retry from the untouched input container.
            log("reseam: ambiguous PairIP installer-check match outside com.pairip; "
                "retrying with removePairip.spoofInstaller=false")
            reseam_out.unlink(missing_ok=True)
            retry_cmd = list(cmd)
            retry_cmd[-2:-2] = ["--option", PATCH_REMOVE_PAIRIP + ".spoofInstaller=false"]
            rc, tail = run_reseam(retry_cmd)
        if rc != 0:
            if PORTABLE:
                log_reseam_diagnostics(env, log)
            raise RuntimeError(f"reseam exited with code {rc}")
        if not reseam_out.exists():
            raise RuntimeError("reseam reported success but produced no output")
        out_kind = classify_file(reseam_out)
        job_set(job, kind=out_kind)
        log(f"reseam output ready ({out_kind}, {fmt_size(reseam_out.stat().st_size)})")

        # extract reseam output components
        rdir = jdir / "reseam"
        rdir.mkdir(exist_ok=True)
        reseam_base = jdir / "reseam-base.apk"
        splits = {}
        base_entry = None
        if out_kind == "apk":
            shutil.copyfile(reseam_out, reseam_base)
            shutil.copyfile(reseam_out, rdir / "base.apk")
        else:
            with zipfile.ZipFile(reseam_out) as z:
                names = z.namelist()
                base_entry = pick_base_entry(names)
                extract_zip_entry(z, base_entry, reseam_base)
                extract_zip_entry(z, base_entry, rdir / Path(base_entry).name)
                for n in names:
                    if n.lower().endswith(".apk") and n != base_entry:
                        out_p = rdir / Path(n).name
                        extract_zip_entry(z, n, out_p)
                        splits[Path(n).name] = out_p
        log(f"reseam base: {fmt_size(reseam_base.stat().st_size)}; splits: {', '.join(splits) or '(none)'}")
        if play_vm:
            import dex_patch
            stats = dex_patch.patch_apk(reseam_base, log)
            log(f"dex reflection stubs patched: {len(stats)}")

        # stage working base for MT Manager
        work_shared = SHARED_WORK / jid
        work_shared.mkdir(parents=True, exist_ok=True)
        staged_base = work_shared / "base.apk"
        shutil.copyfile(reseam_base, staged_base)
        try:
            os.chmod(staged_base, 0o664)
        except OSError:
            pass
        log(f"staged editable base: {staged_base}")

        integrity_report = None
        try:
            import integrity_scan
            log("Scanning baseline for Play Integrity / SafetyNet local checks…")
            integrity_report = integrity_scan.scan_apk(str(reseam_base))
            log("integrity scan: " + str(integrity_report.get("summary", "")))
        except Exception as e:
            log(f"integrity scan skipped (non-fatal): {e}")

        job_set(
            job,
            stage="await_edit",
            message="Base ready — edit base.apk in MT Manager, then attach the modified base.",
            base_work_path=str(staged_base),
            reseam_base=str(reseam_base),
            reseam_out=str(reseam_out),
            orig_base=str(orig_base),
            orig_splits=json.dumps({k: str(v) for k, v in orig_splits.items()}),
            splits=json.dumps({k: str(v) for k, v in splits.items()}),
            base_entry=base_entry or "base.apk",
            split_names=json.dumps(list(splits.keys())),
            integrity_report=integrity_report,
        )
    except Exception as e:
        log("ERROR: " + str(e))
        for line in traceback.format_exc().splitlines():
            log(line)
        job_set(job, stage="error", message=str(e), error=str(e))


def finalize_thread(job, edited_path):
    jdir = Path(job["dir"])
    log = lambda s: job_log(job, s)
    try:
        job_set(job, stage="finalizing", message="Validating modified base.apk…")
        edited_path = Path(edited_path)
        log(f"modified base: {edited_path.name} ({fmt_size(edited_path.stat().st_size)})")
        ekind = classify_file(edited_path)
        if ekind != "apk":
            raise ValueError("attached file is not a single base.apk (looks like an .apks container)")

        reseam_base = Path(job["reseam_base"])
        orig_base = Path(job["orig_base"])
        work = jdir / "finalize"
        if work.exists():
            shutil.rmtree(work)
        work.mkdir(parents=True, exist_ok=True)

        # Play Integrity local-check pass runs on a fresh work copy of the attached
        # base so edited_path is never mutated and re-finalize stays idempotent.
        pi_mode = job.get("pi_mode", "auto")
        if pi_mode not in ("auto", "force", "off"):
            pi_mode = "auto"
        pi_base = work / "pi-base.apk"
        shutil.copyfile(edited_path, pi_base)
        try:
            import integrity_scan
            job_set(job, message=f"Play Integrity local-check pass ({pi_mode})…")
            pi_pass = integrity_scan.patch_apk(str(pi_base), mode=pi_mode, log=log)
            log("integrity pass: " + str(pi_pass.get("summary", "")))
        except Exception as e:
            log(f"integrity pass failed (continuing with unpatched base copy): {e}")
            shutil.copyfile(edited_path, pi_base)
            pi_pass = {
                "mode": pi_mode, "patched": 0, "skipped_backend": 0,
                "summary": f"Integrity pass skipped after error ({e}); used unpatched base.",
            }
        integrity_summary = {
            "mode": pi_pass.get("mode", pi_mode),
            "patched": int(pi_pass.get("patched") or 0),
            "skipped_backend": int(pi_pass.get("skipped_backend") or 0),
            "summary": pi_pass.get("summary") or "",
        }

        # Snapshot the signer once per finalize job. A key import/reset arriving
        # while base and splits are being signed must not produce mixed signers.
        active_key, active_cert, key_source, key_sha = active_signing_key()
        snap_key = work / "active-signer.pk8"
        snap_cert = work / "active-signer.der"
        snap_key.write_bytes(Path(active_key).read_bytes())
        snap_cert.write_bytes(Path(active_cert).read_bytes())
        try:
            os.chmod(snap_key, 0o600)
            os.chmod(snap_cert, 0o600)
        except OSError:
            pass
        job_signer = (snap_key, snap_cert, key_source)
        log(f"finalize signer: {key_source} SHA-256 {key_sha} (snapshotted for all components)")

        job_set(job, message="Rebuilding base with fresh IdentityCrisis delta…")
        unsigned_base, delta_bytes, prefix, changed = build_unsigned_base(
            pi_base, reseam_base, orig_base, work, job
        )
        log(f"unsigned base built: {unsigned_base.name} ({fmt_size(unsigned_base.stat().st_size)})")

        job_set(job, message="Signing base + splits with one key…")
        out_dir = jdir / "out"
        if out_dir.exists():
            shutil.rmtree(out_dir)
        out_dir.mkdir(parents=True, exist_ok=True)

        signed_base = out_dir / "base.apk"
        sign_apk(unsigned_base, signed_base, log=log, signer=job_signer)

        # apksigner must not touch the prefix bytes referenced by the delta
        signed_data = signed_base.read_bytes()
        if signed_data[:len(prefix)] != bytes(prefix):
            raise RuntimeError("signed base prefix differs from delta source prefix (apksigner altered entries)")
        log("prefix check OK: signed base preserves delta source bytes")

        # canonical config deltas from reseam base
        with zipfile.ZipFile(reseam_base) as rz:
            rmap = zip_entry_map(rz)
            config_assets = {
                n: rz.read(rmap[n]) for n in rmap if n.startswith("assets/IdentityCrisis.config.")
            }

        # sign splits (do not zipalign — raw bytes are delta sources for config deltas)
        split_files = json.loads(job.get("split_names") or "[]")
        split_map = json.loads(job.get("splits") or "{}")
        signed_splits = {}
        for sname in split_files:
            src_split = Path(split_map[sname])
            dst_split = out_dir / sname
            sign_apk(src_split, dst_split, log=log, signer=job_signer)
            signed_splits[sname] = dst_split
            log(f"signed split: {sname}")

        # cert consistency
        job_set(job, message="Verifying signatures and runtime delta reconstruction…")
        pkg_min_sdk = apk_min_sdk(signed_base)
        base_certs = set(certs_sha256(signed_base, min_sdk=pkg_min_sdk))
        if len(base_certs) != 1:
            raise RuntimeError(f"base.apk has unexpected signer set: {sorted(base_certs)}")
        base_cert = next(iter(base_certs))
        log(f"base signer SHA-256: {base_cert}")
        for sname, spath in signed_splits.items():
            scerts = set(certs_sha256(spath, min_sdk=apk_min_sdk(spath, default=pkg_min_sdk)))
            if scerts != base_certs:
                raise RuntimeError(f"split {sname} signer mismatch: {sorted(scerts)} vs {sorted(base_certs)}")
            log(f"split signer SHA-256 OK: {sname}")
            rc, out = run_cmd([ZIPALIGN, "-c", "-P", "16", "4", str(spath)], log=None, env=tool_env())
            if rc != 0:
                raise RuntimeError(f"zipalign check failed for split {sname}: {out[-300:]}")
        rc, out = run_cmd([ZIPALIGN, "-c", "-P", "16", "4", str(signed_base)], log=None, env=tool_env())
        if rc != 0:
            raise RuntimeError(f"zipalign check failed for signed base: {out[-300:]}")
        log("zipalign checks OK (base + splits)")

        # runtime-simulation gate: rebuild pristine original base from signed base + delta asset
        with zipfile.ZipFile(signed_base) as z:
            if "assets/IdentityCrisis" not in z.namelist():
                raise RuntimeError("signed base is missing assets/IdentityCrisis")
            final_delta_asset = z.read("assets/IdentityCrisis")
        base_line = delta_verify(signed_base, final_delta_asset, orig_base, work, "base")
        log(f"base delta reconstruction: {base_line}")

        # runtime-simulation gate for each split config delta
        verified_splits = []
        orig_splits = json.loads(job.get("orig_splits") or "{}")
        split_verify = []
        for sname, spath in signed_splits.items():
            comp = split_component_name(sname)
            cfg_name = f"assets/IdentityCrisis.config.{comp}"
            if cfg_name in config_assets and sname in orig_splits:
                orig_split = Path(orig_splits[sname])
                line = delta_verify(spath, config_assets[cfg_name], orig_split, work, "split-" + comp)
                log(f"split delta reconstruction [{sname}]: {line}")
                verified_splits.append(sname)
                split_verify.append({"split": sname, "asset": cfg_name, "result": line})

        # pack final container
        job_set(job, message="Packing final .apks…")
        stem = Path(job["input_name"]).stem
        kind = job.get("kind") or "apks"
        final_ext = ".apks" if kind == "apks" else ".apk"
        base_out_name = f"{stem}-patched{final_ext}"
        job_out = out_dir / base_out_name

        if kind == "apk":
            shutil.copyfile(signed_base, job_out)
        else:
            base_entry_name = job.get("base_entry") or "base.apk"
            with zipfile.ZipFile(job_out, "w", allowZip64=True) as zout:
                zi = zipfile.ZipInfo(base_entry_name, date_time=(1980, 1, 1, 0, 0, 0))
                zi.compress_type = zipfile.ZIP_STORED
                zout.writestr(zi, signed_base.read_bytes())
                for sname in split_files:
                    zi = zipfile.ZipInfo(sname, date_time=(1980, 1, 1, 0, 0, 0))
                    zi.compress_type = zipfile.ZIP_STORED
                    zout.writestr(zi, signed_splits[sname].read_bytes())

        # stage output on /sdcard
        SHARED_OUT.mkdir(parents=True, exist_ok=True)
        shared_out = SHARED_OUT / base_out_name
        shutil.copyfile(job_out, shared_out)
        try:
            os.chmod(shared_out, 0o664)
        except OSError:
            pass

        size = shared_out.stat().st_size
        digest = md5_file(shared_out)
        log(f"output: {shared_out} ({size} bytes, md5 {digest})")

        # build standalone single APK with splits merged in (installs without SAI/splits)
        single = None
        single_error = None
        if split_files and kind != "apk":
            try:
                job_set(job, message="Building single merged APK (splits baked in)…")
                from apk_merge import build_single_apk
                single_out = out_dir / f"{stem}-patched.apk"
                single_work = work / "single"
                sres = build_single_apk(
                    pi_base,
                    [Path(split_map[s]) for s in split_files],
                    orig_base,
                    single_out,
                    single_work,
                    java_home=JAVA_HOME,
                    delta_tool=DELTA_TOOL,
                    delta_lib=DELTA_LIB,
                    apksigner=APKSIGNER,
                    zipalign=ZIPALIGN,
                    sign_key=snap_key,
                    sign_cert=snap_cert,
                    tmpdir=TMP,
                    log=log,
                    portable=PORTABLE,
                )
                if sres.get("cert_sha256") != base_cert:
                    raise RuntimeError(
                        f"single APK signer mismatch: {sres.get('cert_sha256')} vs {base_cert}"
                    )
                shared_single = SHARED_OUT / single_out.name
                shutil.copyfile(single_out, shared_single)
                try:
                    os.chmod(shared_single, 0o664)
                except OSError:
                    pass
                single = {
                    "output_shared": str(shared_single),
                    "output_name": single_out.name,
                    "output_size": sres["output_size"],
                    "output_md5": sres["output_md5"],
                    "cert_sha256": sres["cert_sha256"],
                    "delta_bytes": sres["delta_bytes"],
                    "delta_verify": sres["delta_verify"],
                    "merge_stats": sres["merge_stats"],
                }
                log(f"single merged APK: {shared_single} ({sres['output_size']} bytes, md5 {sres['output_md5']})")
            except Exception as e:
                single_error = str(e)
                log("SINGLE APK ERROR: " + single_error)
                for l in traceback.format_exc().splitlines():
                    log(l)

        result = {
            "output_shared": str(shared_out),
            "output_name": base_out_name,
            "output_size": size,
            "output_md5": digest,
            "cert_sha256": base_cert,
            "signer_source": key_source,
            "changed": changed,
            "base_delta_result": base_line,
            "split_verifications": split_verify,
            "splits": list(signed_splits.keys()),
            "delta_bytes": len(final_delta_asset),
            "single": single,
            "single_error": single_error,
            "integrity": integrity_summary,
        }
        done_msg = "Patched APKS + single APK ready" if single else "Patched APKS ready"
        job_set(job, stage="done", message=done_msg, result=result)
    except Exception as e:
        log("ERROR: " + str(e))
        for line in traceback.format_exc().splitlines():
            log(line)
        job_set(job, stage="error", message=str(e), error=str(e))


# ----------------------------------------------------------------------------
# candidate scanning
# ----------------------------------------------------------------------------

SCAN_DIRS = [
    SHARED_OUT,
    SHARED_WORK,
    SHARED_ROOT,
    Path("/sdcard/pairipk-test/easyurdu"),
    Path("/sdcard/pairipk-test/work"),
    Path("/sdcard/pairipk-test"),
    Path("/sdcard/Download"),
    Path("/sdcard/Documents"),
    Path("/data/user/0/ai.antigem/files/home/.antigem/uploads"),
    TMP,
]


def scan_candidates(kind):
    exts = (".apks",) if kind == "apks" else (".apk",)
    seen = set()
    items = []
    skip_prefixes = (str(JOBS_DIR), str(SHARED_OUT))
    for base in SCAN_DIRS:
        if not base.exists():
            continue
        base_depth = len(base.parts)
        try:
            for root, dirs, files in os.walk(base):
                rp = Path(root)
                if len(rp.parts) - base_depth >= 3:
                    dirs[:] = []
                dirs[:] = [
                    d for d in dirs
                    if not d.startswith(".") and not d.startswith("Android") and d not in ("data", "obb")
                ]
                for fn in files:
                    low = fn.lower()
                    if not low.endswith(exts):
                        continue
                    if kind == "apk" and low.endswith(".apks"):
                        continue
                    fp = rp / fn
                    s = str(fp)
                    if any(s.startswith(p) for p in skip_prefixes):
                        continue
                    if s in seen:
                        continue
                    try:
                        st = fp.stat()
                    except OSError:
                        continue
                    if st.st_size < 4096:
                        continue
                    seen.add(s)
                    items.append({"path": s, "size": st.st_size, "mtime": st.st_mtime})
        except Exception:
            continue
    items.sort(key=lambda x: x["mtime"], reverse=True)
    return items[:60]


# ----------------------------------------------------------------------------
# HTTP UI
# ----------------------------------------------------------------------------

INDEX_HTML = r"""<!doctype html>
<html lang="en"><head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>PairIPK Studio</title>
<style>
:root{--bg:#0c1015;--card:#151b23;--card2:#1b232e;--line:#26303d;--txt:#e6edf3;--dim:#8b98a8;--acc:#4da3ff;--acc2:#2b7cd3;--ok:#3fb950;--err:#f85149;--warn:#d29922}
*{box-sizing:border-box}
body{margin:0;background:var(--bg);color:var(--txt);font:15px/1.45 -apple-system,Roboto,Segoe UI,sans-serif;padding-bottom:40px}
header{padding:18px 16px 10px;border-bottom:1px solid var(--line);background:linear-gradient(180deg,#141c26,#0c1015)}
h1{margin:0;font-size:20px;letter-spacing:.3px}
.sub{color:var(--dim);font-size:12px;margin-top:3px}
main{max-width:760px;margin:0 auto;padding:14px}
.card{background:var(--card);border:1px solid var(--line);border-radius:14px;padding:16px;margin:12px 0}
.card h2{margin:0 0 10px;font-size:16px;color:#cfe3ff}
.hidden{display:none!important}
.row{display:flex;gap:8px;flex-wrap:wrap;align-items:center;margin:8px 0}
input[type=file],input[type=text],select{flex:1;min-width:180px;background:var(--card2);color:var(--txt);border:1px solid var(--line);border-radius:9px;padding:10px;font-size:14px}
input[type=file]{padding:8px}
button,.btn{cursor:pointer;background:var(--acc2);color:#fff;border:0;border-radius:9px;padding:10px 14px;font-size:14px;font-weight:600;text-decoration:none;display:inline-block}
button:hover,.btn:hover{background:var(--acc)}
button.primary,.btn.primary{background:#238636}
button.primary:hover,.btn.primary:hover{background:#2ea043}
button:disabled{opacity:.5;pointer-events:none}
.or{color:var(--dim);font-size:12px;margin:12px 0 2px;text-transform:uppercase;letter-spacing:.6px}
.msg{color:var(--warn);font-size:13px;margin-top:6px;min-height:18px}
.progress{display:flex;gap:10px;align-items:center;color:#b9c8da;font-size:14px;margin-bottom:10px}
.spinner{width:18px;height:18px;border:3px solid #2b3948;border-top-color:var(--acc);border-radius:50%;animation:spin .8s linear infinite;flex:none}
@keyframes spin{to{transform:rotate(360deg)}}
.log{background:#090d12;border:1px solid var(--line);border-radius:10px;padding:10px;font:11.5px/1.45 ui-monospace,Menlo,Consolas,monospace;color:#a9b7c6;max-height:300px;overflow:auto;white-space:pre-wrap;word-break:break-word}
.pathbox{display:flex;gap:8px;flex-wrap:wrap;align-items:center;background:var(--card2);border:1px solid var(--line);border-radius:10px;padding:10px;margin:8px 0}
.pathbox code{flex:1;min-width:200px;font:12px ui-monospace,monospace;color:#9fd0ff;word-break:break-all}
ol.steps{margin:8px 0 12px;padding-left:20px;color:#c3cedb;font-size:13.5px}
ol.steps li{margin:5px 0}
code{background:#0d141c;border-radius:5px;padding:1px 5px;font-family:ui-monospace,monospace;font-size:12.5px}
.banner{background:#10241a;border:1px solid #1f6f3d;color:#7ee2a0;border-radius:10px;padding:10px 12px;font-size:13.5px;margin:8px 0}
.banner.error{background:#291314;border-color:#7d2a2e;color:#ff9b9b}
.errorcard{border-color:#5a2326}
table.kv{width:100%;border-collapse:collapse;margin-top:8px;font-size:13px}
table.kv td{padding:6px 4px;border-bottom:1px solid #1e2732;vertical-align:top;word-break:break-word}
table.kv td:first-child{color:var(--dim);width:120px}
details{margin-top:8px}
summary{cursor:pointer;color:var(--dim);font-size:13px}
.badge{display:inline-block;background:#16324d;color:#8ecbff;border-radius:6px;padding:1px 7px;font-size:11.5px;margin-right:4px}
</style></head>
<body>
<header>
  <h1>PairIPK Studio</h1>
  <div class="sub">reseam pairipVmIntegrity + IdentityCrisis · MT base edit · delta rebuild · signed APKS</div>
  <div class="sub" style="margin-top:8px">
    <a href="#legalCard" style="color:var(--acc)">License &amp; source</a>
    · <a href="/legal/notice" style="color:var(--acc)">NOTICE / Section 7</a>
    · <a href="/legal/license" style="color:var(--acc)">AGPL-3.0</a>
    · <a href="https://github.com/itsnomy/pairip-patcher" style="color:var(--acc)">Source code</a>
  </div>
</header>
<main>
<section id="keyCard" class="card">
  <h2>Signing key</h2>
  <table class="kv">
    <tr><td>Active key</td><td><span id="keySource" class="badge">Loading…</span><span id="keyCustomTag" class="badge hidden" style="background:#3d2f12;color:#f0c674">imported</span></td></tr>
    <tr><td>SHA-256 cert</td><td><code id="keyFp" style="font-size:11.5px">…</code></td></tr>
    <tr><td>Key files</td><td><code id="keyPaths" style="font-size:10.5px;word-break:break-all">…</code></td></tr>
  </table>
  <div class="row" style="margin-top:12px">
    <input type="file" id="keyFile" accept=".pk8,application/pkcs8,application/octet-stream">
    <input type="file" id="certFile" accept=".der,.cer,.crt,application/x-x509-ca-cert,application/octet-stream">
  </div>
  <div class="row">
    <button id="btnImportKey" class="primary">Import PK8 + DER</button>
    <button id="btnResetKey" class="btn hidden" style="background:#7d2a2e">Restore built-in key</button>
  </div>
  <div id="keyMsg" class="msg"></div>
  <details>
    <summary>Required format</summary>
    <div style="color:var(--dim);font-size:12.5px;margin-top:7px;line-height:1.55">
      The standalone signer accepts an unencrypted <b>EC P-256</b> or <b>RSA</b> PKCS#8 DER private key (<code>.pk8</code>)
      and its matching X.509 DER certificate (<code>.der</code>). The pair is validated before activation and
      stored in the shared <code>PairIPPatcher/keys/</code> directory (normally <code>Download/PairIPPatcher/keys/</code>),
      outside the extracted app payload, so payload updates keep it.
      PEM files can be converted with <code>openssl pkcs8 -topk8 -nocrypt -in key.pem -outform DER -out key.pk8</code>
      and <code>openssl x509 -in cert.pem -outform DER -out cert.der</code>.
    </div>
  </details>
</section>

<section id="step1" class="card">
  <h2>1 · Select original APKS</h2>
  <div class="row">
    <label for="piMode1" style="color:var(--dim);font-size:13px;white-space:nowrap">Play Integrity checks</label>
    <select id="piMode1">
      <option value="auto" selected>Auto</option>
      <option value="force">Force on</option>
      <option value="off">Off</option>
    </select>
  </div>
  <div style="color:var(--dim);font-size:12px;margin:4px 0 10px;line-height:1.5">
    Auto patches confirmed local verdict/failure branches only. Force on also patches ambiguous local verdict branches. Off skips integrity patching. <code>token()</code> and backend-bound tokens are never modified.
  </div>
  <div class="row">
    <input type="file" id="origFile" accept=".apks,.apk">
    <button id="btnUploadStart">Upload &amp; Start</button>
  </div>
  <div class="or">or pick a file already on this device</div>
  <div class="row">
    <select id="origCandidates"></select>
    <button id="btnRefreshCands" class="btn" style="background:#303b49">Refresh</button>
  </div>
  <div class="row">
    <input type="text" id="origPath" placeholder="/sdcard/.../App.apks">
    <button id="btnPathStart">Start from path</button>
  </div>
  <div id="step1msg" class="msg"></div>
</section>

<section id="step2" class="card hidden">
  <h2 id="step2title">2 · Applying reseam patches</h2>
  <div class="progress"><div class="spinner"></div><span id="progressText"></span></div>
  <pre id="logbox" class="log"></pre>
</section>

<section id="step3" class="card hidden">
  <h2>3 · Edit base.apk in MT Manager</h2>
  <p style="margin:0 0 6px;color:#c3cedb">Reseam patches are applied. The working <b>base.apk</b> is ready:</p>
  <div class="pathbox">
    <code id="baseWorkPath"></code>
    <button id="btnCopyPath" class="btn" style="background:#303b49">Copy path</button>
    <a id="btnDownloadBase" class="btn">Download base</a>
  </div>
  <ol class="steps">
    <li>Open MT Manager and go to the path above (or use your downloaded copy).</li>
    <li>Tap <b>base.apk</b> → <b>DEX 编辑器</b> → choose the dex (<code>classes*.dex</code>) → edit smali → save. Signing is optional; the pipeline re-signs everything.</li>
    <li>Do not modify <code>assets/IdentityCrisis*</code> or <code>lib/arm64-v8a/libIdentityCrisis.so</code>; splits stay untouched. The pipeline recomputes the IdentityCrisis delta for your edited base automatically.</li>
    <li>Attach the saved base.apk below (browser upload, or leave it on the device and pick its path).</li>
  </ol>
  <div class="row">
    <label for="piMode3" style="color:var(--dim);font-size:13px;white-space:nowrap">Play Integrity checks</label>
    <select id="piMode3">
      <option value="auto" selected>Auto</option>
      <option value="force">Force on</option>
      <option value="off">Off</option>
    </select>
  </div>
  <div id="piReport" style="margin:8px 0 12px"></div>
  <div class="row">
    <input type="file" id="editedFile" accept=".apk">
    <button id="btnUploadFinalize" class="primary">Upload modified base &amp; Finalize</button>
  </div>
  <div class="or">or path to modified base on device</div>
  <div class="row">
    <select id="editedCandidates"></select>
    <button id="btnRefreshEdited" class="btn" style="background:#303b49">Refresh</button>
  </div>
  <div class="row">
    <input type="text" id="editedPath" placeholder="/sdcard/Download/base.apk">
    <button id="btnPathFinalize">Finalize from path</button>
  </div>
  <div id="step3msg" class="msg"></div>
  <details>
    <summary>reseam log</summary>
    <pre id="logbox2" class="log"></pre>
  </details>
</section>

<section id="step4" class="card hidden">
  <h2>4 · Finalizing</h2>
  <div class="progress"><div class="spinner"></div><span id="progressText2"></span></div>
  <pre id="logbox3" class="log"></pre>
</section>

<section id="step5" class="card hidden">
  <h2>Done — patched output ready</h2>
  <div id="resultBanner" class="banner"></div>
  <div id="resultBody"></div>
  <div class="row" style="margin-top:14px">
    <a id="btnDownloadSingle" class="btn primary hidden">Download single APK</a>
    <a id="btnDownloadOut" class="btn">Download patched APKS</a>
    <button id="btnNewJob" style="background:#303b49">Start new job</button>
  </div>
</section>

<section id="errorCard" class="card errorcard hidden">
  <h2>Error</h2>
  <div id="errorMsg" class="banner error"></div>
  <pre id="errorLog" class="log"></pre>
  <div class="row" style="margin-top:10px">
    <button id="btnNewJob2" style="background:#303b49">Start new job</button>
  </div>
</section>

<section id="legalCard" class="card">
  <h2>License, source &amp; third-party notices</h2>
  <p style="margin:6px 0;color:#c3cedb;font-size:13.5px">
    PairIP Patcher / PairIPK Studio / PairIPPatcher portable ·
    Copyright (C) 2026–2027 itsnomy and PairIP Patcher contributors.
    This interface and the PairIP Patcher source are licensed under
    <b>AGPL-3.0-or-later</b>, with no warranty to the extent permitted by law.
  </p>
  <p style="margin:6px 0;color:#c3cedb;font-size:13.5px">
    Source and corresponding build scripts:
    <a href="https://github.com/itsnomy/pairip-patcher" style="color:var(--acc)">github.com/itsnomy/pairip-patcher</a>.
    Bundled Reseam and IdentityCrisis material remains under its upstream AGPL and Section 7 terms.
    PairIP Patcher is an independent modified workflow/packaging work and is not the original Reseam or IdentityCrisis release;
    the names “Reseam” and “Identity Crisis” are used only to identify upstream provenance and compatibility.
  </p>
  <p style="margin:6px 0;color:var(--dim);font-size:12.5px">
    Required attributions preserved in the notices include “Copyright (C) 2026 Reseam contributors”,
    “Copyright (C) 2026 Cossale and Reseam contributors”, and “Copyright (C) 2026 MadKarma”.
  </p>
  <div class="row">
    <a class="btn" href="/legal/license">AGPL-3.0 text</a>
    <a class="btn" href="/legal/notice">NOTICE / Section 7</a>
    <a class="btn" href="/legal/third-party">Third-party notices</a>
    <a class="btn" href="https://github.com/itsnomy/pairip-patcher">Source repository</a>
  </div>
</section>
</main>
<script>
const $ = id => document.getElementById(id);
let jobId = null, pollTimer = null, lastStage = null;

function show(id, on){ $(id).classList.toggle('hidden', !on); }
function setLog(el, lines){
  el.textContent = (lines || []).join('\n');
  el.scrollTop = el.scrollHeight;
}
function esc(s){
  return String(s == null ? '' : s).replace(/[&<>"']/g, c => ({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
}
function renderIntegrityReport(rep, mode){
  const box = $('piReport');
  box.textContent = '';
  if(!rep){
    const p = document.createElement('div');
    p.style.cssText = 'color:var(--dim);font-size:12.5px';
    p.textContent = 'Integrity scan report unavailable for this baseline.';
    box.appendChild(p);
    return;
  }
  const head = document.createElement('div');
  head.style.cssText = 'font-size:13px;line-height:1.5;margin-bottom:6px';
  head.textContent = rep.summary || '';
  box.appendChild(head);

  const meta = document.createElement('div');
  meta.style.cssText = 'font-size:12px;color:var(--dim);margin-bottom:6px';
  const c = rep.counts || {};
  meta.textContent = 'Detected: ' + (rep.detected || 'unknown') + ' · recommendation: ' + (rep.recommendation || 'leave')
    + ' · local parse: ' + (c.LOCAL_PARSE || 0) + ', local gate: ' + (c.LOCAL_GATE || 0)
    + ', backend-bound: ' + (c.BACKEND_BOUND || 0) + ', ambiguous: ' + (c.AMBIGUOUS || 0)
    + ' · finalize mode: ' + (mode || 'auto');
  box.appendChild(meta);

  const sites = rep.sites || [];
  if(sites.length){
    const det = document.createElement('details');
    const sum = document.createElement('summary');
    sum.style.cssText = 'font-size:12px;color:var(--dim);cursor:pointer';
    sum.textContent = 'Evidence sites (' + (rep.site_count || sites.length) + ')';
    det.appendChild(sum);
    const ul = document.createElement('ul');
    ul.style.cssText = 'margin:6px 0 0;padding-left:18px;font-size:11.5px;color:var(--dim);line-height:1.55';
    for(const s of sites.slice(0, 20)){
      const li = document.createElement('li');
      const target = (s.class || '') + '->' + (s.method || '') + (s.proto || '');
      li.textContent = '[' + (s.kind || '') + (s.can_patch ? ', patchable' : '') + '] ' + (target !== '->' ? target + ' — ' : '') + (s.reason || '');
      ul.appendChild(li);
    }
    det.appendChild(ul);
    box.appendChild(det);
  }
}
async function getJSON(url, opts){
  const r = await fetch(url, opts);
  let j = null;
  try { j = await r.json(); } catch(e) {}
  if(!r.ok){ throw new Error((j && (j.error || j.message)) || ('HTTP ' + r.status)); }
  return j;
}
async function loadCandidates(selId, kind){
  const sel = $(selId);
  sel.innerHTML = '<option value="">Loading…</option>';
  try {
    const j = await getJSON('/api/candidates?kind=' + kind);
    sel.innerHTML = '';
    if(!j.items.length){
      sel.innerHTML = '<option value="">(no files found)</option>';
      return;
    }
    for(const it of j.items){
      const o = document.createElement('option');
      o.value = it.path;
      o.textContent = it.path + '  ·  ' + (it.size/1048576).toFixed(1) + ' MB';
      sel.appendChild(o);
    }
  } catch(e) {
    sel.innerHTML = '<option value="">scan failed</option>';
  }
}
function resetUI(){
  jobId = null; lastStage = null; localStorage.removeItem('pairipk_job');
  if(pollTimer){ clearTimeout(pollTimer); pollTimer = null; }
  ['step2','step3','step4','step5','errorCard'].forEach(id => show(id, false));
  show('step1', true);
  $('origFile').value = ''; $('editedFile').value = '';
  $('step1msg').textContent = ''; $('step3msg').textContent = ''; $('piReport').textContent = '';
  loadCandidates('origCandidates', 'apks');
  loadCandidates('editedCandidates', 'apk');
}
function render(job){
  const stageChanged = lastStage !== job.stage;
  lastStage = job.stage;
  if(job.pi_mode && stageChanged){
    $('piMode3').value = job.pi_mode;
    $('piMode1').value = job.pi_mode;
  }
  if(job.stage === 'running_reseam'){
    ['step3','step4','step5','errorCard'].forEach(id => show(id, false));
    show('step2', true);
    $('progressText').textContent = job.message || 'Running reseam…';
    setLog($('logbox'), job.log);
  } else if(job.stage === 'await_edit'){
    ['step2','step4','step5','errorCard'].forEach(id => show(id, false));
    show('step3', true);
    $('baseWorkPath').textContent = job.base_work_path || '';
    $('btnDownloadBase').href = '/api/base?id=' + encodeURIComponent(job.id);
    setLog($('logbox2'), job.log);
    renderIntegrityReport(job.integrity_report, job.pi_mode);
    loadCandidates('editedCandidates', 'apk');
  } else if(job.stage === 'finalizing'){
    ['step2','step3','step5','errorCard'].forEach(id => show(id, false));
    show('step4', true);
    $('progressText2').textContent = job.message || 'Finalizing…';
    setLog($('logbox3'), job.log);
  } else if(job.stage === 'done'){
    ['step2','step3','step4','errorCard'].forEach(id => show(id, false));
    show('step5', true);
    const r = job.result || {};
    const s = r.single || null;
    $('resultBanner').textContent = s
      ? 'IdentityCrisis runtime delta verified: the single APK reconstructs the pristine original base byte-for-byte (splits merged, one signer).'
      : 'IdentityCrisis runtime delta verified: reconstructed original base is byte-identical to the pristine input.';
    const changed = (r.changed || []);
    const splitRows = (r.split_verifications || []).map(sv => `<span class="badge">${sv.split} ✓</span>`).join('');
    let singleRows = '';
    if (s) {
      const ms = s.merge_stats || {};
      singleRows = `
        <tr><td>Single APK</td><td><code>${s.output_shared || ''}</code></td></tr>
        <tr><td>Single size / MD5</td><td>${(s.output_size||0).toLocaleString()} bytes · <code>${s.output_md5 || ''}</code></td></tr>
        <tr><td>Single delta rebuild</td><td>${s.delta_verify || ''} (${(s.delta_bytes||0).toLocaleString()} byte delta)</td></tr>
        <tr><td>Merged splits</td><td>${ms.res_entries_added || 0} res + ${ms.lib_entries_added || 0} lib + ${ms.asset_entries_added || 0} assets entries · manifest split attrs stripped: ${ms.manifest_attrs_removed || 0}</td></tr>`;
    } else if (r.single_error) {
      singleRows = `<tr><td>Single APK</td><td style="color:#ff9b9b">failed: ${r.single_error}</td></tr>`;
    }
    const pi = r.integrity || null;
    const piRow = pi
      ? `<tr><td>Play Integrity</td><td>${esc(pi.summary || '')} <span class="badge">${esc(pi.mode || 'auto')}</span></td></tr>`
      : '';
    $('resultBody').innerHTML = `
      <table class="kv">
        <tr><td>APKS output</td><td><code>${r.output_shared || ''}</code></td></tr>
        <tr><td>APKS size / MD5</td><td>${(r.output_size||0).toLocaleString()} bytes · <code>${r.output_md5 || ''}</code></td></tr>
        ${singleRows}
        <tr><td>Signer</td><td><span class="badge">${r.signer_source === 'custom' ? 'imported key' : 'built-in key'}</span><code>${r.cert_sha256 || ''}</code> (base, splits, and single APK match)</td></tr>
        <tr><td>DEX/entry changes</td><td>${changed.length ? changed.map(x => '<code>'+esc(x)+'</code>').join(' ') : '(none detected vs reseam base)'}</td></tr>
        ${piRow}
        <tr><td>APKS delta rebuild</td><td>base: ${r.base_delta_result || ''}<br>splits: ${splitRows || '(none)'}</td></tr>
        <tr><td>Components</td><td>base.apk${(r.splits||[]).length ? ' + ' + r.splits.join(' + ') : ''}</td></tr>
      </table>`;
    $('btnDownloadOut').href = '/api/download?id=' + encodeURIComponent(job.id);
    if (s) {
      $('btnDownloadSingle').classList.remove('hidden');
      $('btnDownloadSingle').href = '/api/download?id=' + encodeURIComponent(job.id) + '&which=single';
    } else {
      $('btnDownloadSingle').classList.add('hidden');
    }
  } else if(job.stage === 'error'){
    ['step2','step3','step4','step5'].forEach(id => show(id, false));
    show('errorCard', true);
    $('errorMsg').textContent = job.error || job.message || 'Unknown error';
    setLog($('errorLog'), job.log);
  }
}
async function poll(){
  if(!jobId) return;
  try {
    const job = await getJSON('/api/job?id=' + encodeURIComponent(jobId));
    render(job);
    if(job.stage === 'running_reseam' || job.stage === 'finalizing'){
      pollTimer = setTimeout(poll, 700);
    }
  } catch(e) {
    pollTimer = setTimeout(poll, 1500);
  }
}
function attachJob(id){
  jobId = id;
  localStorage.setItem('pairipk_job', id);
  show('step1', false);
  poll();
}
async function startUpload(){
  const f = $('origFile').files[0];
  if(!f){ $('step1msg').textContent = 'Choose an .apks file first.'; return; }
  $('step1msg').textContent = 'Uploading ' + f.name + '…';
  $('btnUploadStart').disabled = true;
  try {
    const j = await getJSON('/api/start?name=' + encodeURIComponent(f.name) + '&pi=' + encodeURIComponent($('piMode1').value), { method:'POST', body: f });
    $('step1msg').textContent = '';
    attachJob(j.id);
  } catch(e) {
    $('step1msg').textContent = 'Start failed: ' + e.message;
  } finally { $('btnUploadStart').disabled = false; }
}
async function startPath(){
  const p = $('origPath').value.trim() || $('origCandidates').value;
  if(!p){ $('step1msg').textContent = 'Pick a candidate or type a path.'; return; }
  $('step1msg').textContent = 'Starting job…';
  $('btnPathStart').disabled = true;
  try {
    const j = await getJSON('/api/start?path=' + encodeURIComponent(p) + '&pi=' + encodeURIComponent($('piMode1').value), { method:'POST' });
    $('step1msg').textContent = '';
    attachJob(j.id);
  } catch(e) {
    $('step1msg').textContent = 'Start failed: ' + e.message;
  } finally { $('btnPathStart').disabled = false; }
}
async function finalizeUpload(){
  const f = $('editedFile').files[0];
  if(!f){ $('step3msg').textContent = 'Choose the modified base.apk first.'; return; }
  $('step3msg').textContent = 'Uploading modified base (' + (f.size/1048576).toFixed(1) + ' MB)…';
  $('btnUploadFinalize').disabled = true;
  try {
    await getJSON('/api/finalize?id=' + encodeURIComponent(jobId) + '&name=' + encodeURIComponent(f.name) + '&pi=' + encodeURIComponent($('piMode3').value), { method:'POST', body: f });
    $('step3msg').textContent = '';
    show('step3', false);
    poll();
  } catch(e) {
    $('step3msg').textContent = 'Finalize failed: ' + e.message;
  } finally { $('btnUploadFinalize').disabled = false; }
}
async function finalizePath(){
  const p = $('editedPath').value.trim() || $('editedCandidates').value;
  if(!p){ $('step3msg').textContent = 'Pick the modified base.apk or type its path.'; return; }
  $('step3msg').textContent = 'Starting finalize…';
  $('btnPathFinalize').disabled = true;
  try {
    await getJSON('/api/finalize?id=' + encodeURIComponent(jobId) + '&path=' + encodeURIComponent(p) + '&pi=' + encodeURIComponent($('piMode3').value), { method:'POST' });
    $('step3msg').textContent = '';
    show('step3', false);
    poll();
  } catch(e) {
    $('step3msg').textContent = 'Finalize failed: ' + e.message;
  } finally { $('btnPathFinalize').disabled = false; }
}
function formatFingerprint(hex){
  if(!hex) return 'unreadable key/certificate pair';
  return String(hex).toUpperCase().match(/.{1,2}/g).join(':');
}
function fileToBase64(file){
  return new Promise((resolve, reject) => {
    const r = new FileReader();
    r.onload = () => {
      const s = String(r.result || '');
      const i = s.indexOf(',');
      resolve(i >= 0 ? s.slice(i + 1) : s);
    };
    r.onerror = () => reject(r.error || new Error('file read failed'));
    r.readAsDataURL(file);
  });
}
async function loadSigningKey(){
  try {
    const j = await getJSON('/api/signing-key');
    const custom = j.source === 'custom';
    $('keySource').textContent = custom ? 'Custom imported key' : 'Built-in reseam key';
    $('keyCustomTag').classList.toggle('hidden', !custom);
    $('keyFp').textContent = formatFingerprint(j.cert_sha256);
    $('keyFp').title = (j.key_path || '') + '  ·  ' + (j.cert_path || '');
    $('keyPaths').textContent = (j.key_path || '') + '  ·  ' + (j.cert_path || '');
    $('btnResetKey').classList.toggle('hidden', !j.custom_present);
  } catch(e) {
    $('keySource').textContent = 'Status unavailable';
    $('keyFp').textContent = e.message;
  }
}
async function importSigningKey(){
  const kf = $('keyFile').files[0];
  const cf = $('certFile').files[0];
  const msg = $('keyMsg');
  if(!kf || !cf){
    msg.style.color = 'var(--warn)';
    msg.textContent = 'Choose both the .pk8 private key and matching .der certificate.';
    return;
  }
  if(kf.size > 65536 || cf.size > 65536){
    msg.style.color = 'var(--err)';
    msg.textContent = 'Key/certificate is larger than 64 KB; use compact DER files.';
    return;
  }
  msg.style.color = 'var(--dim)';
  msg.textContent = 'Validating and importing…';
  $('btnImportKey').disabled = true;
  try {
    const [key_b64, cert_b64] = await Promise.all([fileToBase64(kf), fileToBase64(cf)]);
    await getJSON('/api/signing-key/import', {
      method: 'POST',
      headers: {'Content-Type': 'application/json'},
      body: JSON.stringify({key_b64, cert_b64})
    });
    msg.style.color = 'var(--ok)';
    msg.textContent = 'Imported and validated. New base/split signing uses this key.';
    $('keyFile').value = '';
    $('certFile').value = '';
    await loadSigningKey();
  } catch(e) {
    msg.style.color = 'var(--err)';
    msg.textContent = 'Import failed: ' + e.message;
    await loadSigningKey();
  } finally {
    $('btnImportKey').disabled = false;
  }
}
async function resetSigningKey(){
  if(!window.confirm('Remove the imported key and restore the built-in signing key?')) return;
  const msg = $('keyMsg');
  msg.style.color = 'var(--dim)';
  msg.textContent = 'Restoring built-in key…';
  try {
    await getJSON('/api/signing-key/reset', {method: 'POST'});
    msg.style.color = 'var(--ok)';
    msg.textContent = 'Built-in key restored.';
    await loadSigningKey();
  } catch(e) {
    msg.style.color = 'var(--err)';
    msg.textContent = 'Reset failed: ' + e.message;
  }
}
$('btnImportKey').onclick = importSigningKey;
$('btnResetKey').onclick = resetSigningKey;
$('btnUploadStart').onclick = startUpload;
$('btnPathStart').onclick = startPath;
$('btnRefreshCands').onclick = () => loadCandidates('origCandidates', 'apks');
$('btnRefreshEdited').onclick = () => loadCandidates('editedCandidates', 'apk');
$('btnUploadFinalize').onclick = finalizeUpload;
$('btnPathFinalize').onclick = finalizePath;
$('btnNewJob').onclick = resetUI;
$('btnNewJob2').onclick = resetUI;
$('piMode1').addEventListener('change', () => {
  $('piMode3').value = $('piMode1').value;
  try { localStorage.setItem('pairipk_pi', $('piMode1').value); } catch(e) {}
});
$('piMode3').addEventListener('change', () => {
  $('piMode1').value = $('piMode3').value;
  try { localStorage.setItem('pairipk_pi', $('piMode3').value); } catch(e) {}
});
$('btnCopyPath').onclick = async () => {
  const t = $('baseWorkPath').textContent;
  try { await navigator.clipboard.writeText(t); $('step3msg').textContent = 'Path copied.'; }
  catch(e) { $('step3msg').textContent = t; }
};
window.addEventListener('load', async () => {
  try {
    const savedPi = localStorage.getItem('pairipk_pi');
    if(savedPi === 'auto' || savedPi === 'force' || savedPi === 'off'){
      $('piMode1').value = savedPi;
      $('piMode3').value = savedPi;
    }
  } catch(e) {}
  loadSigningKey();
  loadCandidates('origCandidates', 'apks');
  loadCandidates('editedCandidates', 'apk');
  const saved = localStorage.getItem('pairipk_job');
  if(saved){
    try {
      const job = await getJSON('/api/job?id=' + encodeURIComponent(saved));
      show('step1', false);
      attachJob(saved);
    } catch(e) { localStorage.removeItem('pairipk_job'); }
  }
});
</script>
</body></html>
"""


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, fmt, *args):
        pass

    def send_bytes(self, code, body, ctype="application/octet-stream", headers=None):
        if isinstance(body, str):
            body = body.encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        if headers:
            for k, v in headers.items():
                self.send_header(k, v)
        self.end_headers()
        try:
            self.wfile.write(body)
        except BrokenPipeError:
            pass

    def send_json(self, code, obj):
        self.send_bytes(code, json.dumps(obj), "application/json; charset=utf-8")

    def send_file(self, path, download_name=None):
        path = Path(path)
        if not path.exists():
            self.send_json(404, {"error": "file not found"})
            return
        size = path.stat().st_size
        self.send_response(200)
        self.send_header("Content-Type", "application/octet-stream")
        self.send_header("Content-Length", str(size))
        self.send_header("Cache-Control", "no-store")
        if download_name:
            self.send_header("Content-Disposition", f'attachment; filename="{download_name}"')
        self.end_headers()
        try:
            with open(path, "rb") as f:
                while True:
                    b = f.read(1024 * 1024)
                    if not b:
                        break
                    self.wfile.write(b)
        except (BrokenPipeError, ConnectionResetError):
            pass

    def read_body_to_file(self, dest, cap=1500 * 1024 * 1024):
        try:
            length = int(self.headers.get("Content-Length", "0"))
        except ValueError:
            length = 0
        if length <= 0:
            raise ValueError("missing or empty upload body")
        if length > cap:
            raise ValueError("upload too large")
        remaining = length
        with open(dest, "wb") as f:
            while remaining > 0:
                chunk = self.rfile.read(min(1024 * 1024, remaining))
                if not chunk:
                    break
                f.write(chunk)
                remaining -= len(chunk)
        if remaining != 0:
            raise ValueError("upload truncated")
        return dest

    def read_body_to_bytes(self, cap=64 * 1024):
        try:
            length = int(self.headers.get("Content-Length", "0"))
        except ValueError:
            length = 0
        if length <= 0:
            return b""
        if length > cap:
            raise ValueError("body too large")
        return self.rfile.read(length)

    def do_GET(self):
        parsed = urllib.parse.urlparse(self.path)
        path = parsed.path
        qs = urllib.parse.parse_qs(parsed.query)
        try:
            if path == "/" or path == "/index.html":
                self.send_bytes(200, INDEX_HTML, "text/html; charset=utf-8")
                return
            if path == "/api/candidates":
                kind = (qs.get("kind") or ["apks"])[0]
                if kind not in ("apks", "apk"):
                    kind = "apks"
                self.send_json(200, {"items": scan_candidates(kind)})
                return
            if path == "/api/signing-key":
                self.send_json(200, signing_key_info())
                return
            if path.startswith("/legal/"):
                slug = urllib.parse.unquote(path.rsplit("/", 1)[-1])
                legal_path = LEGAL_DOCS.get(slug)
                if not legal_path or not legal_path.is_file():
                    self.send_json(404, {"error": "legal document not found"})
                    return
                self.send_bytes(
                    200,
                    legal_path.read_bytes(),
                    "text/plain; charset=utf-8",
                )
                return
            if path == "/api/job":
                jid = (qs.get("id") or [""])[0]
                with jobs_lock:
                    job = jobs.get(jid)
                if not job:
                    self.send_json(404, {"error": "job not found"})
                    return
                snap = job_snapshot(job)
                snap.pop("starter_path", None)
                self.send_json(200, snap)
                return
            if path == "/api/base":
                jid = (qs.get("id") or [""])[0]
                with jobs_lock:
                    job = jobs.get(jid)
                if not job or not job.get("reseam_base"):
                    self.send_json(404, {"error": "base not ready"})
                    return
                self.send_file(job["reseam_base"], "base.apk")
                return
            if path == "/api/download":
                jid = (qs.get("id") or [""])[0]
                with jobs_lock:
                    job = jobs.get(jid)
                if not job or not job.get("result"):
                    self.send_json(404, {"error": "output not ready"})
                    return
                r = job["result"]
                which = (qs.get("which") or [""])[0]
                if which == "single":
                    s = r.get("single")
                    if not s:
                        self.send_json(404, {"error": "single APK not available"})
                        return
                    out = Path(job["dir"]) / "out" / s["output_name"]
                    self.send_file(out, s["output_name"])
                    return
                out = Path(job["dir"]) / "out" / r["output_name"]
                self.send_file(out, r["output_name"])
                return
            self.send_json(404, {"error": "not found"})
        except Exception as e:
            self.send_json(500, {"error": str(e)})

    def do_POST(self):
        parsed = urllib.parse.urlparse(self.path)
        path = parsed.path
        qs = urllib.parse.parse_qs(parsed.query)
        try:
            if path == "/api/start":
                pi_mode = ((qs.get("pi") or ["auto"])[0] or "auto").strip().lower() or "auto"
                if pi_mode not in ("auto", "force", "off"):
                    self.send_json(400, {"error": "invalid pi parameter (expected auto, force, or off)"})
                    return
                if "path" in qs and qs["path"][0].strip():
                    src = Path(qs["path"][0].strip())
                    if not src.exists():
                        self.send_json(400, {"error": f"file not found: {src}"})
                        return
                    if src.is_dir():
                        if not any(p.suffix.lower() == ".apk" for p in src.iterdir() if p.is_file()):
                            self.send_json(400, {"error": f"directory has no .apk components: {src}"})
                            return
                    else:
                        try:
                            classify_file(src)
                        except Exception as e:
                            self.send_json(400, {"error": f"invalid input: {e}"})
                            return
                    name = src.name
                    job = new_job(name, src)
                    job_set(job, pi_mode=pi_mode)
                    threading.Thread(target=job_thread, args=(job,), daemon=True).start()
                    self.send_json(200, {"id": job["id"]})
                    return
                if "name" in qs:
                    name = Path(qs["name"][0]).name or "upload.apks"
                    jid = uuid.uuid4().hex[:10]
                    up_dir = JOBS_DIR / jid
                    up_dir.mkdir(parents=True, exist_ok=True)
                    dest = up_dir / "upload.bin"
                    self.read_body_to_file(dest)
                    try:
                        kind = classify_file(dest)
                    except Exception as e:
                        self.send_json(400, {"error": f"invalid input: {e}"})
                        return
                    job = new_job(name, dest)
                    job_set(job, pi_mode=pi_mode)
                    jdir = Path(job["dir"])
                    src_copy = jdir / ("source-upload.apk" if kind == "apk" else "source-upload.apks")
                    shutil.copyfile(dest, src_copy)
                    job["starter_path"] = str(src_copy)
                    shutil.rmtree(up_dir, ignore_errors=True)
                    threading.Thread(target=job_thread, args=(job,), daemon=True).start()
                    self.send_json(200, {"id": job["id"]})
                    return
                self.send_json(400, {"error": "provide path= or name="})
                return

            if path == "/api/finalize":
                jid = (qs.get("id") or [""])[0]
                with jobs_lock:
                    job = jobs.get(jid)
                if not job:
                    self.send_json(404, {"error": "job not found"})
                    return
                if job["stage"] != "await_edit":
                    self.send_json(409, {"error": f"job is not waiting for edited base (stage={job['stage']})"})
                    return
                if "pi" in qs and qs["pi"][0].strip():
                    pi_mode = qs["pi"][0].strip().lower()
                    if pi_mode not in ("auto", "force", "off"):
                        self.send_json(400, {"error": "invalid pi parameter (expected auto, force, or off)"})
                        return
                    job_set(job, pi_mode=pi_mode)
                jdir = Path(job["dir"])
                if "path" in qs and qs["path"][0].strip():
                    src = Path(qs["path"][0].strip())
                    if not src.exists() or not src.is_file():
                        self.send_json(400, {"error": f"file not found: {src}"})
                        return
                    edited = jdir / "edited-base.apk"
                    shutil.copyfile(src, edited)
                elif "name" in qs:
                    edited = jdir / "edited-base.apk"
                    self.read_body_to_file(edited)
                else:
                    self.send_json(400, {"error": "provide path= or name="})
                    return
                try:
                    if classify_file(edited) != "apk":
                        self.send_json(400, {"error": "attached file is not a single base.apk"})
                        return
                except Exception as e:
                    self.send_json(400, {"error": f"invalid base.apk: {e}"})
                    return
                job_set(job, stage="finalizing", message="Starting finalize…")
                threading.Thread(target=finalize_thread, args=(job, edited), daemon=True).start()
                self.send_json(200, {"ok": True})
                return

            if path == "/api/signing-key/import":
                raw = self.read_body_to_bytes(cap=256 * 1024)
                try:
                    payload = json.loads(raw.decode("utf-8"))
                    key_bytes = base64.b64decode(payload.get("key_b64") or "", validate=True)
                    cert_bytes = base64.b64decode(payload.get("cert_b64") or "", validate=True)
                except Exception:
                    self.send_json(400, {"error": "expected JSON with base64 key_b64 and cert_b64"})
                    return
                try:
                    import_signing_key(key_bytes, cert_bytes)
                except ValueError as e:
                    self.send_json(400, {"error": str(e)})
                    return
                self.send_json(200, signing_key_info())
                return

            if path == "/api/signing-key/reset":
                info = reset_signing_key()
                self.send_json(200, info)
                return

            self.send_json(404, {"error": "not found"})
        except Exception as e:
            try:
                self.send_json(500, {"error": str(e)})
            except Exception:
                pass


def open_browser(url):
    time.sleep(0.5)
    for cmd in (
        ["termux-open-url", url],
        ["am", "start", "-a", "android.intent.action.VIEW", "-d", url],
        [str(PREFIX / "bin" / "termux-am"), "start", "-a", "android.intent.action.VIEW", "-d", url],
    ):
        exe = find_bin(cmd[0])
        try:
            subprocess.run([exe] + cmd[1:], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=8)
            return
        except Exception:
            continue


def main():
    global server_url
    no_open = "--no-open" in sys.argv or PORTABLE or os.environ.get("PAIRIPK_NO_OPEN", "0") == "1"
    port = int(os.environ.get("PAIRIPK_PORT", "8787"))
    for i in range(1, len(sys.argv)):
        if sys.argv[i] == "--port" and i + 1 < len(sys.argv):
            port = int(sys.argv[i + 1])

    JOBS_DIR.mkdir(parents=True, exist_ok=True)
    ok, missing = ensure_tools(log=None)
    if not ok:
        print("[pairipk-ui] missing requirements:", file=sys.stderr)
        for m in missing:
            print("  -", m, file=sys.stderr)
        sys.exit(1)

    httpd = None
    for p in range(port, port + 30):
        try:
            httpd = ThreadingHTTPServer(("127.0.0.1", p), Handler)
            port = p
            break
        except OSError:
            continue
    if httpd is None:
        print("[pairipk-ui] could not bind a local port", file=sys.stderr)
        sys.exit(1)
    httpd.daemon_threads = True
    server_url = f"http://127.0.0.1:{port}/"
    print(f"[pairipk-ui] listening on {server_url}", flush=True)
    print("[pairipk-ui] open this URL in your browser (Ctrl+C here to stop)", flush=True)
    if not no_open:
        threading.Thread(target=open_browser, args=(server_url,), daemon=True).start()
    try:
        httpd.serve_forever()
    except KeyboardInterrupt:
        print("\n[pairipk-ui] stopped")
    finally:
        httpd.server_close()


if __name__ == "__main__":
    main()
