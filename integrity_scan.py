#!/usr/bin/env python3
# PairIP Patcher — on-device PairIP/IdentityCrisis workflow and portable builder
# Copyright (C) 2026-2027 itsnomy and PairIP Patcher contributors
# SPDX-License-Identifier: AGPL-3.0-or-later
#
# This file is part of PairIP Patcher. It is licensed under the GNU AGPL v3
# or later; see LICENSE and NOTICE. AGPL Section 7 terms for bundled Reseam
# and Identity Crisis material apply to that upstream material and are
# reproduced in NOTICE and THIRD_PARTY_NOTICES.md.

"""Play Integrity / SafetyNet local-check scanner and in-place DEX hooker.

Original PairIP Patcher component (independent of upstream Reseam / Identity
Crisis code; marked as modified/independent work per NOTICE Section 7(c)).

Roles:
  1. scan_apk(apk_path): read-only classification into
       LOCAL_PARSE   - token/verdict claims compared locally
       LOCAL_GATE    - local blocking action on integrity failure/exception
       BACKEND_BOUND - token string flows to a network/backend sink
       AMBIGUOUS     - indirect or unresolved integrity usage
  2. patch_apk(apk_path, mode): in-place DEX rewrite on a caller-owned working
     copy. Never modifies token() or token bytes and never adds/removes DEX pool
     IDs (string/type/proto/field/method counts and offsets unchanged, every
     code_item keeps its code_off, insns_size, and try/catch table).

Type-verifier-safe rewrite primitives only:
  - `goto_bypass`: replace a 2-unit `if-*` (format 22t) with `goto/16` (format 20t,
    also 2 units) to one of that branch's OWN two original successors. Both
    successors already receive the exact register state at `pos` on that edge,
    so target types and register widths remain valid, and no instruction start
    position changes.
  - `force_true`: replace a 1-unit `move-result vR` (immediately preceded by a
    verdict-comparison `invoke-*` and immediately followed by `return vR`) with
    a 1-unit `const/4 vR, 0x1`. Width and boundaries are unchanged, `vR` remains
    defined as an int on every incoming path (the invoke result is simply
    ignored, which is legal Dalvik), and no pool IDs are needed.
  - `nop_block`: replace a 3-unit void-returning blocking `invoke-*` with three
    NOPs only when the next instruction is not `move-result*` and positions
    `pos+1` and `pos+2` are neither branch targets nor catch-handler entries
    (so only NOP interiors are introduced and every original boundary remains).

DEX SHA-1 signature and Adler-32 checksum are refreshed via Dex.finalize().
"""
import struct
import zipfile
from pathlib import Path

from dex_patch import Dex, DexError

# ---------------------------------------------------------------------------
# Integrity API surface and local verdict indicators
# ---------------------------------------------------------------------------

PI_MANAGER = "Lcom/google/android/play/core/integrity/IntegrityManager;"
PI_FACTORY = "Lcom/google/android/play/core/integrity/IntegrityManagerFactory;"
PI_RESP = "Lcom/google/android/play/core/integrity/IntegrityTokenResponse;"
SN_CLIENT = "Lcom/google/android/gms/safetynet/SafetyNetClient;"
SN_ATTEST_RESP = "Lcom/google/android/gms/safetynet/SafetyNetApi$AttestationResponse;"
GMS_TASK = "Lcom/google/android/gms/tasks/Task;"

INTEGRITY_PKG_MARKERS = (
    "com.google.android.play.core.integrity",
    "IntegrityTokenRequest",
    "IntegrityTokenResponse",
    "com.google.android.gms.safetynet",
    "SafetyNetClient",
)

POSITIVE_VERDICT_STRINGS = frozenset({
    "PLAY_RECOGNIZED",
    "MEETS_DEVICE_INTEGRITY",
    "MEETS_STRONG_INTEGRITY",
    "MEETS_BASIC_INTEGRITY",
    "LICENSED",
})

VERDICT_CLAIM_KEYS = frozenset({
    "appRecognitionVerdict",
    "deviceRecognitionVerdict",
    "appLicensingVerdict",
    "ctsProfileMatch",
    "basicIntegrity",
    "isValidSignature",
})

BOOL_CLAIM_KEYS = frozenset({"ctsProfileMatch", "basicIntegrity", "isValidSignature"})

# Strings that plausibly indicate app-side reflective loading or local verdict checks,
# excluding Play Core's own AIDL interface descriptors and Request/Response toString() literals.
REFL_MARKER_STRINGS = frozenset({
    "com.google.android.play.core.integrity.IntegrityManager",
    "com.google.android.play.core.integrity.IntegrityManagerFactory",
    "com.google.android.play.core.integrity.IntegrityTokenResponse",
    "com.google.android.play.core.integrity.IntegrityTokenRequest",
    "com.google.android.gms.safetynet.SafetyNetClient",
    "requestIntegrityToken",
})

# ---------------------------------------------------------------------------
# Dalvik instruction widths and decoding
# ---------------------------------------------------------------------------

_INVOKE_OPCODES = frozenset((0x6E, 0x6F, 0x70, 0x71, 0x72, 0x74, 0x75, 0x76, 0x77, 0x78))
# Opcodes whose second code unit is a method_id index (excludes invoke-custom/polymorphic
# where operand is a call_site or proto; polymorphic invoke-*/polymorphic 0xFA/0xFB
# reference method_id in unit 1 too — handled separately by width 4).
_INVOKE_METHOD_OPS = frozenset((
    0x6E, 0x6F, 0x70, 0x71, 0x72, 0x74, 0x75, 0x76, 0x77, 0x78, 0xFA, 0xFB,
))
_MOVE_OBJECT_OPS = frozenset((0x07, 0x08, 0x09))
_MOVE_RESULT_OBJECT = 0x0C
_MOVE_RESULT_ANY = frozenset((0x0A, 0x0B, 0x0C))
_IF_OPS = frozenset(range(0x32, 0x3E))
_INVALID_OPS = frozenset(
    list(range(0x3E, 0x44)) + [0x73, 0x79, 0x7A] + list(range(0xE3, 0xFA))
)


def _build_width_table():
    w = [1] * 256
    for op in (0x03, 0x06, 0x09):  # move*/16
        w[op] = 3
    w[0x13] = w[0x15] = w[0x16] = w[0x19] = 2
    w[0x14] = w[0x17] = 3
    w[0x18] = 5
    w[0x1A] = w[0x1C] = w[0x1F] = w[0x20] = w[0x22] = w[0x23] = 2
    w[0x1B] = w[0x24] = w[0x25] = w[0x26] = 3
    w[0x29] = 2
    w[0x2A] = w[0x2B] = w[0x2C] = 3
    for op in range(0x2D, 0x3E):  # cmp-*, if-*
        w[op] = 2
    for op in range(0x44, 0x6E):  # aget/aput/iget/iput/sget/sput
        w[op] = 2
    for op in (0x02, 0x05, 0x08):  # move*/from16
        w[op] = 2
    for op in (0x6E, 0x6F, 0x70, 0x71, 0x72, 0x74, 0x75, 0x76, 0x77, 0x78):
        w[op] = 3
    for op in range(0x90, 0xB0):  # binop 23x
        w[op] = 2
    for op in range(0xD0, 0xE3):  # binop/lit16, binop/lit8
        w[op] = 2
    w[0xFA] = w[0xFB] = 4          # invoke-*/polymorphic
    w[0xFC] = w[0xFD] = 3          # invoke-custom(/range)
    w[0xFE] = w[0xFF] = 2          # const-method-handle / const-method-type
    return w


_WIDTH = _build_width_table()


def _s16(v):
    v &= 0xFFFF
    return v - 0x10000 if v & 0x8000 else v


def _s8(v):
    v &= 0xFF
    return v - 0x100 if v & 0x80 else v


def _s32(lo, hi):
    v = (lo & 0xFFFF) | ((hi & 0xFFFF) << 16)
    return v - 0x100000000 if v & 0x80000000 else v


def _read_uleb(b, off):
    result = 0
    shift = 0
    while True:
        if off >= len(b):
            raise DexError("truncated uleb128")
        byte = b[off]
        off += 1
        result |= (byte & 0x7F) << shift
        if not (byte & 0x80):
            return result, off
        shift += 7
        if shift > 35:
            raise DexError("uleb128 too long")


def _read_sleb(b, off):
    result = 0
    shift = 0
    while True:
        if off >= len(b):
            raise DexError("truncated sleb128")
        byte = b[off]
        off += 1
        result |= (byte & 0x7F) << shift
        shift += 7
        if not (byte & 0x80):
            if shift < 64 and (byte & 0x40):
                result -= (1 << shift)
            return result, off
        if shift > 35:
            raise DexError("sleb128 too long")


def decode_instructions(b, code_off):
    """Strictly decode a code_item.

    Returns (header, insns, units, starts):
      header = (registers, ins_size, outs_size, tries_size, insns_size, insns_off)
      insns  = [(pos_units, op, width_units), ...]
      units  = [u16, ...]
      starts = set of valid instruction start unit offsets.
    """
    if code_off <= 0 or code_off + 16 > len(b):
        raise DexError("code_off out of range")
    registers, ins_size, outs_size, tries_size, _dbg, insns_size = struct.unpack_from(
        "<HHHHII", b, code_off
    )
    insns_off = code_off + 16
    if insns_size == 0 or insns_off + insns_size * 2 > len(b):
        raise DexError("insns size out of range")
    units = list(struct.unpack_from("<%dH" % insns_size, b, insns_off))
    insns = []
    starts = set()
    pos = 0
    wtab = _WIDTH
    invalid = _INVALID_OPS
    while pos < insns_size:
        u0 = units[pos]
        op = u0 & 0xFF
        if op in invalid:
            raise DexError(f"reserved opcode 0x{op:02x} at {pos}")
        if op == 0x00:
            hi = u0 >> 8
            if hi == 0:
                width = 1
            elif hi == 0x01:
                if pos + 2 > insns_size:
                    raise DexError("truncated packed-switch header")
                width = 4 + 2 * units[pos + 1]
            elif hi == 0x02:
                if pos + 2 > insns_size:
                    raise DexError("truncated sparse-switch header")
                width = 2 + 4 * units[pos + 1]
            elif hi == 0x03:
                if pos + 4 > insns_size:
                    raise DexError("truncated fill-array header")
                ew = units[pos + 1]
                size = units[pos + 2] | (units[pos + 3] << 16)
                width = 4 + ((ew * size + 1) >> 1)
            else:
                raise DexError(f"bad nop pseudo-op 0x{hi:02x}")
        else:
            width = wtab[op]
        if width <= 0 or pos + width > insns_size:
            raise DexError("instruction crosses insns_size")
        starts.add(pos)
        insns.append((pos, op, width))
        pos += width
    return (registers, ins_size, outs_size, tries_size, insns_size, insns_off), insns, units, starts


def parse_tries(b, code_off, header, starts):
    """Return (tries, handler_addrs) with strict instruction-boundary checks.

    Per DEX format and verified against D8 output, try_item.handler_off is a byte
    offset from list_start (the start of encoded_catch_handler_list, including
    its size uleb) to the start of the corresponding encoded_catch_handler.
    """
    _registers, _ins, _outs, tries_size, insns_size, _insns_off = header
    if tries_size == 0:
        return [], set()
    tries_off = code_off + 16 + insns_size * 2
    if tries_off % 4:
        tries_off += 2
    list_start = tries_off + tries_size * 8
    if list_start > len(b):
        raise DexError("tries table out of range")
    raw_tries = [
        struct.unpack_from("<IHH", b, tries_off + i * 8) for i in range(tries_size)
    ]
    n_lists, p = _read_uleb(b, list_start)
    abs_map = {}
    for _idx in range(n_lists):
        abs_off = p
        sz, p = _read_sleb(b, p)
        entries = []
        count = sz if sz > 0 else -sz
        for _ in range(count):
            _type_idx, p = _read_uleb(b, p)
            addr, p = _read_uleb(b, p)
            entries.append(addr)
        if sz <= 0:
            addr, p = _read_uleb(b, p)
            entries.append(addr)
        abs_map[abs_off] = entries

    out = []
    handler_addrs = set()
    for start_addr, insn_count, handler_off in raw_tries:
        if insn_count == 0 or start_addr + insn_count > insns_size:
            raise DexError("invalid try range")
        cand = abs_map.get(list_start + handler_off)
        if cand is None:
            raise DexError("try handler_off does not match handler list")
        valid_entries = []
        for a in cand:
            if not (0 <= a < insns_size) or a not in starts:
                raise DexError("handler address not on instruction boundary")
            valid_entries.append(a)
            handler_addrs.add(a)
        out.append((start_addr, insn_count, tuple(valid_entries)))
    return tuple(out), frozenset(handler_addrs)


# ---------------------------------------------------------------------------
# Operand helpers
# ---------------------------------------------------------------------------

def insn_regs_for_invoke(op, units, pos):
    u0 = units[pos]
    if 0x74 <= op <= 0x78:
        count = (u0 >> 8) & 0xFF
        start = units[pos + 2]
        if count > 128 or start + count > 65536:
            return []
        return list(range(start, start + count))
    count = (u0 >> 12) & 0xF
    if count > 5:
        return []
    g = (u0 >> 8) & 0xF
    packed = units[pos + 2]
    regs = [
        packed & 0xF,
        (packed >> 4) & 0xF,
        (packed >> 8) & 0xF,
        (packed >> 12) & 0xF,
        g,
    ]
    return regs[:count]


def const_string_index(op, units, pos):
    if op == 0x1A:
        return units[pos + 1], (units[pos] >> 8) & 0xFF
    if op == 0x1B:
        return units[pos + 1] | (units[pos + 2] << 16), (units[pos] >> 8) & 0xFF
    return None, None


def branch_target(op, units, pos):
    if 0x32 <= op <= 0x3D:
        return pos + _s16(units[pos + 1])
    if op == 0x28:
        return pos + _s8(units[pos] >> 8)
    if op in (0x29, 0x2A):
        return pos + _s16(units[pos + 1]) if op == 0x29 else pos + _s32(units[pos + 1], units[pos + 2])
    return None


def _switch_targets(units, pos, op):
    tgt = pos + _s32(units[pos + 1], units[pos + 2])
    if tgt < 0 or tgt + 2 > len(units):
        return []
    ident = units[tgt]
    size = units[tgt + 1]
    out = []
    if op == 0x2B and ident == 0x0100:
        if size > 4096 or tgt + 4 + 2 * size > len(units):
            return []
        for k in range(size):
            out.append(pos + _s32(units[tgt + 4 + 2 * k], units[tgt + 5 + 2 * k]))
    elif op == 0x2C and ident == 0x0200:
        # header: ident(1) + size(1); then keys u4[size] (2*size units); then targets u4[size]
        if size > 4096 or tgt + 2 + 4 * size > len(units):
            return []
        base = tgt + 2 + 2 * size
        for k in range(size):
            out.append(pos + _s32(units[base + 2 * k], units[base + 2 * k + 1]))
    return out


def _move_object_regs(op, units, pos):
    u0 = units[pos]
    if op == 0x07:
        return (u0 >> 8) & 0xF, (u0 >> 12) & 0xF
    if op == 0x08:
        return (u0 >> 8) & 0xFF, units[pos + 1]
    return units[pos + 1], units[pos + 2]


# ---------------------------------------------------------------------------
# Pool classification
# ---------------------------------------------------------------------------

def _is_network_sink(cls, name, proto):
    if cls.startswith(("Lokhttp3/", "Lretrofit2/", "Lcom/android/volley/",
                       "Lorg/apache/http/", "Lio/ktor/", "Ljava/net/http/")):
        return True
    if cls in ("Ljava/net/HttpURLConnection;", "Ljava/net/URLConnection;"):
        return name in ("connect", "getOutputStream", "setRequestMethod",
                        "setDoOutput", "openConnection")
    if cls == "Ljava/net/URL;" and name in ("openConnection", "openStream"):
        return True
    if cls in ("Ljava/io/OutputStream;", "Ljava/io/DataOutputStream;",
               "Ljava/io/BufferedOutputStream;", "Ljava/io/OutputStreamWriter;",
               "Ljava/io/Writer;") and name.startswith("write"):
        return True
    if cls == "Ljava/io/PrintWriter;" and name in ("write", "print", "println"):
        return True
    if cls == "Landroid/webkit/WebView;" and name in ("loadUrl", "postUrl", "evaluateJavascript"):
        return True
    if cls.startswith("Landroid/webkit/") and name == "addJavascriptInterface":
        return True
    return False


def _is_block_method(cls, name, proto):
    if (cls, name, proto) in (
        ("Ljava/lang/System;", "exit", "(I)V"),
        ("Ljava/lang/Runtime;", "exit", "(I)V"),
        ("Landroid/os/Process;", "killProcess", "(I)V"),
    ):
        return True
    if proto != "()V":
        return False
    if name in ("finishAffinity", "finishAndRemoveTask", "finishAfterTransition"):
        return True
    if name == "finish" and (cls == "Landroid/app/Activity;" or cls.endswith("Activity;")):
        return True
    if name == "show" and cls.endswith("Dialog;"):
        return True
    return False


def _is_parse_call(cls, name):
    if cls == "Ljava/lang/String;" and name == "split":
        return True
    if cls == "Landroid/util/Base64;" and name == "decode":
        return True
    return cls in ("Lorg/json/JSONObject;", "Lorg/json/JSONArray;") and name in (
        "<init>", "getString", "optString", "getBoolean", "optBoolean",
        "getJSONArray", "getJSONObject", "get", "opt", "has",
    )


_CMP_METHODS = frozenset(("equals", "equalsIgnoreCase", "contentEquals"))


def _is_cmp_call(cls, name):
    return cls == "Ljava/lang/String;" and name in _CMP_METHODS


_SDK_INTERNAL_PREFIXES = (
    "Lcom/google/android/play/core/",
    "Lcom/google/android/gms/",
    "Lcom/google/firebase/",
    "Lcom/appsflyer/",
)


def _is_sdk_internal_cls(cls):
    return cls.startswith(_SDK_INTERNAL_PREFIXES)


def _is_app_method_cls(cls):
    return not cls.startswith((
        "Ljava/", "Landroid/", "Landroidx/", "Lkotlin/", "Ljavax/", "Lorg/json/",
        "Lorg/apache/", "Lcom/google/android/play/core/", "Lcom/google/android/gms/",
        "Lcom/google/android/material/", "Lcom/appsflyer/",
    ))


def _string_transform_call(cls, name):
    if cls == "Ljava/lang/String;" and name in (
        "concat", "substring", "trim", "replace", "toLowerCase", "toUpperCase",
        "intern", "getBytes", "toCharArray",
    ):
        return True
    if cls == "Ljava/lang/StringBuilder;" and name in ("append", "toString"):
        return True
    return False


def _callee_seed_regs(ent, arg_indices):
    """Map tainted invoke-register indices to callee ins registers.

    Both invoke argument lists and the callee `ins` block count 16-bit register
    words in identical order (including both words of J/D and `this` at slot 0
    for instance methods), so word index k maps directly to ins_base + k.
    """
    c_base = ent.header[0] - ent.header[1]
    ins_size = ent.header[1]
    return {c_base + k for k in arg_indices if 0 <= k < ins_size}


class PoolIndex:
    def __init__(self, dex):
        self.dex = dex
        self.pi_req_mids = set()
        self.token_mids = set()
        self.factory_mids = set()
        self.network_mids = set()
        self.block_void_mids = set()
        self.parse_mids = set()
        self.json_bool_mids = set()
        self.json_string_mids = set()
        self.add_fail_mids = set()
        self.pi_string_idxs = set()
        self.refl_string_idxs = set()
        self.verdict_val_str_idxs = set()
        self.verdict_key_str_idxs = set()
        self.bool_key_str_idxs = set()
        self.base64_decode_mids = set()
        self.string_init_bytes_mids = set()
        self.json_init_str_mids = set()
        self.pi_present = False
        self.sn_present = False

        for mid, (cls, name, proto) in enumerate(dex.methods):
            if cls == PI_MANAGER and name == "requestIntegrityToken":
                self.pi_req_mids.add(mid)
                self.pi_present = True
            elif cls == SN_CLIENT and name == "attest":
                self.pi_req_mids.add(mid)
                self.sn_present = True
            elif cls == PI_RESP and name == "token":
                self.token_mids.add(mid)
                self.pi_present = True
            elif cls == SN_ATTEST_RESP and name == "getJws":
                self.token_mids.add(mid)
                self.sn_present = True
            elif cls == PI_FACTORY and name == "create":
                self.factory_mids.add(mid)
            if _is_network_sink(cls, name, proto):
                self.network_mids.add(mid)
            if _is_block_method(cls, name, proto):
                self.block_void_mids.add(mid)
            if _is_parse_call(cls, name):
                self.parse_mids.add(mid)
            if cls == "Lorg/json/JSONObject;" and name in ("getBoolean", "optBoolean"):
                self.json_bool_mids.add(mid)
            if cls == "Lorg/json/JSONObject;" and name in ("getString", "optString"):
                self.json_string_mids.add(mid)
            if name == "addOnFailureListener" and cls == GMS_TASK:
                self.add_fail_mids.add(mid)
            if cls == "Landroid/util/Base64;" and name == "decode":
                self.base64_decode_mids.add(mid)
            if cls == "Ljava/lang/String;" and name == "<init>" and proto.startswith("([B"):
                self.string_init_bytes_mids.add(mid)
            if cls == "Lorg/json/JSONObject;" and name == "<init>" and proto == "(Ljava/lang/String;)V":
                self.json_init_str_mids.add(mid)

        for sidx, s in enumerate(dex.strings):
            if any(m in s for m in INTEGRITY_PKG_MARKERS):
                self.pi_string_idxs.add(sidx)
                if "play.core.integrity" in s or "IntegrityToken" in s:
                    self.pi_present = True
                if "safetynet" in s.lower():
                    self.sn_present = True
            if s in POSITIVE_VERDICT_STRINGS:
                self.verdict_val_str_idxs.add(sidx)
            if s in VERDICT_CLAIM_KEYS:
                self.verdict_key_str_idxs.add(sidx)
            if s in BOOL_CLAIM_KEYS:
                self.bool_key_str_idxs.add(sidx)
            if s in REFL_MARKER_STRINGS:
                self.refl_string_idxs.add(sidx)

    def method_info(self, mid):
        if 0 <= mid < len(self.dex.methods):
            return self.dex.methods[mid]
        return ("", "", "")


# ---------------------------------------------------------------------------
# MethodEntry and CFG / taint analysis
# ---------------------------------------------------------------------------

class MethodEntry:
    __slots__ = (
        "dex_name", "dex", "cls", "name", "proto", "code_off", "method_idx",
        "access", "header", "insns", "units", "starts", "tries", "handler_addrs",
        "pos_to_i", "succs", "branch_targets", "const_in",
    )

    def __init__(self, dex_name, dex, cls_name, mname, mproto, mi,
                 header, insns, units, starts, tries, handler_addrs):
        self.dex_name = dex_name
        self.dex = dex
        self.cls = cls_name
        self.name = mname
        self.proto = mproto
        self.code_off = mi["code_off"]
        self.method_idx = mi["idx"]
        self.access = mi["access"]
        self.header = header
        self.insns = insns
        self.units = units
        self.starts = starts
        self.tries = tries
        self.handler_addrs = handler_addrs
        self.pos_to_i = {p: i for i, (p, _o, _w) in enumerate(insns)}
        self.succs = self._build_local_succs()
        self.branch_targets = self._collect_branch_targets()
        self.const_in = _compute_const_in(self)

    def _build_local_succs(self):
        insns, units = self.insns, self.units
        by_pos = self.pos_to_i
        succs = []
        for p, op, w in insns:
            nxt = by_pos.get(p + w)
            outs = []
            if op in _IF_OPS:
                tgt = p + _s16(units[p + 1])
                if tgt in by_pos:
                    outs.append(by_pos[tgt])
                if nxt is not None:
                    outs.append(nxt)
            elif op in (0x28, 0x29, 0x2A):
                tgt = branch_target(op, units, p)
                if tgt in by_pos:
                    outs.append(by_pos[tgt])
            elif op in (0x2B, 0x2C):
                for t in _switch_targets(units, p, op):
                    if t in by_pos:
                        outs.append(by_pos[t])
                if nxt is not None:
                    outs.append(nxt)
            elif op in (0x0E, 0x0F, 0x10, 0x11, 0x27):
                pass
            else:
                if nxt is not None:
                    outs.append(nxt)
            succs.append(outs)
        return succs

    def _collect_branch_targets(self):
        tgts = set()
        for p, op, _w in self.insns:
            t = None
            if op in _IF_OPS or op in (0x28, 0x29, 0x2A):
                t = branch_target(op, self.units, p)
                if t is not None:
                    tgts.add(t)
            elif op in (0x2B, 0x2C):
                for st in _switch_targets(self.units, p, op):
                    tgts.add(st)
        return tgts


def _load_method_entry(dex_name, dex, cls_name, mname, mproto, mi):
    try:
        header, insns, units, starts = decode_instructions(dex.data, mi["code_off"])
        tries, handler_addrs = parse_tries(dex.data, mi["code_off"], header, starts)
        ent = MethodEntry(dex_name, dex, cls_name, mname, mproto, mi,
                          header, insns, units, starts, tries, handler_addrs)
    except (DexError, struct.error, IndexError, ValueError):
        return None
    # Every branch/switch target must be an instruction boundary (guaranteed in valid DEX)
    for t in ent.branch_targets:
        if t not in ent.starts:
            return None
    return ent


def _fast_scan_calls_strings(dex, code_off):
    """Fast linear width scan -> (set_of_called_method_ids, set_of_string_idxs, ok)."""
    b = dex.data
    insns_off = code_off + 16
    insns_size = struct.unpack_from("<I", b, code_off + 12)[0]
    if insns_size == 0 or insns_off + insns_size * 2 > len(b):
        return set(), set(), False
    units = struct.unpack_from("<%dH" % insns_size, b, insns_off)
    wtab = _WIDTH
    invalid = _INVALID_OPS
    calls = set()
    strs = set()
    pos = 0
    n = insns_size
    try:
        while pos < n:
            u0 = units[pos]
            op = u0 & 0xFF
            if op in invalid:
                return set(), set(), False
            if op == 0x00:
                hi = u0 >> 8
                if hi == 0:
                    w = 1
                elif hi == 1:
                    w = 4 + 2 * units[pos + 1]
                elif hi == 2:
                    w = 2 + 4 * units[pos + 1]
                elif hi == 3:
                    ew = units[pos + 1]
                    size = units[pos + 2] | (units[pos + 3] << 16)
                    w = 4 + ((ew * size + 1) >> 1)
                else:
                    return set(), set(), False
            else:
                w = wtab[op]
            if pos + w > n:
                return set(), set(), False
            if op in _INVOKE_METHOD_OPS:
                calls.add(units[pos + 1])
            elif op == 0x1A:
                strs.add(units[pos + 1])
            elif op == 0x1B:
                strs.add(units[pos + 1] | (units[pos + 2] << 16))
            pos += w
    except IndexError:
        return set(), set(), False
    return calls, strs, True


def _iter_dex_methods(dex):
    for cls_name, cinfo in dex.classes.items():
        for (mname, mproto), mi in cinfo["methods"].items():
            if mi["code_off"]:
                yield cls_name, mname, mproto, mi


def analyze_taint(ent, idx, source_mids, extra_seed_regs=None):
    """Worklist taint over normal CFG edges from token()/getJws() strings.

    Tracks register moves, String transforms, Base64.decode -> new String(byte[]),
    and JSONObject(String) -> getString/optString chains.

    Returns (network_hit, parse_hits, app_edges, tainted_return):
      parse_hits: sorted list of code-unit positions of parse calls with tainted args
      app_edges: sorted list of (callee_mid, tuple(tainted_invoke_arg_indices))
        where arg index k indexes insn_regs_for_invoke (0 is receiver `this` for
        non-static invokes).
    """
    insns, units, succs = ent.insns, ent.units, ent.succs
    n = len(insns)
    dex = ent.dex
    taint_in = [None] * n
    taint_in[0] = set(extra_seed_regs or ())
    queue = [0]
    inq = {0}
    for h in ent.handler_addrs:
        j = ent.pos_to_i.get(h)
        if j is not None and taint_in[j] is None:
            taint_in[j] = set()
            inq.add(j)
            queue.append(j)

    network_hit = False
    parse_hits = set()
    app_edges = set()
    tainted_return = False
    steps = 0
    max_steps = max(4000, n * 16)

    while queue and steps < max_steps:
        steps += 1
        i = queue.pop()
        inq.discard(i)
        t = taint_in[i]
        p, op, _w = insns[i]
        out_t = set(t)

        if op in _MOVE_OBJECT_OPS:
            a, src = _move_object_regs(op, units, p)
            if src in t:
                out_t.add(a)
            else:
                out_t.discard(a)
        elif op == _MOVE_RESULT_OBJECT:
            reg = (units[p] >> 8) & 0xFF
            tainted_res = False
            if i > 0:
                pp, pop, pw = insns[i - 1]
                if pop in _INVOKE_OPCODES and pp + pw == p:
                    mid = units[pp + 1]
                    prev_regs = insn_regs_for_invoke(pop, units, pp)
                    prev_t = taint_in[i - 1] or ()
                    any_prev_t = any(r in prev_t for r in prev_regs)
                    if mid in source_mids:
                        tainted_res = True
                    elif mid in idx.base64_decode_mids and any_prev_t:
                        tainted_res = True
                    elif mid in idx.json_string_mids and prev_regs and prev_regs[0] in prev_t:
                        tainted_res = True
                    elif 0 <= mid < len(dex.methods):
                        cls, name, _proto = dex.methods[mid]
                        if _string_transform_call(cls, name) and any_prev_t:
                            tainted_res = True
            if tainted_res:
                out_t.add(reg)
            else:
                out_t.discard(reg)
        elif op in (0x1A, 0x1B, 0x22, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18, 0x19):
            a = (units[p] >> 8) & 0xFF
            out_t.discard(a)

        if op in _INVOKE_OPCODES:
            mid = units[p + 1]
            regs = insn_regs_for_invoke(op, units, p)
            t_args = [r for r in regs if r in t]
            if t_args and 0 <= mid < len(dex.methods):
                cls, _name, _proto = dex.methods[mid]
                if mid in idx.network_mids:
                    network_hit = True
                if mid in idx.parse_mids:
                    parse_hits.add(p)
                if regs and (mid in idx.string_init_bytes_mids or mid in idx.json_init_str_mids):
                    # new String(tainted_bytes) / new JSONObject(tainted_str):
                    # constructor receiver register becomes tainted reference
                    if regs[0] in t or t_args:
                        out_t.add(regs[0])
                if _is_app_method_cls(cls):
                    t_positions = tuple(k for k, r in enumerate(regs) if r in t)
                    if t_positions:
                        app_edges.add((mid, t_positions))
        elif op in (0x0F, 0x11):  # return / return-object
            ra = (units[p] >> 8) & 0xFF
            if ra in t:
                tainted_return = True

        out_f = frozenset(out_t)
        for j in succs[i]:
            cur = taint_in[j]
            if cur is None:
                taint_in[j] = out_f
                if j not in inq:
                    inq.add(j)
                    queue.append(j)
            else:
                merged = cur | out_f
                if merged != cur:
                    taint_in[j] = merged
                    if j not in inq:
                        inq.add(j)
                        queue.append(j)

    return network_hit, sorted(parse_hits), sorted(app_edges), tainted_return


_NON_WRITING_OPS = frozenset((
    0x00, 0x0E, 0x0F, 0x10, 0x11, 0x1D, 0x1E, 0x1F, 0x24, 0x25, 0x26,
    0x27, 0x28, 0x29, 0x2A, 0x2B, 0x2C,
)) | _IF_OPS | frozenset(range(0x4B, 0x52)) | frozenset(range(0x59, 0x60)) | \
    frozenset(range(0x67, 0x6E)) | frozenset(range(0x6E, 0x73)) | \
    frozenset(range(0x74, 0x79)) | frozenset((0xFA, 0xFB, 0xFC, 0xFD))


def _compute_const_in(ent):
    """Sound forward constant-propagation for small ints (const/4, const/16).

    Tracks {reg: small_int} per instruction start. Join merges keep only keys
    with identical values on all incoming states; unknown register writers are
    killed conservatively (both 4-bit and 8-bit dest encodings discarded).
    Only used to identify `return 0` / `return 1` failure vs success edges.
    """
    insns, units, succs = ent.insns, ent.units, ent.succs
    n = len(insns)
    cin = [None] * n
    cin[0] = {}
    queue = [0]
    inq = {0}
    for h in ent.handler_addrs:
        j = ent.pos_to_i.get(h)
        if j is not None and cin[j] is None:
            cin[j] = {}
            inq.add(j)
            queue.append(j)
    steps = 0
    max_steps = max(8000, n * 20)
    while queue and steps < max_steps:
        steps += 1
        i = queue.pop()
        inq.discard(i)
        state = dict(cin[i] or {})
        p, op, _w = insns[i]
        u0 = units[p]
        if op == 0x12:  # const/4 vA, #+B
            a = (u0 >> 8) & 0xF
            imm = (u0 >> 12) & 0xF
            if imm >= 8:
                imm -= 16
            state[a] = imm
        elif op == 0x13 and p + 1 < len(units):  # const/16 vAA, #+BBBB
            a = (u0 >> 8) & 0xFF
            imm = _s16(units[p + 1])
            if -64 <= imm <= 64:
                state[a] = imm
            else:
                state.pop(a, None)
        elif op == 0x01:  # move vA, vB (12x)
            a, b = (u0 >> 8) & 0xF, (u0 >> 12) & 0xF
            if b in state:
                state[a] = state[b]
            else:
                state.pop(a, None)
        elif op == 0x02 and p + 1 < len(units):  # move/from16 vAA, vBBBB
            a, b = (u0 >> 8) & 0xFF, units[p + 1]
            if b in state:
                state[a] = state[b]
            else:
                state.pop(a, None)
        elif op == 0x03 and p + 2 < len(units):  # move/16 vAAAA, vBBBB
            a, b = units[p + 1], units[p + 2]
            if b in state:
                state[a] = state[b]
            else:
                state.pop(a, None)
        elif op not in _NON_WRITING_OPS:
            # Over-kill both plausible destination register fields (sound superset)
            state.pop((u0 >> 8) & 0xF, None)
            state.pop((u0 >> 8) & 0xFF, None)
        st_f = frozenset(state.items())
        for j in succs[i]:
            cur = cin[j]
            if cur is None:
                cin[j] = dict(state)
                if j not in inq:
                    inq.add(j)
                    queue.append(j)
            else:
                # Intersect keys with equal values
                merged = {k: v for k, v in state.items() if cur.get(k, object()) == v}
                if len(merged) != len(cur) or any(cur.get(k) != v for k, v in merged.items()):
                    cin[j] = merged
                    if j not in inq:
                        inq.add(j)
                        queue.append(j)
    return [dict(c) if c is not None else {} for c in cin]


# ---------------------------------------------------------------------------
# Verdict branch extraction and failure-edge scoring
# ---------------------------------------------------------------------------

def find_verdict_branches(dex, ent, idx):
    insns, units, starts = ent.insns, ent.units, ent.starts
    pos_to_i = ent.pos_to_i
    results = []
    seen_pos = set()
    seen_force = set()

    def force_true_after(produced_pos, evidence):
        ni = pos_to_i.get(produced_pos)
        if ni is None or ni + 1 >= len(insns):
            return
        mp, mop, mw = insns[ni]
        rp, rop, rw = insns[ni + 1]
        if mp != produced_pos or mw != 1 or mop != 0x0A or rw != 1 or rop != 0x0F or rp != mp + 1:
            return
        reg = (units[mp] >> 8) & 0xFF
        ret_reg = (units[rp] >> 8) & 0xFF
        if reg != ret_reg or reg > 15 or mp in seen_force:
            return
        seen_force.add(mp)
        results.append({
            "action": "force_true",
            "pos": mp,
            "reg": reg,
            "evidence": evidence,
        })

    def branch_after_bool(produced_pos, evidence):
        force_true_after(produced_pos, evidence)
        i = pos_to_i.get(produced_pos)
        if i is None:
            return
        dest_reg = (units[produced_pos] >> 8) & 0xFF
        for k in range(i + 1, min(i + 8, len(insns))):
            p, op, w = insns[k]
            if p - produced_pos > 12 or p not in starts:
                break
            if op in (0x38, 0x39):  # if-eqz / if-nez
                reg = (units[p] >> 8) & 0xFF
                if reg == dest_reg and p not in seen_pos:
                    seen_pos.add(p)
                    results.append({
                        "action": "goto_bypass",
                        "pos": p,
                        "target": p + _s16(units[p + 1]),
                        "fallthrough": p + w,
                        "evidence": evidence,
                    })
                break
            if op in (0x0E, 0x0F, 0x10, 0x11, 0x27, 0x28, 0x29):
                break

    for i, (p, op, _w) in enumerate(insns):
        if op not in (0x1A, 0x1B):
            continue
        sidx, sreg = const_string_index(op, units, p)
        if sidx is None or not (0 <= sidx < len(dex.strings)):
            continue
        is_pos_val = sidx in idx.verdict_val_str_idxs
        is_bool_key = sidx in idx.bool_key_str_idxs
        if not (is_pos_val or is_bool_key):
            continue
        sval = dex.strings[sidx]
        for k in range(i + 1, len(insns)):
            cp, cop, cw = insns[k]
            if cp - p > 40 or cp not in starts:
                break
            if cop not in _INVOKE_OPCODES:
                continue
            mid = units[cp + 1]
            if not (0 <= mid < len(dex.methods)):
                continue
            mcls, mname, _mproto = dex.methods[mid]
            regs = insn_regs_for_invoke(cop, units, cp)
            if sreg not in regs:
                continue
            next_pos = cp + cw
            ni = pos_to_i.get(next_pos)
            if ni is None:
                continue
            np_, nop, _nw = insns[ni]
            if np_ != next_pos or nop != 0x0A:  # move-result (boolean)
                continue
            if is_bool_key and mid in idx.json_bool_mids:
                branch_after_bool(np_, f'JSONObject.{mname}("{sval}")')
            elif is_pos_val and _is_cmp_call(mcls, mname):
                branch_after_bool(np_, f'{mname}("{sval}")')
    return results


def find_bool_call_branches(ent, callee_mids, label):
    """Find branches / direct returns on boolean results of specific helper invokes."""
    insns, units = ent.insns, ent.units
    out = []
    seen = set()
    seen_force = set()
    for i, (p, op, w) in enumerate(insns):
        if op not in _INVOKE_OPCODES or units[p + 1] not in callee_mids:
            continue
        if i + 2 >= len(insns):
            continue
        mp, mop, mw = insns[i + 1]
        if mp != p + w or mop != 0x0A:
            continue
        reg = (units[mp] >> 8) & 0xFF
        if i + 2 < len(insns):
            rp, rop, rw = insns[i + 2]
            if rp == mp + 1 and rw == 1 and rop == 0x0F and reg <= 15 and ((units[rp] >> 8) & 0xFF) == reg and mp not in seen_force:
                seen_force.add(mp)
                out.append({"action": "force_true", "pos": mp, "reg": reg, "evidence": label})
        for k in range(i + 2, min(i + 8, len(insns))):
            bp, bop, bw = insns[k]
            if bp - mp > 12:
                break
            if bop in (0x38, 0x39):
                if ((units[bp] >> 8) & 0xFF) == reg and bp not in seen:
                    seen.add(bp)
                    out.append({
                        "action": "goto_bypass",
                        "pos": bp,
                        "target": bp + _s16(units[bp + 1]),
                        "fallthrough": bp + bw,
                        "evidence": label,
                    })
                break
            if bop in (0x0E, 0x0F, 0x10, 0x11, 0x27, 0x28, 0x29):
                break
    return out


def _edge_outcomes(ent, start_pos, from_pos, idx, max_steps=16, max_paths=24):
    """Bounded DFS along one branch edge, seeded with exact branch-incoming constants.

    Returns (n_block, n_ret1, n_ret0, n_other). Outcomes per explored path:
      BLOCK  - executes a blocking void method (finish/exit/killProcess/Dialog.show)
               or `throw` anywhere along the path
      RET1   - terminates in `return vA` with exact constant vA == 1 (no block)
      RET0   - terminates in `return vA` with exact constant vA == 0 (no block)
      OTHER  - any other exit (return-void/object, non-const return, loop/budget)
    If exploration hits max_paths (truncated), one extra OTHER is added so the
    edge can never falsely qualify as pure.
    """
    units = ent.units
    pos_to_i = ent.pos_to_i
    start_i = pos_to_i.get(start_pos)
    from_i = pos_to_i.get(from_pos)
    if start_i is None or from_i is None:
        return (0, 0, 0, 1)

    nb = n1 = n0 = no = 0
    paths = 0
    truncated = False
    # cst initialized from constants at the branch instruction (pre-branch state)
    init_cst = dict(ent.const_in[from_i])

    stack = [(start_i, frozenset(), init_cst, False)]
    while stack:
        if paths >= max_paths:
            truncated = True
            break
        i, vis, cst, pblock = stack.pop()
        if i in vis or len(vis) >= max_steps:
            if pblock:
                nb += 1
            else:
                no += 1
            paths += 1
            continue
        vis = vis | {i}
        p, op, _w = ent.insns[i]
        u0 = units[p]

        if op == 0x12:  # const/4
            a = (u0 >> 8) & 0xF
            imm = (u0 >> 12) & 0xF
            if imm >= 8:
                imm -= 16
            cst[a] = imm
        elif op == 0x13 and p + 1 < len(units):  # const/16
            a = (u0 >> 8) & 0xFF
            imm = _s16(units[p + 1])
            if -64 <= imm <= 64:
                cst[a] = imm
            else:
                cst.pop(a, None)
        elif op == 0x01:  # move vA, vB
            a, b = (u0 >> 8) & 0xF, (u0 >> 12) & 0xF
            if b in cst:
                cst[a] = cst[b]
            else:
                cst.pop(a, None)
        elif op == 0x02 and p + 1 < len(units):  # move/from16
            a, b = (u0 >> 8) & 0xFF, units[p + 1]
            if b in cst:
                cst[a] = cst[b]
            else:
                cst.pop(a, None)
        elif op in (0x03, 0x05) and p + 2 < len(units):  # move/16, move-wide/16 dest
            a = units[p + 1]
            cst.pop(a, None)
        elif op == 0x04:  # move-wide/from16? (0x04 = move-wide vA,vB 12x)
            a, b = (u0 >> 8) & 0xF, (u0 >> 12) & 0xF
            cst.pop(a, None)
            cst.pop(b, None)
        elif op == 0x0A or op == 0x0B or op == 0x0C:  # move-result*
            cst.pop((u0 >> 8) & 0xFF, None)
        elif op not in _NON_WRITING_OPS and op not in (0x02,):
            cst.pop((u0 >> 8) & 0xF, None)
            cst.pop((u0 >> 8) & 0xFF, None)

        if op in _INVOKE_OPCODES and p + 1 < len(units):
            if units[p + 1] in idx.block_void_mids:
                pblock = True

        if op == 0x27:  # throw
            nb += 1
            paths += 1
            continue
        if op in (0x0E, 0x10, 0x11):
            if pblock:
                nb += 1
            else:
                no += 1
            paths += 1
            continue
        if op == 0x0F:  # return vA
            a = (u0 >> 8) & 0xFF
            cv = cst.get(a)
            if pblock:
                nb += 1
            elif cv == 1:
                n1 += 1
            elif cv == 0:
                n0 += 1
            else:
                no += 1
            paths += 1
            continue

        nxts = ent.succs[i]
        if not nxts:
            if pblock:
                nb += 1
            else:
                no += 1
            paths += 1
        for j in nxts:
            stack.append((j, vis, dict(cst), pblock))

    if truncated:
        no += 1
    return (nb, n1, n0, no)


def _resolve_nonblocking_edge(ent, t, f, idx, from_pos=None):
    """Choose the non-blocking / success edge only when cleanly distinguishable.

    Both edges are evaluated starting from constants at `from_pos` (the `if-*`
    itself), which is exactly the register state a rewritten `goto/16` delivers
    to whichever original successor it jumps to.
    """
    if t not in ent.starts or f not in ent.starts or t == f:
        return None
    if from_pos is None or from_pos not in ent.starts:
        return None
    nb_t, n1_t, n0_t, no_t = _edge_outcomes(ent, t, from_pos, idx)
    nb_f, n1_f, n0_f, no_f = _edge_outcomes(ent, f, from_pos, idx)

    t_p1 = n1_t > 0 and nb_t == 0 and n0_t == 0 and no_t == 0
    f_p1 = n1_f > 0 and nb_f == 0 and n0_f == 0 and no_f == 0
    t_p0 = n0_t > 0 and nb_t == 0 and n1_t == 0 and no_t == 0
    f_p0 = n0_f > 0 and nb_f == 0 and n1_f == 0 and no_f == 0
    t_pb = nb_t > 0 and n1_t == 0 and n0_t == 0 and no_t == 0
    f_pb = nb_f > 0 and n1_f == 0 and n0_f == 0 and no_f == 0

    # 1. Edge that provably only leads to `return 1` (no blocks, unknown returns, or truncation):
    # jumping straight there forces the local verdict true, covering both diamonds and `||`.
    if t_p1:
        return t
    if f_p1:
        return f
    # 2. Pure local blocking branch (`finish()` / throw / dialog) vs clean non-blocking edge
    if t_pb and nb_f == 0 and n0_f == 0:
        return f
    if f_pb and nb_t == 0 and n0_t == 0:
        return t
    # 3. Pure `return 0` failure arm vs continuation containing `return 1` paths and no blocks
    if t_p0 and n1_f > 0 and nb_f == 0:
        return f
    if f_p0 and n1_t > 0 and nb_t == 0:
        return t
    return None


def _can_nop_invoke(ent, p, w, idx):
    if w != 3 or p not in ent.starts:
        return False
    if (ent.units[p] & 0xFF) not in _INVOKE_OPCODES:
        return False
    mid = ent.units[p + 1]
    if mid not in idx.block_void_mids:
        return False
    next_pos = p + w
    if next_pos not in ent.starts or next_pos in ent.handler_addrs:
        return False
    # interiors p+1 and p+2 must never be jump/handler destinations
    if (p + 1) in ent.branch_targets or (p + 2) in ent.branch_targets:
        return False
    if (p + 1) in ent.handler_addrs or (p + 2) in ent.handler_addrs:
        return False
    ni = ent.pos_to_i.get(next_pos)
    if ni is None or ent.insns[ni][1] in _MOVE_RESULT_ANY:
        return False
    return True


def _find_gate_blocks(ent, idx):
    """Blocking void invokes inside catch-handler-local CFG regions."""
    out = set()
    for hpos in sorted(ent.handler_addrs):
        hi = ent.pos_to_i.get(hpos)
        if hi is None:
            continue
        queue = [hi]
        seen = {hi}
        steps = 0
        while queue and steps < 40:
            ci = queue.pop(0)
            steps += 1
            cp, cop, cw = ent.insns[ci]
            if cop in _INVOKE_METHOD_OPS and _can_nop_invoke(ent, cp, cw, idx):
                out.add(cp)
            for j in ent.succs[ci]:
                if j in seen:
                    continue
                jp = ent.insns[j][0]
                # stay within handler-local window; don't chase tail gotos across method
                if jp < hpos or jp >= hpos + 240:
                    continue
                seen.add(j)
                queue.append(j)
    return sorted(out)


def _find_method_block_invokes(ent, idx):
    return sorted({
        p for p, op, w in ent.insns
        if op in _INVOKE_METHOD_OPS and _can_nop_invoke(ent, p, w, idx)
    })


def _linked_failure_listeners(dex_name, dex, ent, idx):
    out = []
    seen_cls = set()
    for p, op, _w in ent.insns:
        if op in _INVOKE_OPCODES and ent.units[p + 1] in idx.add_fail_mids:
            regs = insn_regs_for_invoke(op, ent.units, p)
            listener_reg = regs[1] if len(regs) > 1 else None
            if listener_reg is None:
                continue
            for ip, iop, _iw in reversed(ent.insns):
                if ip >= p:
                    continue
                if ip < p - 120:
                    break
                if iop == 0x22 and ((ent.units[ip] >> 8) & 0xFF) == listener_reg:
                    tidx = ent.units[ip + 1]
                    if 0 <= tidx < len(dex.types):
                        tname = dex.types[tidx]
                        if tname not in seen_cls and tname in dex.classes:
                            seen_cls.add(tname)
                            for (mn, mp), mi in dex.classes[tname]["methods"].items():
                                if mn == "onFailure" and mp.endswith(")V") and mi["code_off"]:
                                    sub = _load_method_entry(dex_name, dex, tname, mn, mp, mi)
                                    if sub is not None:
                                        out.append(sub)
    return out


# ---------------------------------------------------------------------------
# Per-DEX analysis producing site records
# ---------------------------------------------------------------------------

def _resolve_mid_callee_entry(dex_name, dex, mid, cache):
    if mid in cache:
        return cache[mid]
    ent = None
    if 0 <= mid < len(dex.methods):
        cls, name, proto = dex.methods[mid]
        cinfo = dex.classes.get(cls)
        if cinfo:
            mi = cinfo["methods"].get((name, proto))
            if mi and mi["code_off"]:
                ent = _load_method_entry(dex_name, dex, cls, name, proto, mi)
    cache[mid] = ent
    return ent


_KIND_PRIORITY = {"LOCAL_PARSE": 3, "LOCAL_GATE": 2, "AMBIGUOUS": 1, "BACKEND_BOUND": 0}


def _scan_dex(dex_name, dex):
    """Analyze one DEX; returns (sites_list, stats_dict). Sites keep `_ent` refs."""
    idx = PoolIndex(dex)
    pi_any = bool(idx.pi_present or idx.pi_req_mids or idx.token_mids or idx.factory_mids)
    sn_any = bool(idx.sn_present)

    # Single linear scan over all methods with code -> call/string sets cached by code_off
    fast_cache = {}
    direct_T = {}
    direct_R = {}
    weak_refl_only = {}

    for cls_name, mname, mproto, mi in _iter_dex_methods(dex):
        code_off = mi["code_off"]
        calls, strs, ok = _fast_scan_calls_strings(dex, code_off)
        fast_cache[code_off] = (calls, strs, ok)
        if not ok:
            continue
        if _is_sdk_internal_cls(cls_name):
            continue
        has_token = bool(calls & idx.token_mids)
        has_req = bool(calls & idx.pi_req_mids)
        has_refl = bool(strs & idx.refl_string_idxs)
        if not (has_token or has_req or has_refl):
            continue
        ent = _load_method_entry(dex_name, dex, cls_name, mname, mproto, mi)
        if ent is None:
            continue
        if has_token:
            direct_T[ent.method_idx] = ent
        if has_req:
            direct_R[ent.method_idx] = ent
        if has_refl and not (has_token or has_req):
            weak_refl_only[ent.method_idx] = ent

    sites = []
    # Dedup patchable edits by (code_off, pos, action); informational sites by (code_off, kind)
    patch_dedup = {}
    info_dedup = set()
    source_mids = set(idx.token_mids)
    returning_token_ents = []

    def add_patch_site(ent, kind, action, can_patch, pos, evidence, reason, target_branch=None, force_only=False):
        key = (ent.code_off, pos, action)
        existing = patch_dedup.get(key)
        if existing is not None:
            # Upgrade priority/kind if stronger (e.g. LOCAL_PARSE beats AMBIGUOUS force-only)
            if _KIND_PRIORITY[kind] > _KIND_PRIORITY[existing["kind"]] or (
                existing["_force_only"] and not force_only
            ):
                existing["kind"] = kind
                existing["can_patch"] = bool(can_patch)
                if not force_only:
                    existing["_force_only"] = False
                existing["reason"] = reason
                existing["evidence"] = evidence
                if target_branch is not None:
                    existing["target_branch"] = target_branch
            return
        item = {
            "dex": ent.dex_name,
            "class": ent.cls,
            "method": ent.name,
            "proto": ent.proto,
            "kind": kind,
            "action": action,
            "can_patch": bool(can_patch),
            "pos": pos,
            "target_branch": target_branch,
            "evidence": evidence,
            "reason": reason,
            "_force_only": bool(force_only),
            "_ent": ent,
        }
        patch_dedup[key] = item
        sites.append(item)

    def add_info_site(ent, kind, reason):
        key = (ent.code_off, kind)
        # Don't add a non-patchable summary for a method that already has sites
        if key in info_dedup:
            return
        if any(s["_ent"] is ent for s in sites):
            return
        info_dedup.add(key)
        sites.append({
            "dex": ent.dex_name, "class": ent.cls, "method": ent.name, "proto": ent.proto,
            "kind": kind, "action": "none", "can_patch": False, "pos": -1,
            "target_branch": None, "evidence": "", "reason": reason,
            "_force_only": False, "_ent": ent,
        })

    # 1. Token extractors: local parse branches + depth-1 callees receiving token
    callee_cache = {}
    analyzed_any_local = set()

    def process_token_method(ent):
        nonlocal source_mids
        network_hit, parse_hits, app_edges, tainted_return = analyze_taint(
            ent, idx, source_mids=source_mids
        )
        if tainted_return:
            source_mids.add(ent.method_idx)
            returning_token_ents.append(ent)

        branches = find_verdict_branches(dex, ent, idx)
        any_backend = network_hit
        helper_bool_local = set()

        for cmid, arg_idxs in app_edges:
            cent = _resolve_mid_callee_entry(dex_name, dex, cmid, callee_cache)
            if cent is None or cent.code_off in analyzed_any_local:
                continue
            analyzed_any_local.add(cent.code_off)
            extra = _callee_seed_regs(cent, arg_idxs)
            if not extra:
                continue
            cn, cp_hits, c_edges, ct_ret = analyze_taint(
                cent, idx, source_mids=source_mids, extra_seed_regs=extra
            )
            cb = find_verdict_branches(dex, cent, idx)
            if ct_ret:
                source_mids.add(cent.method_idx)
                returning_token_ents.append(cent)
            if cn and not cb and not cp_hits:
                # Token helper sends token to backend; do not mark local, track network
                any_backend = True
            if cb:
                for br in cb:
                    _add_branch_site(cent, "LOCAL_PARSE", br, idx, add_patch_site,
                                     subject="integrity token in helper")
            # Helper returning boolean after local token parse/verdict checks
            if cent.proto.endswith(")Z") and (cb or cp_hits) and not cn:
                helper_bool_local.add(cmid)
            if cn:
                any_backend = True

        # Callers calling these local boolean helpers with tainted token also get branches
        for br in branches:
            _add_branch_site(ent, "LOCAL_PARSE", br, idx, add_patch_site,
                             subject="integrity token method")
        for br in find_bool_call_branches(ent, helper_bool_local, "local token-check helper boolean"):
            _add_branch_site(ent, "LOCAL_PARSE", br, idx, add_patch_site,
                             subject="local integrity-check helper result")

        for gb in _find_gate_blocks(ent, idx):
            add_patch_site(
                ent, "LOCAL_GATE", "nop_block", True, gb,
                "local failure/exception blocking action",
                "NOP void blocking action in local integrity failure handler",
            )

        # Informational classification when no patchable branch/handler site recorded
        has_any_site = any(s["_ent"] is ent for s in sites)
        if not has_any_site:
            if any_backend:
                add_info_site(ent, "BACKEND_BOUND",
                              "token() flows to network/backend sink; no confirmed local verdict branch")
            elif parse_hits or branches:
                add_info_site(ent, "LOCAL_PARSE",
                              "token parsed locally but verdict branch edges not uniquely resolved")
            else:
                add_info_site(ent, "AMBIGUOUS",
                              "token() extracted but flow is neither confirmed local verdict nor network sink")
        return any_backend

    for t_mid in sorted(direct_T):
        ent = direct_T[t_mid]
        if ent.code_off in analyzed_any_local:
            continue
        analyzed_any_local.add(ent.code_off)
        process_token_method(ent)

    # Second pass for newly discovered token-returning helpers' callers (1 hop)
    if returning_token_ents and source_mids - idx.token_mids:
        extra_src = source_mids - idx.token_mids
        for cls_name, mname, mproto, mi in _iter_dex_methods(dex):
            code_off = mi["code_off"]
            calls, _strs, ok = fast_cache.get(code_off, (set(), set(), False))
            if not ok or not (calls & extra_src):
                continue
            if code_off in analyzed_any_local:
                continue
            ent = _load_method_entry(dex_name, dex, cls_name, mname, mproto, mi)
            if ent is None:
                continue
            analyzed_any_local.add(code_off)
            _nh, _ph, _ae, _tr = analyze_taint(ent, idx, source_mids=source_mids)
            # Branches on returned token-derived strings handled inside process_token_method
            process_token_method(ent)

    # 2. Integrity requesters: local exception gates + OnFailureListener blocks
    for r_mid in sorted(direct_R):
        ent = direct_R[r_mid]
        for gb in _find_gate_blocks(ent, idx):
            add_patch_site(
                ent, "LOCAL_GATE", "nop_block", True, gb,
                "local integrity request failure handler blocks app/UI",
                "NOP void blocking action in integrity request exception handler",
            )
        failure_ents = _linked_failure_listeners(dex_name, dex, ent, idx)
        for fb in failure_ents:
            fblocks = _find_method_block_invokes(fb, idx)
            for gp in fblocks:
                add_patch_site(
                    fb, "LOCAL_GATE", "nop_block", True, gp,
                    "onFailure local blocking action",
                    "NOP void blocking action in integrity OnFailureListener",
                )
        has_patch_for_ent = any(
            s["_ent"] is ent and s["can_patch"] for s in sites
        )
        if not has_patch_for_ent and not failure_ents:
            net_in_method = any(mid in idx.network_mids for _p, mid in _iter_call_pairs(ent))
            if net_in_method:
                add_info_site(ent, "BACKEND_BOUND",
                              "integrity request method contains network sink calls")
            else:
                add_info_site(ent, "AMBIGUOUS",
                              "requestIntegrityToken/attest found without resolvable local verdict or failure block")

    # 3. Reflective-only seeds: AMBIGUOUS informational
    for _mid, ent in sorted(weak_refl_only.items()):
        add_info_site(ent, "AMBIGUOUS",
                      "references Play Integrity reflection identifiers or verdict strings")

    # 4. 1-hop callers of seed methods with verdict branches (force-only)
    seed_mid_set = set(direct_T.keys()) | set(direct_R.keys()) | set(idx.factory_mids)
    if seed_mid_set:
        for cls_name, mname, mproto, mi in _iter_dex_methods(dex):
            code_off = mi["code_off"]
            calls, _strs, ok = fast_cache.get(code_off, (set(), set(), False))
            if not ok or not (calls & seed_mid_set) or _is_sdk_internal_cls(cls_name):
                continue
            key_mid = mi["idx"]
            if key_mid in direct_T or key_mid in direct_R or key_mid in weak_refl_only:
                continue
            ent = _load_method_entry(dex_name, dex, cls_name, mname, mproto, mi)
            if ent is None:
                continue
            branches = find_verdict_branches(dex, ent, idx)
            if branches:
                for br in branches:
                    _add_branch_site(ent, "AMBIGUOUS", br, idx, add_patch_site,
                                     force_only=True,
                                     subject=f"1-hop caller of integrity method ({br['evidence']})")
            else:
                add_info_site(ent, "AMBIGUOUS",
                              "calls an integrity API method; token flow is indirect")

    return sites, {"play_integrity": pi_any, "safetynet": sn_any}


def _add_branch_site(ent, kind, br, idx, add_patch_site, force_only=False, subject=""):
    action = br.get("action", "goto_bypass")
    ev = br["evidence"]
    if action == "force_true":
        suffix = "; force-only" if force_only else ""
        add_patch_site(
            ent, kind, "force_true", True, br["pos"], ev,
            f"force local verdict comparison true ({ev}) in {subject}{suffix}",
            force_only=force_only,
        )
        return
    chosen = _resolve_nonblocking_edge(ent, br["target"], br["fallthrough"], idx, from_pos=br["pos"])
    suffix = "; force-only" if force_only else ""
    if chosen is not None:
        reason = f"local verdict comparison ({ev}) in {subject}{suffix}"
    else:
        reason = f"verdict branch ({ev}) in {subject} lacks unique non-blocking edge"
    add_patch_site(
        ent, kind, "goto_bypass", chosen is not None, br["pos"], ev, reason,
        target_branch=chosen, force_only=force_only,
    )


def _iter_call_pairs(ent):
    for p, op, _w in ent.insns:
        if op in _INVOKE_METHOD_OPS:
            yield p, ent.units[p + 1]


# ---------------------------------------------------------------------------
# Public scan / report formatting
# ---------------------------------------------------------------------------

def _dex_entries(z):
    names = [n for n in z.namelist() if n.endswith(".dex") and not n.startswith("META-INF/")]

    def sort_key(n):
        base = n.rsplit("/", 1)[-1]
        if base == "classes.dex":
            return (0, 0)
        if base.startswith("classes") and base[7:-4].isdigit():
            return (0, int(base[7:-4]))
        return (1, n)
    return sorted(names, key=sort_key)


def _clean_site(s, mode_for_can):
    can = bool(s.get("can_patch"))
    if s.get("_force_only") and mode_for_can != "force":
        can = False
    return {
        "dex": s["dex"], "class": s["class"], "method": s["method"], "proto": s["proto"],
        "kind": s["kind"], "can_patch": can, "force_only": bool(s.get("_force_only")),
        "reason": s["reason"], "evidence": s.get("evidence", ""),
    }


def _summarize(all_sites, pi_any, sn_any, scanned_dex, mode_for_can="auto"):
    counts = {"LOCAL_PARSE": 0, "LOCAL_GATE": 0, "BACKEND_BOUND": 0, "AMBIGUOUS": 0}
    auto_patchable = 0
    force_extra = 0
    for s in all_sites:
        counts[s["kind"]] = counts.get(s["kind"], 0) + 1
        if s.get("can_patch"):
            if s.get("_force_only"):
                force_extra += 1
            else:
                auto_patchable += 1

    lp = sum(1 for s in all_sites if s["kind"] == "LOCAL_PARSE" and s.get("can_patch") and not s.get("_force_only"))
    lg = sum(1 for s in all_sites if s["kind"] == "LOCAL_GATE" and s.get("can_patch") and not s.get("_force_only"))
    bb = counts["BACKEND_BOUND"]

    if not pi_any and not sn_any and not all_sites:
        detected, recommendation = "none", "leave"
        summary = "No Play Integrity or SafetyNet API references found."
    elif auto_patchable and bb == 0:
        detected = "local_parse" if lp else "local_gate"
        recommendation = "patch"
        summary = (
            f"Found {lp} local verdict branch(es) and {lg} local failure block(s); "
            "no backend-token-only flows detected."
        )
    elif auto_patchable:
        detected = "mixed"
        recommendation = "patch_local_only"
        summary = (
            f"Found {lp} local verdict branch(es) and {lg} local failure block(s), plus "
            f"{bb} backend-bound flow(s). Local patches never alter token(), so backend uploads are unaffected."
        )
    elif bb:
        detected = "backend_bound"
        recommendation = "leave"
        summary = (
            f"Integrity token flows to backend/network sinks ({bb} site(s)); no confirmed local verdict branches. "
            "Leaving unpatched."
        )
    elif not all_sites and (pi_any or sn_any):
        detected = "sdk_only"
        recommendation = "leave"
        summary = (
            "Play Integrity / SafetyNet SDK classes are bundled (e.g. via analytics or a library), "
            "but no app-side local verdict branches or failure gates were found. Leaving unpatched."
        )
    else:
        detected = "ambiguous"
        recommendation = "review"
        summary = (
            f"Integrity references found ({counts['AMBIGUOUS']} ambiguous site(s), {force_extra} force-eligible). "
            "Review evidence or use Force on."
        )

    sample = [_clean_site(s, mode_for_can) for s in all_sites[:60]]
    return {
        "present": bool(pi_any or sn_any or all_sites),
        "play_integrity": bool(pi_any),
        "safetynet": bool(sn_any),
        "scanned_dex": scanned_dex,
        "detected": detected,
        "recommendation": recommendation,
        "summary": summary,
        "counts": counts,
        "site_count": len(all_sites),
        "patchable_auto": auto_patchable,
        "patchable_force_extra": force_extra,
        "sites": sample,
    }


def scan_apk(apk_path):
    """Read-only scan of base APK DEX files. Never mutates apk_path."""
    all_sites = []
    scanned_dex = 0
    pi_any = False
    sn_any = False
    with zipfile.ZipFile(apk_path) as z:
        for dname in _dex_entries(z):
            data = z.read(dname)
            if data[:4] != b"dex\n":
                continue
            try:
                dex = Dex(data)
            except Exception:
                continue
            scanned_dex += 1
            try:
                pidx = PoolIndex(dex)
                pi_any = pi_any or pidx.pi_present or bool(pidx.pi_req_mids or pidx.token_mids or pidx.factory_mids)
                sn_any = sn_any or pidx.sn_present
            except Exception:
                pass
            try:
                sites, st = _scan_dex(dname, dex)
                all_sites.extend(sites)
                pi_any = pi_any or st.get("play_integrity", False)
                sn_any = sn_any or st.get("safetynet", False)
            except Exception as e:
                # Never abort a job because static heuristics tripped on one DEX
                all_sites.append({
                    "dex": dname, "class": "", "method": "", "proto": "",
                    "kind": "AMBIGUOUS", "action": "none", "can_patch": False,
                    "pos": -1, "target_branch": None, "evidence": "",
                    "reason": f"integrity scan skipped this dex: {e}",
                    "_force_only": False, "_ent": None,
                })
    return _summarize(all_sites, pi_any, sn_any, scanned_dex, mode_for_can="auto")


# ---------------------------------------------------------------------------
# In-place verifier-safe patching
# ---------------------------------------------------------------------------

def _patch_dex_data(data, mode):
    """Return (new_bytes, applied_list, all_sites, st_dict)."""
    dex = Dex(data)
    sites, st = _scan_dex("dex", dex)
    pool_idx = PoolIndex(dex)

    # group selected edits per code_off
    selected = {}
    for s in sites:
        ent = s["_ent"]
        if ent is None or not s.get("can_patch"):
            continue
        action = s.get("action")
        if action not in ("goto_bypass", "nop_block", "force_true"):
            continue
        if s["kind"] == "AMBIGUOUS" or s.get("_force_only"):
            if mode != "force":
                continue
        elif s["kind"] not in ("LOCAL_PARSE", "LOCAL_GATE"):
            continue

        rec = selected.setdefault(ent.code_off, [ent, {}, []])
        work_map = rec[1]  # unit_pos -> new u16 value
        pos = s["pos"]

        if action == "goto_bypass":
            # Must still be original 2-unit if-*
            ii = ent.pos_to_i.get(pos)
            if ii is None:
                continue
            _p, iop, iw = ent.insns[ii]
            if iw != 2 or iop not in _IF_OPS:
                continue
            tgt = s.get("target_branch")
            # Target must be one of THIS if-*'s two original successors
            orig_t = pos + _s16(ent.units[pos + 1])
            orig_f = pos + iw
            if tgt not in (orig_t, orig_f) or tgt not in ent.starts:
                continue
            off = tgt - pos
            if off == 0 or abs(off) > 32767:
                continue
            # Avoid clobbering same position twice with conflicting edits
            if pos in work_map and work_map[pos] != 0x0029:
                continue
            work_map[pos] = 0x0029
            work_map[pos + 1] = off & 0xFFFF
            rec[2].append({
                "method": f"{ent.cls}->{ent.name}{ent.proto}",
                "kind": s["kind"],
                "action": f"goto_bypass -> {'target' if tgt == orig_t else 'fallthrough'} ({s['evidence']})",
                "pos": pos,
            })
        elif action == "nop_block":
            ii = ent.pos_to_i.get(pos)
            if ii is None:
                continue
            _p, iop, iw = ent.insns[ii]
            if iop not in _INVOKE_OPCODES or iw != 3:
                continue
            if not _can_nop_invoke(ent, pos, iw, pool_idx):
                continue
            if any((pos + k) in work_map for k in (0, 1, 2)):
                continue
            # Ensure NOP start doesn't overwrite another edit's target unit
            work_map[pos] = 0x0000
            work_map[pos + 1] = 0x0000
            work_map[pos + 2] = 0x0000
            mid = ent.units[pos + 1]
            mname = dex.methods[mid][1] if mid < len(dex.methods) else "?"
            rec[2].append({
                "method": f"{ent.cls}->{ent.name}{ent.proto}",
                "kind": s["kind"],
                "action": f"nop_block {mname}()",
                "pos": pos,
            })
        elif action == "force_true":
            ii = ent.pos_to_i.get(pos)
            if ii is None or ii + 1 >= len(ent.insns) or ii == 0:
                continue
            mp, mop, mw = ent.insns[ii]
            rp, rop, rw = ent.insns[ii + 1]
            pp, pop, pw = ent.insns[ii - 1]
            if mp != pos or mw != 1 or mop != 0x0A:
                continue
            if rp != mp + 1 or rw != 1 or rop != 0x0F:
                continue
            if pop not in _INVOKE_OPCODES or pp + pw != pos:
                continue
            reg = (ent.units[pos] >> 8) & 0xFF
            if reg > 15 or ((ent.units[rp] >> 8) & 0xFF) != reg:
                continue
            if pos in work_map:
                continue
            # const/4 vR, #1  (format 11n: op=0x12, A=reg, B=1)
            work_map[pos] = 0x1012 | (reg << 8)
            rec[2].append({
                "method": f"{ent.cls}->{ent.name}{ent.proto}",
                "kind": s["kind"],
                "action": f"force_true v{reg} ({s['evidence']})",
                "pos": pos,
            })

    final_applied = []
    changed_methods = 0
    for code_off in sorted(selected.keys()):
        ent, work_map, edits = selected[code_off]
        if not work_map or not edits:
            continue
        work_u = list(ent.units)
        for upos, val in work_map.items():
            if 0 <= upos < len(work_u):
                work_u[upos] = val

        insns_off = ent.header[5]
        insns_size = ent.header[4]
        candidate = bytearray(dex.data)
        struct.pack_into("<%dH" % insns_size, candidate, insns_off, *work_u)
        valid = True
        try:
            h2, ins2, u2, starts2 = decode_instructions(candidate, code_off)
            # Every original instruction start must remain an instruction start.
            # (goto/16 replaces 2 units with 2 units; NOPs only add interior starts.)
            if h2[4] != insns_size or not ent.starts.issubset(starts2):
                valid = False
            if valid:
                tries2, handlers2 = parse_tries(candidate, code_off, h2, starts2)
                if tuple(tuple(t) for t in tries2) != tuple(tuple(t) for t in ent.tries) or handlers2 != ent.handler_addrs:
                    valid = False
            if valid:
                for p, op, _w in ins2:
                    if op in _IF_OPS or op in (0x28, 0x29):
                        tgt = branch_target(op, u2, p)
                        if tgt is None or tgt < 0 or tgt >= insns_size or tgt not in starts2:
                            valid = False
                            break
        except Exception:
            valid = False

        if valid:
            struct.pack_into("<%dH" % insns_size, dex.data, insns_off, *work_u)
            changed_methods += 1
            final_applied.extend(edits)

    if changed_methods == 0:
        return bytes(data), [], sites, st
    return dex.finalize(), final_applied, sites, st


def patch_apk(apk_path, mode="auto", log=None):
    """Apply Play Integrity local-check hook to `apk_path` (caller passes work copy).

    Modes:
      'off'   -> skip entirely (no scan, no zip rewrite)
      'auto'  -> confirmed LOCAL_PARSE branches + LOCAL_GATE local failure blocks
      'force' -> auto set + force-only/ambiguous local verdict branches
    token() and token bytes are never modified in any mode. Never touches pool IDs.
    """
    log = log or (lambda s: None)
    if mode not in ("auto", "force", "off"):
        raise ValueError(f"invalid integrity mode: {mode}")
    apk_path = Path(apk_path)
    if mode == "off":
        return {
            "mode": "off", "patched": 0, "applied": [], "skipped_backend": 0,
            "summary": "Play Integrity pass disabled (Off).", "report": None,
        }

    tmp = apk_path.with_name(apk_path.name + ".icptmp")
    applied_all = []
    all_sites = []
    scanned_dex = 0
    pi_any = False
    sn_any = False
    changed_any = False

    try:
        with zipfile.ZipFile(apk_path) as zin, \
                zipfile.ZipFile(tmp, "w", allowZip64=True) as zout:
            dnames = set(_dex_entries(zin))
            for zi in zin.infolist():
                data = zin.read(zi.filename)
                if zi.filename in dnames and data[:4] == b"dex\n":
                    try:
                        new_data, applied, sites, st = _patch_dex_data(data, mode)
                    except Exception as e:
                        log(f"integrity scan/patch skipped {zi.filename}: {e}")
                        new_data, applied, sites = data, [], []
                        try:
                            pidx = PoolIndex(Dex(data))
                            st = {
                                "play_integrity": bool(pidx.pi_present or pidx.pi_req_mids or pidx.token_mids or pidx.factory_mids),
                                "safetynet": bool(pidx.sn_present),
                            }
                        except Exception:
                            st = {"play_integrity": False, "safetynet": False}
                    scanned_dex += 1
                    pi_any = pi_any or st.get("play_integrity", False)
                    sn_any = sn_any or st.get("safetynet", False)
                    for s in sites:
                        s = dict(s)
                        s["dex"] = zi.filename
                        all_sites.append(s)
                    if new_data != data:
                        changed_any = True
                        data = new_data
                        log(f"integrity dex patch: {zi.filename} ({len(applied)} rewrite(s))")
                        for a in applied[:40]:
                            log(f"  integrity patch: {a['method']} -> {a['action']}")
                        for a in applied:
                            applied_all.append(dict(a, dex=zi.filename))
                zout.writestr(zi, data)
        if changed_any:
            tmp.replace(apk_path)
        else:
            tmp.unlink(missing_ok=True)
    except Exception:
        tmp.unlink(missing_ok=True)
        raise

    report = _summarize(all_sites, pi_any, sn_any, scanned_dex, mode_for_can=mode)
    bb = report["counts"].get("BACKEND_BOUND", 0)
    if not applied_all:
        summary_txt = (
            f"No local integrity checks patched (skipped {bb} backend-bound flow(s); mode={mode})."
            if bb else
            f"No patchable local integrity branches found (mode={mode})."
        )
    else:
        summary_txt = f"{len(applied_all)} local integrity rewrite(s) applied ({mode} mode; token() untouched)."
    report["applied_summary"] = summary_txt
    return {
        "mode": mode,
        "patched": len(applied_all),
        "applied": applied_all[:100],
        "skipped_backend": bb,
        "summary": summary_txt,
        "report": report,
    }
