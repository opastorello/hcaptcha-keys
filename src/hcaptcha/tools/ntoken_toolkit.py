"""n-token instrumentation toolkit — pinned, structural, reusable.

.. warning::

   **Superseded framing (2026-12-31).** The n-token is **not** AES-CTR and does
   not contain a virtualised bit-sliced AES; the real construction is the
   ``1188`` container + ``284``/``888`` stream cipher keyed by the JWT ``d``
   claim and a build-static constant ``K`` (see ``research/ntoken-format.md``
   and ``hcaptcha.ntoken``). The "open residual" / "AES core" language below is
   the historical hypothesis this toolkit was built to investigate. The
   instrumentation machinery (structural location, writer/reader interception,
   call census, rings) remains usable for general WASM analysis, but its
   n-token-AES targeting is obsolete.

Background
==========
The request / response / hsj keys are solved and published hourly. The
**n-token key is the open residual**: on current builds the n-token body
is encrypted by a *separate* bit-sliced AES (not the fixslice path the
request key uses), nested inside a Proof-of-Work-dominated orchestrator,
with the key schedule, plaintext and ciphertext all living in XOR-masked
paged virtual memory. See ``research/ntoken-residual.md``.

A deep live dissection reached a clean diagnosis but not the key: every
*broad* gating axis (time window, address range, function scope of the
orchestrator) drowns in PoW, which outweighs the AES by ~6 orders of
magnitude. The remaining surgical step is to isolate the **innermost**
AES routine (the function that reads the round-key schedule, NOT the
orchestrator) and capture only *its* virtual reads.

This module packages the reusable machinery for that step so a future
run starts from infrastructure, not from scratch. Everything is:

  * **Pinned** — asset bundles stay fetchable by hash, and function
    indices rotate hourly, so you pin ONE build and re-derive every index
    *structurally* here, per run. Nothing is hard-coded.
  * **Structural** — writer/readers are found by the 320-byte page
    arithmetic; fixslice funcs by their masks; the AES core by its
    bit-sliced S-box density + paged-only I/O.

The marquee capability
======================
``capture_reads_in_function(target_fn, reader_idx)`` captures every
``(args, returned_word)`` a *single* function reads through a paged
reader — WITHOUT entry/exit scope flags and WITHOUT hunting for a dead
local. It works by adding a wrapper function

    wrapper(a0, a1) { v = reader(a0, a1); ring.record(a0, a1, v); return v; }

and redirecting only the ``call reader`` sites *inside* ``target_fn`` to
it. Reads made by any other function (the PoW inner loop included) still
hit the original reader directly and are never recorded. If ``target_fn``
is the AES core, the captured words are the plaintext + round-key reads,
and :func:`forward_test_schedule` falsifies each schedule hypothesis
against the known CTR keystream.

CLI
===
    python -m hcaptcha.tools.ntoken_toolkit locate [version]
    python -m hcaptcha.tools.ntoken_toolkit aes-cores [version]
"""
from __future__ import annotations

import base64
import json
import struct
import time
from collections import Counter
from dataclasses import dataclass, field
from typing import Optional

from .wasm_disasm import WasmModule
from .wasm_writer import ModuleWriter, encode_uleb, encode_sleb
from .js_runtime import JsRuntime
from .sandbox_hook import HOOK_JS as _HOOK_JS
from . import fixslice as _fs


# ===========================================================================
# WASM opcode emit helpers
# ===========================================================================
_LOAD = b"\x28\x02\x00"          # i32.load  align=2 offset=0
_STORE = b"\x36\x02\x00"         # i32.store align=2 offset=0
_ADD = b"\x6a"
_SUB = b"\x6b"
_MUL = b"\x6c"
_REM_U = b"\x70"
_AND = b"\x71"
_LT_U = b"\x49"
_EQ = b"\x46"
_EQZ = b"\x45"
_IF_VOID = b"\x04\x40"
_END = b"\x0b"
_I32_WRAP_I64 = b"\xa7"          # i32.wrap_i64
_I64_SHR_U = b"\x88"            # i64.shr_u
_I64_CONST_32 = b"\x42\x20"     # i64.const 32


def _c(n: int) -> bytes:
    """i32.const n"""
    return b"\x41" + encode_sleb(n)


def _lget(i: int) -> bytes:
    """local.get i"""
    return b"\x20" + encode_uleb(i)


def _lset(i: int) -> bytes:
    """local.set i"""
    return b"\x21" + encode_uleb(i)


def _load_off(o: int) -> bytes:
    """i32.load align=2 offset=o"""
    return b"\x28\x02" + encode_uleb(o)


def _store_off(o: int) -> bytes:
    """i32.store align=2 offset=o"""
    return b"\x36\x02" + encode_uleb(o)


def _call(idx: int) -> bytes:
    return b"\x10" + encode_uleb(idx)


# ===========================================================================
# Structural detection (pinned build, re-derived per run)
# ===========================================================================
def _sig(mod, f) -> tuple:
    return mod.types[f["type_idx"]]


def _has_page_arith(instrs) -> bool:
    """The 320-byte paged virtual-memory arithmetic: const 320 + div_u + rem_u."""
    consts = {o[0] for n, o, _, _ in instrs if n == "i32.const" and o}
    names = {n for n, _, _, _ in instrs}
    return 320 in consts and "i32.div_u" in names and "i32.rem_u" in names


def find_u32_writer(mod) -> Optional[int]:
    """The u32 virtual writer: ``(i32,i32,i32)->()`` with page arithmetic,
    emitting the most ``i32.store8`` (reused from hsw_keys_local, inlined
    here so the toolkit is import-light)."""
    best, best_st = None, 0
    for f in mod.functions:
        params, results = _sig(mod, f)
        if results != [] or params != ["i32", "i32", "i32"]:
            continue
        instrs = mod.decode_function(f["func_idx"]) or []
        if not _has_page_arith(instrs):
            continue
        st = sum(1 for n, _, _, _ in instrs if n == "i32.store8")
        if st > best_st:
            best, best_st = f["func_idx"], st
    return best


def find_page_readers(mod) -> dict:
    """The paged virtual-memory READERS — the read analogues of the writer.

    A reader shares the 320-byte page arithmetic, RETURNS a value, and
    loads from memory (its deobfuscated word is XOR-masked before return).
    Grouped by result valtype so a caller can pick the width it needs:
    the 4-byte word reader (``->i32`` with ``i32.load``) is the one the
    AES round-key reads flow through; the byte reader (``->i32`` with
    ``i32.load8_u``) serves single-byte reads.

    Returns ``{"word": [idx...], "byte": [idx...], "i64": [...],
    "f32": [...], "f64": [...]}`` each ranked best-first (densest match).
    """
    out = {"word": [], "byte": [], "i64": [], "f32": [], "f64": []}
    scored = {k: [] for k in out}
    for f in mod.functions:
        params, results = _sig(mod, f)
        if len(results) != 1:
            continue
        instrs = mod.decode_function(f["func_idx"]) or []
        if not _has_page_arith(instrs):
            continue
        names = Counter(n for n, _, _, _ in instrs)
        loads = sum(v for k, v in names.items() if k.startswith("i32.load")
                    or k.startswith("i64.load") or k.startswith("f32.load")
                    or k.startswith("f64.load"))
        if loads == 0:
            continue
        # density of mask/deobf work as a tie-break score
        score = loads + names.get("i32.xor", 0) + names.get("i32.and", 0)
        r = results[0]
        if r == "i32":
            # distinguish byte vs word by the dominant load width
            if names.get("i32.load8_u", 0) + names.get("i32.load8_s", 0) \
               > names.get("i32.load", 0):
                scored["byte"].append((score, f["func_idx"]))
            else:
                scored["word"].append((score, f["func_idx"]))
        elif r == "i64":
            scored["i64"].append((score, f["func_idx"]))
        elif r == "f32":
            scored["f32"].append((score, f["func_idx"]))
        elif r == "f64":
            scored["f64"].append((score, f["func_idx"]))
    for k in out:
        out[k] = [i for _, i in sorted(scored[k], key=lambda t: -t[0])]
    return out


def find_fixslice_ks_funcs(mod) -> list:
    """Fixslice AES key-schedule candidates (lazy import of the canonical
    implementation in hsw_n_token_decrypt so there is a single source)."""
    from ..hsw_n_token_decrypt import _find_fixslice_ks_funcs
    return _find_fixslice_ks_funcs(mod)


def find_encrypt_entry(mod) -> Optional[int]:
    from ..hsw_n_token_decrypt import _find_encrypt_entry
    return _find_encrypt_entry(mod)


def _callees(mod, fn) -> Counter:
    return Counter(o[0] for n, o, _, _ in (mod.decode_function(fn) or [])
                   if n == "call" and o)


def find_aes_core_candidates(mod, limit: int = 12) -> list:
    """Rank the **bit-sliced AES core** candidates — the innermost encrypt
    routine, distinct from the PoW-containing orchestrator.

    Fingerprint of the n-token AES core (from the live dissection):
      * AND-heavy bit-sliced S-box: many ``i32.and`` AND ``i32.xor``;
      * reads/writes memory ONLY through paged helper calls — so it has
        **few or zero direct** ``i32.load``/``i32.store`` of its own;
      * carries the fixslice/bitslice masks
        (0x55555555 / 0x33333333 / 0x0F0F0F0F / 0x0F000F00);
      * moderate body size (an AES round core, not a megafunction).

    The orchestrator (which *contains* the PoW loop and writes the
    ciphertext) is explicitly de-ranked: it has direct loads/stores and a
    huge body. Returns a list of ``(func_idx, score, detail)`` best-first.
    """
    MASKS = {0x55555555, 0x33333333, 0x0F0F0F0F, 0x0F000F00,
             0xCCCCCCCC, 0xAAAAAAAA, 0xF0F0F0F0}
    ranked = []
    for f in mod.functions:
        params, results = _sig(mod, f)
        instrs = mod.decode_function(f["func_idx"]) or []
        if not instrs:
            continue
        names = Counter(n for n, _, _, _ in instrs)
        n_and = names.get("i32.and", 0)
        n_xor = names.get("i32.xor", 0)
        if n_and < 40 or n_xor < 40:
            continue
        consts = {o[0] & 0xFFFFFFFF for n, o, _, _ in instrs
                  if n == "i32.const" and o}
        n_masks = len(consts & MASKS)
        if n_masks == 0:
            continue
        direct_mem = sum(v for k, v in names.items()
                         if k.startswith("i32.load") or k.startswith("i32.store")
                         or k.startswith("i64.load") or k.startswith("i64.store"))
        n_calls = sum(v for k, v in names.items() if k == "call")
        body = f["code_end"] - f["code_start"]
        # Core score: reward AND/XOR density + masks + paged-only I/O
        # (calls, not direct loads); penalise direct memory + huge bodies.
        score = (n_and + n_xor) + n_masks * 50 + min(n_calls, 400) \
            - direct_mem * 8 - max(0, body - 8000) // 100
        ranked.append((f["func_idx"], score, {
            "sig": (params, results), "and": n_and, "xor": n_xor,
            "masks": n_masks, "direct_mem": direct_mem,
            "calls": n_calls, "body": body,
        }))
    ranked.sort(key=lambda t: -t[1])
    return ranked[:limit]


_AES256_RCON = {0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80, 0x1b, 0x36}


def find_rcon_aes_funcs(mod, min_rcon: int = 8, limit: int = 16) -> list:
    """Locate the **n-token** AES path by its INLINE AES-256 round constants.

    The request/response AES is fixslice (found by its bit-masks) and fires
    **0x during** ``hsw(jwt)`` — so :func:`find_aes_core_candidates`, which keys
    on those masks, points at the wrong path for the n-token (verified 2026-12-18;
    see ``research/ntoken-residual.md``). The n-token AES is a different,
    VM/table-style implementation that embeds the AES-256 Rcon schedule
    ``{01,02,04,08,10,1b,20,36,40,80}`` as ``i32.const`` immediates and DOES run
    during ``hsw(jwt)``.

    Rank every function by how many distinct Rcon values it embeds
    (``>= min_rcon`` of 10), excluding the fixslice funcs. Returns
    ``[(func_idx, n_rcon, {'body','shl','writes_u32w'})...]`` best-first.
    Structural only (no sandbox); confirm membership with a gated
    :meth:`NTokenToolkit.census_calls` (the real path fires; fixslice does not).
    """
    fixslice = set(find_fixslice_ks_funcs(mod))
    u32w = find_u32_writer(mod)
    out = []
    for f in mod.functions:
        instrs = mod.decode_function(f["func_idx"]) or []
        if not instrs:
            continue
        consts = {o[0] & 0xFFFFFFFF for n, o, _, _ in instrs
                  if n == "i32.const" and o}
        nr = len(consts & _AES256_RCON)
        if nr < min_rcon or f["func_idx"] in fixslice:
            continue
        names = Counter(n for n, _, _, _ in instrs)
        writes = sum(1 for n, o, _, _ in instrs
                     if n == "call" and o and o[0] == u32w)
        out.append((f["func_idx"], nr, {
            "body": f["code_end"] - f["code_start"],
            "shl": names.get("i32.shl", 0),
            "writes_u32w": writes,
        }))
    out.sort(key=lambda t: (-t[1], -t[2]["writes_u32w"]))
    return out[:limit]


# ===========================================================================
# Instrumentation builders
# ===========================================================================
def _ring_record(ring_base: int, counter_addr: int, n_slots: int,
                 rec_size: int, fields: list) -> bytes:
    """Emit a circular-ring record of ``fields`` (list of (offset, value_bytes)).

    slot = (*counter % n_slots) * rec_size; then store each field at
    ring_base + slot + offset; then *counter += 1. Circular so the LAST
    ``n_slots`` records survive even across millions of calls — the key to
    catching a late/post-PoW phase.
    """
    def slot_dst(fieldoff: int) -> bytes:
        b = bytearray()
        b += _c(ring_base)
        b += _c(counter_addr) + _LOAD + _c(n_slots) + _REM_U
        b += _c(rec_size) + _MUL
        b += _ADD
        if fieldoff:
            b += _c(fieldoff) + _ADD
        return bytes(b)

    out = bytearray()
    for off, val in fields:
        out += slot_dst(off)
        out += val
        out += _STORE
    # *counter += 1
    out += _c(counter_addr) + _c(counter_addr) + _LOAD + _c(1) + _ADD + _STORE
    return bytes(out)


def build_fnid_prologue(fnid_addr: int, fn_idx: int) -> bytes:
    """Write the running function index to a cell on entry. Splice into
    every function of interest so a writer/reader capture can record WHICH
    function performed each access (FNID-tagging)."""
    return _c(fnid_addr) + _c(fn_idx) + _STORE


def build_writer_ring_prologue(gate_addr: int, counter_addr: int,
                               ring_base: int, n_slots: int,
                               fnid_addr: Optional[int] = None) -> bytes:
    """Gated circular-ring capture for the u32 writer ``(base,value,offset)``.

    Records ``(addr=base+offset, value)`` (+ optional ``*fnid``) for the
    last ``n_slots`` writes while ``*gate != 0``. Splice at the writer's
    code offset 0.
    """
    rec_size = 12 if fnid_addr is not None else 8
    fields = [
        (0, _lget(0) + _lget(2) + _ADD),   # addr = base + offset
        (4, _lget(1)),                     # value
    ]
    if fnid_addr is not None:
        fields.append((8, _c(fnid_addr) + _LOAD))
    body = _ring_record(ring_base, counter_addr, n_slots, rec_size, fields)
    return _c(gate_addr) + _LOAD + _IF_VOID + body + _END


def reader_result_kind(mod, reader_idx: int) -> str:
    """'i32' or 'i64' — the result width of a paged reader (determines the
    capture record layout)."""
    f = next((x for x in mod.functions if x["func_idx"] == reader_idx), None)
    if f is None:
        raise KeyError(f"no function {reader_idx}")
    _params, results = _sig(mod, f)
    if len(results) != 1 or results[0] not in ("i32", "i64"):
        raise ValueError(f"reader {reader_idx} result {results} unsupported")
    return results[0]


def build_reader_wrapper(mod, writer: ModuleWriter, reader_idx: int,
                         gate_addr: int, counter_addr: int,
                         ring_base: int, n_slots: int) -> int:
    """Add a wrapper around a paged word/byte/i64 reader and return its index.

    Supports readers ``(i32[,i32]) -> i32`` (byte/word) and
    ``(i32[,i32]) -> i64`` (the 64-bit page reader — round keys are often
    read as 64-bit pairs, which expand to stride-4 words). The wrapper calls
    the original reader, records the args + returned value into a circular
    ring while the gate is open, and returns the value unchanged. For i64 the
    record is 16 bytes ``(a0, a1, lo32, hi32)``; for i32 it is 12 bytes
    ``(a0, a1_or_0, word)``. Redirect call sites with
    :func:`redirect_calls_in_function`.
    """
    f = next((x for x in mod.functions if x["func_idx"] == reader_idx), None)
    if f is None:
        raise KeyError(f"no function {reader_idx}")
    params, results = _sig(mod, f)
    if params not in (["i32", "i32"], ["i32"]) or results[0] not in ("i32", "i64"):
        raise ValueError(f"reader {reader_idx} sig {params}->{results} unsupported")
    nparam = len(params)
    ret_local = nparam            # one fresh local (i32 or i64) after params
    a1 = _lget(1) if nparam == 2 else _c(0)

    code = bytearray()
    for i in range(nparam):
        code += _lget(i)
    code += _call(reader_idx)
    code += _lset(ret_local)
    if results[0] == "i64":
        lo = _lget(ret_local) + _I32_WRAP_I64
        hi = _lget(ret_local) + _I64_CONST_32 + _I64_SHR_U + _I32_WRAP_I64
        rec = _ring_record(ring_base, counter_addr, n_slots, 16, [
            (0, _lget(0)), (4, a1), (8, lo), (12, hi)])
        local_decl = [(1, "i64")]
    else:
        rec = _ring_record(ring_base, counter_addr, n_slots, 12, [
            (0, _lget(0)), (4, a1), (8, _lget(ret_local))])
        local_decl = [(1, "i32")]
    code += _c(gate_addr) + _LOAD + _IF_VOID + rec + _END
    code += _lget(ret_local)      # return the value unchanged
    code += _END

    return writer.add_function(f["type_idx"], local_decl, bytes(code))


def redirect_calls_in_function(mod, writer: ModuleWriter, target_fn: int,
                               from_idx: int, to_idx: int) -> int:
    """Rewrite every ``call from_idx`` inside ``target_fn`` to ``call to_idx``.

    Returns the number of call sites redirected. Because only this
    function's call sites change, reads made by every OTHER function
    (the PoW inner loop) still hit the original callee and are never
    captured — automatic, precise function-scoping.
    """
    n = 0
    for name, ops, code_off, length in (mod.decode_function(target_fn) or []):
        if name == "call" and ops and ops[0] == from_idx:
            writer.code.splice_code(target_fn, code_off, n_replace=length,
                                    new_bytes=_call(to_idx))
            n += 1
    return n


def add_peek_poke(mod, writer: ModuleWriter) -> None:
    """Add ``__peek32(addr)->i32`` and ``__poke32(addr,val)`` exports so JS
    can read/reset the scratch rings."""
    t_pk = next((i for i, (p, r) in enumerate(mod.types)
                 if p == ["i32"] and r == ["i32"]), None)
    if t_pk is None:
        t_pk = writer.add_type(["i32"], ["i32"])
    t_po = next((i for i, (p, r) in enumerate(mod.types)
                 if p == ["i32", "i32"] and r == []), None)
    if t_po is None:
        t_po = writer.add_type(["i32", "i32"], [])
    writer.add_function(t_pk, [], bytes([0x20, 0x00, 0x28, 0x02, 0x00, 0x0b]),
                        export_name="__peek32")
    writer.add_function(t_po, [], bytes([0x20, 0x00, 0x20, 0x01, 0x36, 0x02, 0x00, 0x0b]),
                        export_name="__poke32")


# ===========================================================================
# Forward-test oracle (falsify a captured schedule against the keystream)
# ===========================================================================
def forward_test_schedule(rk_words: list, iv: bytes, ct: bytes, pt: bytes,
                          counter_start: int = 0) -> Optional[bytes]:
    """Falsifiable test: do 120 captured fixslice round-key words reproduce
    the known CTR keystream?

    keystream block i = AES(key, iv || be32(start+i)) and, for CTR,
    ct[16i:16i+16] XOR pt[16i:16i+16]. If ``aes256_encrypt(rk, blk0, blk1)``
    matches the first two keystream blocks, ``rk`` IS the n-token schedule;
    we then invert it to the 32-byte master (self-verifying). Returns the
    master on success, else ``None`` (nothing fabricated).
    """
    if len(rk_words) < 120 or not pt or len(ct) < 16:
        return None
    rk = [w & 0xFFFFFFFF for w in rk_words[:120]]
    ks0 = bytes(a ^ b for a, b in zip(ct[:16], pt[:16]))
    blk0 = iv + ((counter_start) & 0xFFFFFFFF).to_bytes(4, "big")
    blk1 = iv + ((counter_start + 1) & 0xFFFFFFFF).to_bytes(4, "big")
    try:
        c0, _c1 = _fs.aes256_encrypt(rk, blk0, blk1)
    except Exception:
        return None
    if c0 != ks0:
        return None
    # schedule reproduces the keystream -> recover + self-verify the master
    from ..hsw_keys_local import _invert_schedule
    return _invert_schedule(rk)


# ===========================================================================
# The toolkit object — pin a build, derive structure, run captures
# ===========================================================================
@dataclass
class Located:
    version: str
    wasm_sha256: str
    n_functions: int
    u32_writer: Optional[int]
    page_readers: dict
    fixslice_funcs: list
    encrypt_entry: Optional[int]
    aes_cores: list                      # [(func_idx, score, detail)]
    exports: list = field(default_factory=list)


class NTokenToolkit:
    """Pinned, structural n-token instrumentation harness.

        tk = NTokenToolkit("ad5b825b...")   # pin ONE build for the whole run
        loc = tk.locate()                   # structural indices (offline parse)
        reads = tk.capture_reads_in_function(aes_core, loc.page_readers['word'][0])
        master = tk.try_recover_from_reads(reads)
    """

    def __init__(self, version: Optional[str] = None):
        from .. import version as _v
        from ..hsw_bridge import HSWAnalyzer
        self.version = version or _v.latest_version()
        info = HSWAnalyzer(self.version).analyze()
        self.wasm = bytes.fromhex(info["wasm_bytes_hex"])
        self.wasm_sha256 = info.get("wasm_sha256", "")
        self.mod = WasmModule(self.wasm)

    # -------------------------------------------------- structure
    def locate(self) -> Located:
        readers = find_page_readers(self.mod)
        cores = find_aes_core_candidates(self.mod)
        return Located(
            version=self.version,
            wasm_sha256=self.wasm_sha256,
            n_functions=len(self.mod.functions),
            u32_writer=find_u32_writer(self.mod),
            page_readers=readers,
            fixslice_funcs=find_fixslice_ks_funcs(self.mod),
            encrypt_entry=find_encrypt_entry(self.mod),
            aes_cores=cores,
            exports=[e["name"] for e in self.mod.exports],
        )

    def reader_callees(self, fn: int) -> dict:
        """Which paged readers ``fn`` calls directly, and how often —
        ``{reader_idx: count}``. Use this to wire ``capture_reads_in_function``
        to a (core, reader) pair with a non-zero call count before spending a
        full PoW ``hsw(jwt)`` run."""
        readers = find_page_readers(self.mod)
        allr = set(sum(readers.values(), []))
        cc = _callees(self.mod, fn)
        return {r: cc[r] for r in sorted(allr) if cc.get(r)}

    def plan(self, loc: Optional[Located] = None) -> list:
        """For each AES-core candidate, report its paged-reader callees.
        Returns ``[(core_idx, score, {reader_idx: count})...]`` best-first —
        the shortlist of (core, reader) pairs worth a scoped jwt capture."""
        loc = loc or self.locate()
        out = []
        for idx, score, _d in loc.aes_cores:
            out.append((idx, score, self.reader_callees(idx)))
        return out

    # -------------------------------------------------- sandbox run
    def _run(self, patched: bytes, pre_pokes: dict, gate_addr: int,
             read_regions: dict, jwt: Optional[str] = None,
             timeout: float = 120.0, mode: str = "jwt") -> dict:
        """Boot the Node/jsdom sandbox, instantiate the patched WASM, open
        ``gate_addr``, run ``window.hsw(jwt)`` (or ``hsw(1, pt)`` for mode
        'enc'), close the gate, and read back ``read_regions`` =
        ``{name: (addr, nbytes)}``. Returns ``{name: bytes, '__token': str}``.
        """
        import requests
        from .. import version as _v

        if jwt is None:
            now = int(time.time())
            b64u = lambda b: base64.urlsafe_b64encode(b).rstrip(b"=").decode()
            jwt = (b64u(json.dumps({"alg": "HS256", "typ": "JWT"}).encode()) + "."
                   + b64u(json.dumps({"s": "00000000", "d": 0, "t": now,
                                      "exp": now + 600}).encode()) + ".fake")

        rt = JsRuntime()
        try:
            rt.eval(f"globalThis.__patched_wasm_b64='{base64.b64encode(patched).decode()}';")
            rt.eval(_HOOK_JS)
            r = requests.get(_v.asset_url(self.version, "hsw.js")); r.encoding = "utf-8"
            rt.eval(r.text, suppress=True)
            rt.eval("(async()=>{try{await window.hsw(1,new Uint8Array(0));}"
                    "catch(e){}})();", suppress=True)
            for _ in range(80):
                time.sleep(0.1)
                if rt.eval("globalThis.__hsw_exports") is not None:
                    break
            if rt.eval("globalThis.__hsw_exports") is None:
                raise RuntimeError("patched WASM never instantiated")

            pokes = " ".join(f"e.__poke32({a},{v});" for a, v in pre_pokes.items())
            if mode == "enc":
                call = ("const p=new Uint8Array(32);for(let i=0;i<32;i++)p[i]=0x41;"
                        "const r=await window.hsw(1,p);"
                        "globalThis.__tok=(r&&r.length!=null)?btoa(String."
                        "fromCharCode.apply(null,Array.from(r))):'';")
            else:
                call = (f"const r=await window.hsw({json.dumps(jwt)});"
                        "globalThis.__tok=(typeof r==='string')?r:'';")
            rt.eval(f"""globalThis.__done=0;globalThis.__tok='';
                (async()=>{{const e=globalThis.__hsw_exports;
                {pokes} e.__poke32({gate_addr},1);
                try{{ {call} }}catch(ex){{globalThis.__err=String(ex);}}
                finally{{e.__poke32({gate_addr},0);}} globalThis.__done=1;}})();""",
                    suppress=True)
            for _ in range(int(timeout * 4)):
                if rt.eval("globalThis.__done"):
                    break
                time.sleep(0.25)

            out = {"__token": rt.eval("globalThis.__tok") or "",
                   "__err": rt.eval("globalThis.__err")}
            for name, (addr, nbytes) in read_regions.items():
                arr = rt.eval(f"(function(){{return Array.from(new Uint8Array("
                              f"globalThis.__hsw_memory.buffer,{addr},{nbytes}));}})()") or []
                out[name] = bytes(arr)
            return out
        finally:
            try:
                rt.close()
            except Exception:
                pass

    def attribute_reader(self, reader_idx: int, mode: str = "jwt",
                         timeout: float = 180.0, min_body: int = 800) -> dict:
        """Per-function dynamic read attribution for ``reader_idx``.

        FNID-tags every *substantial* function (body >= ``min_body``, and
        never a reader/writer), writing its index to a cell on entry, then
        increments ``counter[*FNID]`` inside the reader's prologue. Reads
        are attributed to the nearest substantial ancestor on the stack.

        Tagging only substantial functions is essential: the paged readers
        call a tiny leaf deobf primitive, and if that primitive were tagged
        it would clobber FNID right before every read and swallow the
        attribution. Excluding small leaves makes FNID track the real
        caller — the AES core shows up as a clean mid-frequency band well
        below the PoW millions. Returns ``{func_idx: read_count}``.
        """
        FNID, CBASE, GATE = 779_000, 780_000, 760_000
        max_fidx = max(f["func_idx"] for f in self.mod.functions)
        readers = find_page_readers(self.mod)
        skip = set(sum(readers.values(), [])) | {find_u32_writer(self.mod), reader_idx}
        writer = ModuleWriter(self.mod)
        for f in self.mod.functions:
            if f["func_idx"] in skip:
                continue
            if (f["code_end"] - f["code_start"]) < min_body:
                continue
            writer.code.splice_code(f["func_idx"], 0, n_replace=0,
                                    new_bytes=build_fnid_prologue(FNID, f["func_idx"]))
        # reader prologue: if *GATE: *(CBASE + *FNID*4) += 1
        addr = (_c(CBASE) + _c(FNID) + _LOAD + _c(4) + _MUL + _ADD)
        incr = (_c(GATE) + _LOAD + _IF_VOID
                + addr + addr + _LOAD + _c(1) + _ADD + _STORE
                + _END)
        # NB: addr pushed twice (store dst, then load src) — recompute inline
        writer.code.splice_code(reader_idx, 0, n_replace=0, new_bytes=incr)
        add_peek_poke(self.mod, writer)
        patched = writer.emit()

        regions = {"c": (CBASE, (max_fidx + 1) * 4)}
        res = self._run(patched, {}, GATE, regions, timeout=timeout, mode=mode)
        # counters start at 0 in fresh linear memory; index by func_idx
        raw = res["c"]
        out = {}
        for f in self.mod.functions:
            v = struct.unpack_from("<I", raw, f["func_idx"] * 4)[0]
            if v:
                out[f["func_idx"]] = v
        out["__token_len"] = len(res["__token"])
        out["__err"] = res["__err"]
        return out

    def census_calls(self, fn_indices: list, mode: str = "jwt",
                     timeout: float = 150.0) -> dict:
        """Count how many times each function in ``fn_indices`` is invoked
        during one ``hsw(jwt)`` (or ``hsw(1)`` for mode 'enc').

        The clean discriminator for the n-token AES core: it fires once per
        cipher block (hundreds of times for a ~3KB token + the tag block),
        whereas PoW/SHA helpers fire millions of times. Returns
        ``{func_idx: count}``.
        """
        GATE, BASE = 760_000, 770_000
        writer = ModuleWriter(self.mod)
        for i, fi in enumerate(fn_indices):
            addr = BASE + i * 4
            pro = (_c(GATE) + _LOAD + _IF_VOID
                   + _c(addr) + _c(addr) + _LOAD + _c(1) + _ADD + _STORE
                   + _END)
            writer.code.splice_code(fi, 0, n_replace=0, new_bytes=pro)
        add_peek_poke(self.mod, writer)
        patched = writer.emit()

        pre = {BASE + i * 4: 0 for i in range(len(fn_indices))}
        regions = {"counts": (BASE, len(fn_indices) * 4)}
        res = self._run(patched, pre, GATE, regions, timeout=timeout, mode=mode)
        raw = res["counts"]
        counts = {}
        for i, fi in enumerate(fn_indices):
            counts[fi] = struct.unpack_from("<I", raw, i * 4)[0]
        counts["__token_len"] = len(res["__token"])
        counts["__err"] = res["__err"]
        return counts

    # -------------------------------------------------- captures
    # Scratch layout (kept well inside the ~1.2MB linear memory, away from
    # the working region; reader rings are small because scoping removes
    # the PoW flood).
    _GATE = 760_000
    _RCTR = 760_016
    _RRING = 764_000           # reader ring base
    _RSLOTS_DEFAULT = 8192     # 8192 * 12B = 96KB -> ends < 860KB

    def capture_reads_in_function(self, target_fn: int, reader_idx: int,
                                  n_slots: int = _RSLOTS_DEFAULT,
                                  timeout: float = 120.0,
                                  mode: str = "jwt") -> dict:
        """Capture ``(arg0, arg1, word)`` for every read ``target_fn`` makes
        through ``reader_idx`` during one ``hsw(jwt)`` — and nothing else.

        Returns ``{"reads": [(arg0,arg1,word)...], "total": int,
        "wrapped": bool, "token": str}``. ``total`` is the raw call count;
        if it exceeds ``n_slots`` only the last ``n_slots`` survive (grow
        it, or — better — pick a tighter ``target_fn``).
        """
        kind = reader_result_kind(self.mod, reader_idx)
        rec_size = 16 if kind == "i64" else 12
        writer = ModuleWriter(self.mod)
        wrapper_idx = build_reader_wrapper(
            self.mod, writer, reader_idx,
            self._GATE, self._RCTR, self._RRING, n_slots)
        n = redirect_calls_in_function(self.mod, writer, target_fn,
                                       reader_idx, wrapper_idx)
        add_peek_poke(self.mod, writer)
        patched = writer.emit()

        regions = {"ring": (self._RRING, n_slots * rec_size)}
        res = self._run(patched, {self._RCTR: 0}, self._GATE, regions,
                        timeout=timeout, mode=mode)
        raw = res["ring"]
        # Reconstruct in capture order: slots fill sequentially, so for a
        # read count <= n_slots the non-zero slots ARE the chronological
        # read sequence (relied on for ordered round-key detection). If the
        # count exceeds n_slots the ring wrapped and only the last n_slots
        # survive — grow n_slots or tighten target_fn. An i64 read expands to
        # two uniform (a0, a1, word) entries at stride-4 (lo @ a1, hi @ a1+4).
        recs = []
        for i in range(n_slots):
            if kind == "i64":
                a0, a1, lo, hi = struct.unpack_from("<IIII", raw, i * rec_size)
                if (a0, a1, lo, hi) != (0, 0, 0, 0):
                    recs.append((a0, a1, lo))
                    recs.append((a0, a1 + 4, hi))
            else:
                a0, a1, w = struct.unpack_from("<III", raw, i * rec_size)
                if (a0, a1, w) != (0, 0, 0):
                    recs.append((a0, a1, w))
        return {"reads": recs, "slots_used": len(recs), "call_sites": n,
                "wrapped": n > 0, "token": res["__token"], "err": res["__err"]}

    def capture_writes_in_function(self, target_fn: int,
                                   writer_idx: Optional[int] = None,
                                   n_slots: int = 16384,
                                   ring_base: int = 764_000,
                                   timeout: float = 120.0,
                                   mode: str = "jwt") -> dict:
        """Capture ``(addr, value)`` for every write ``target_fn`` makes through
        the u32 writer during one ``hsw(jwt)`` — the write analogue of
        :meth:`capture_reads_in_function`.

        Redirects only the ``call writer`` sites **inside** ``target_fn`` to a
        recording wrapper, so writes made by any other function (the PoW inner
        loop writes through the same helper) are excluded. Uses a LINEAR ring —
        the FIRST ``n_slots`` writes survive — because a key schedule is written
        early in the function, so linear beats circular here. Returns
        ``{"writes": [(addr,value)...], "slots_used", "call_sites", "token",
        "err"}``. Point ``target_fn`` at a :func:`find_rcon_aes_funcs` candidate
        to scope capture to the n-token AES path.
        """
        u32w = writer_idx if writer_idx is not None else find_u32_writer(self.mod)
        if u32w is None:
            raise RuntimeError("no u32 writer found on this build")
        GATE, CTR = self._GATE, self._RCTR
        wf = next((x for x in self.mod.functions if x["func_idx"] == u32w), None)
        if wf is None:
            raise KeyError(f"no function {u32w}")
        writer = ModuleWriter(self.mod)

        def slot(off: int) -> bytes:
            b = _c(ring_base) + _c(CTR) + _LOAD + _c(8) + _MUL + _ADD
            return b + (_c(off) + _ADD) if off else b
        code = bytearray()
        code += _lget(0) + _lget(1) + _lget(2) + _call(u32w)          # real write
        code += _c(GATE) + _LOAD + _IF_VOID
        code += _c(CTR) + _LOAD + _c(n_slots) + _LT_U + _IF_VOID
        code += slot(0) + (_lget(0) + _lget(2) + _ADD) + _STORE       # addr=base+off
        code += slot(4) + _lget(1) + _STORE                           # value
        code += _c(CTR) + _c(CTR) + _LOAD + _c(1) + _ADD + _STORE     # ctr++
        code += _END + _END + _END
        wrapper = writer.add_function(wf["type_idx"], [], bytes(code))
        n = redirect_calls_in_function(self.mod, writer, target_fn, u32w, wrapper)
        add_peek_poke(self.mod, writer)
        patched = writer.emit()

        res = self._run(patched, {CTR: 0}, GATE, {"ring": (ring_base, n_slots * 8)},
                        timeout=timeout, mode=mode)
        raw = res["ring"]
        writes = []
        for i in range(n_slots):
            a, v = struct.unpack_from("<II", raw, i * 8)
            if (a, v) == (0, 0):
                break
            writes.append((a, v))
        return {"writes": writes, "slots_used": len(writes), "call_sites": n,
                "token": res["__token"], "err": res["__err"]}

    def capture_ct_writer_ring(self, n_slots: int = 16384,
                               ring_base: int = 900_000,
                               fnid: bool = False,
                               timeout: float = 120.0,
                               fnid_min_body: int = 800) -> dict:
        """Circular-ring capture over the u32 writer. Recovers the late/
        post-PoW ciphertext write-out (observed near virtual 0x114d28 on
        build ad5b825b). With ``fnid=True`` also FNID-tags every function so
        you can see WHICH function wrote the ct bytes.

        NOTE: a large writer ring collides with working memory; keep
        ``n_slots`` modest and ``ring_base`` clear of the bundle's heap.
        """
        u32w = find_u32_writer(self.mod)
        if u32w is None:
            raise RuntimeError("no u32 writer found on this build")
        GATE, CTR = 760_000, 760_016
        FNID = 760_032 if fnid else None
        writer = ModuleWriter(self.mod)
        pro = build_writer_ring_prologue(GATE, CTR, ring_base, n_slots, FNID)
        writer.code.splice_code(u32w, 0, n_replace=0, new_bytes=pro)
        if fnid:
            # tag only substantial functions (never readers/writer/leaf
            # primitives) so FNID tracks the real producer, not a leaf that
            # clobbers it right before the store.
            readers = find_page_readers(self.mod)
            skip = set(sum(readers.values(), [])) | {u32w}
            for f in self.mod.functions:
                if f["func_idx"] in skip:
                    continue
                if (f["code_end"] - f["code_start"]) < fnid_min_body:
                    continue
                writer.code.splice_code(f["func_idx"], 0, n_replace=0,
                                        new_bytes=build_fnid_prologue(FNID, f["func_idx"]))
        add_peek_poke(self.mod, writer)
        patched = writer.emit()

        rec_size = 12 if fnid else 8
        regions = {"ring": (ring_base, n_slots * rec_size)}
        res = self._run(patched, {CTR: 0}, GATE, regions, timeout=timeout)
        raw = res["ring"]
        recs = []
        for i in range(n_slots):
            if fnid:
                a, v, fid = struct.unpack_from("<III", raw, i * rec_size)
                if (a, v, fid) != (0, 0, 0):
                    recs.append((a, v, fid))
            else:
                a, v = struct.unpack_from("<II", raw, i * rec_size)
                if (a, v) != (0, 0):
                    recs.append((a, v))
        return {"writes": recs, "token": res["__token"], "err": res["__err"]}

    def locate_ciphertext(self, n_slots: int = 50000, ring_base: int = 360_000,
                          timeout: float = 180.0) -> dict:
        """Locate the n-token ciphertext in linear memory and attribute its
        emitter. Runs an FNID-tagged circular writer capture, matches the
        captured image against the returned token's ct, and reports the
        address, byte-match, and producing function. A demonstrated, working
        diagnostic (ct found at ~virtual 0x114d28 on recent builds).

        Best-effort: the ciphertext is written mid-run and the circular ring
        keeps only the last ``n_slots`` writes, so a variable post-ct PoW
        flush can occasionally bury it — re-run, or raise ``n_slots`` (note
        the ~1.2 MB linear-memory ceiling: ``ring_base + n_slots*12`` must stay
        below the ~0x100000 working region). Returns
        ``{ok, ct_addr_hex, ct_len, match, emitter_fnid, iv, ...}``.
        """
        from ..hsw_n_token_decrypt import _b64_decode, _split_wire
        cap = self.capture_ct_writer_ring(n_slots=n_slots, ring_base=ring_base,
                                          fnid=True, timeout=timeout)
        token, writes = cap["token"], cap["writes"]
        if not token or not writes:
            return {"ok": False, "reason": "no token/writes", "err": cap["err"]}
        split = _split_wire(_b64_decode(token))
        if split is None:
            return {"ok": False, "reason": "token too short"}
        ct, _tag, iv = split
        img, owner = {}, {}
        for a, v, fid in writes:
            for k in range(4):
                img[a + k] = (v >> (8 * k)) & 0xFF
                owner[a + k] = fid
        probe = min(64, len(ct))
        best = (0, None)
        for b in sorted(a for a in img if a >= 0x100000):
            m = sum(1 for i in range(probe) if img.get(b + i) == ct[i])
            if m > best[0]:
                best = (m, b)
        if best[1] is None or best[0] < probe * 0.8:
            return {"ok": False, "reason": f"ct not matched (best {best[0]}/{probe})",
                    "iv": iv.hex(), "ct_len": len(ct), "err": cap["err"]}
        b = best[1]
        full = sum(1 for i in range(len(ct)) if img.get(b + i) == ct[i])
        fids = Counter(owner.get(b + i) for i in range(len(ct)) if (b + i) in owner)
        return {"ok": True, "ct_addr_hex": hex(b), "ct_len": len(ct), "match": full,
                "emitter_fnid": fids.most_common(1)[0][0] if fids else None,
                "iv": iv.hex(), "err": cap["err"]}

    # -------------------------------------------------- recovery
    def try_recover_from_reads(self, capture: dict) -> Optional[bytes]:
        """Given a scoped read capture + the returned token, try to recover
        the n-token master: reconstruct contiguous 120-word round-key runs
        from the ``(arg0,arg1,word)`` reads and forward-test each against
        the token's own keystream."""
        from ..hsw_n_token_decrypt import _b64_decode, _split_wire
        token = capture.get("token") or ""
        if not token:
            return None
        raw = _b64_decode(token)
        split = _split_wire(raw)
        if split is None:
            return None
        ct, _tag, iv = split
        # We only have ct; the plaintext is captured separately. Without pt,
        # fall back to the schedule-inversion gate on any 120-word run.
        from ..hsw_keys_local import _invert_schedule
        reads = capture.get("reads") or []
        # Order reads by (arg0+arg1) address and look for stride-4 runs.
        by_addr = {}
        for a0, a1, w in reads:
            by_addr[a0 + a1] = w & 0xFFFFFFFF
        addrs = sorted(by_addr)
        run = []
        for a in addrs:
            if run and a != run[-1] + 4:
                m = self._try_run(run, by_addr)
                if m:
                    return m
                run = []
            run.append(a)
        if run:
            m = self._try_run(run, by_addr)
            if m:
                return m
        return None

    @staticmethod
    def _try_run(run, by_addr):
        from ..hsw_keys_local import _invert_schedule
        if len(run) < 120:
            return None
        words = [by_addr[a] for a in run]
        for off in range(0, len(words) - 119):
            m = _invert_schedule(words[off:off + 120])
            if m is not None:
                return m
        return None


# ===========================================================================
# Self-test — prove the forward-test oracle is sound (no sandbox needed)
# ===========================================================================
def _selftest_forward_test() -> bool:
    """`forward_test_schedule` must recover the master from a correct schedule
    + keystream, and must reject a wrong schedule. Uses pycryptodome as the
    ground-truth AES-256-CTR (counter = iv || be32)."""
    import os
    from Crypto.Cipher import AES
    key = os.urandom(32)
    rk = _fs.aes256_key_schedule(key)
    iv = os.urandom(12)
    ecb = AES.new(key, AES.MODE_ECB)
    ks = ecb.encrypt(iv + (0).to_bytes(4, "big")) + ecb.encrypt(iv + (1).to_bytes(4, "big"))
    pt = os.urandom(32)
    ct = bytes(a ^ b for a, b in zip(pt, ks))
    good = forward_test_schedule(rk, iv, ct, pt, 0) == key
    bad = forward_test_schedule(_fs.aes256_key_schedule(os.urandom(32)), iv, ct, pt, 0)
    return good and bad is None


# ===========================================================================
# CLI
# ===========================================================================
def _main(argv=None):
    import sys
    argv = argv if argv is not None else sys.argv[1:]
    cmd = argv[0] if argv else "locate"
    version = argv[1] if len(argv) > 1 else None

    if cmd == "selftest":
        ok = _selftest_forward_test()
        print(f"forward_test_schedule self-test: {'PASS' if ok else 'FAIL'}")
        return 0 if ok else 1

    if cmd == "map":
        # Deterministic structural map — always valid, reproducible on any
        # (hourly-rotating) build. No sandbox writer capture here.
        tk = NTokenToolkit(version)
        loc = tk.locate()
        print(f"version       : {loc.version}")
        print(f"wasm sha256   : {loc.wasm_sha256[:16]}..")
        print(f"functions     : {loc.n_functions}")
        print(f"u32 writer    : {loc.u32_writer}")
        print(f"page readers  : {loc.page_readers}")
        print(f"fixslice ks   : {loc.fixslice_funcs}  (request/response path)")
        print(f"encrypt entry : {loc.encrypt_entry}   (request path; fires 0x on hsw(jwt))")
        print("aes core candidates (mask-based; these are the REQUEST/response "
              "fixslice path — they fire 0x during hsw(jwt)):")
        for idx, score, d in loc.aes_cores[:6]:
            print(f"  fn {idx:5d}  score={score:6d}  sig={d['sig']} xor={d['xor']} "
                  f"and={d['and']} masks={d['masks']} direct_mem={d['direct_mem']} body={d['body']}")
        rcon = find_rcon_aes_funcs(tk.mod)
        print("n-token AES-path candidates (inline AES-256 Rcon; DO fire on "
              "hsw(jwt) — this is the n-token path, not the fixslice funcs above):")
        for idx, nr, d in rcon[:8]:
            print(f"  fn {idx:5d}  rcon={nr}/10  writes_u32w={d['writes_u32w']:4d} "
                  f"shl={d['shl']:4d} body={d['body']}")
        print("(for the ciphertext location + emitter, run: locate-ct)")
        return 0

    if cmd == "locate-ct":
        tk = NTokenToolkit(version)
        print("locating ciphertext in linear memory (best-effort writer capture)...")
        for attempt in range(1, 4):
            cx = tk.locate_ciphertext()
            if cx.get("ok"):
                print(f"ciphertext : {cx['ct_addr_hex']}  match {cx['match']}/{cx['ct_len']} bytes")
                print(f"ct emitter : fn {cx['emitter_fnid']}   iv {cx['iv']}")
                return 0
            print(f"  attempt {attempt}: not located ({cx.get('reason')}) — retrying")
        print("ciphertext: NOT located after 3 attempts (variable PoW flush; re-run)")
        return 1

    if cmd in ("locate", "aes-cores"):
        tk = NTokenToolkit(version)
        loc = tk.locate()
        print(f"version       : {loc.version}")
        print(f"wasm sha256   : {loc.wasm_sha256[:16]}..")
        print(f"functions     : {loc.n_functions}")
        print(f"u32 writer    : {loc.u32_writer}")
        print(f"page readers  : word={loc.page_readers['word'][:4]} "
              f"byte={loc.page_readers['byte'][:4]} "
              f"i64={loc.page_readers['i64'][:2]}")
        print(f"fixslice ks   : {loc.fixslice_funcs}")
        print(f"encrypt entry : {loc.encrypt_entry}")
        print("aes core candidates (best first):")
        for idx, score, d in loc.aes_cores:
            print(f"  fn {idx:5d}  score={score:6d}  sig={d['sig']} "
                  f"and={d['and']} xor={d['xor']} masks={d['masks']} "
                  f"direct_mem={d['direct_mem']} calls={d['calls']} body={d['body']}")
        return 0

    print(f"unknown command {cmd!r}; use 'map', 'locate-ct', 'locate', "
          "'aes-cores', or 'selftest'")
    return 2


if __name__ == "__main__":
    raise SystemExit(_main())
