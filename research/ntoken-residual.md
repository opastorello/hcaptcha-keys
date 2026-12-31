# The n-token — reversed (was: "the open residual", research notes)

> **CORRECTION (2026-12-31): the n-token is solved, and this document's central
> premise is wrong.** The n-token is **not** AES-256-CTR, has **no**
> `ct(N) ‖ tag(16) ‖ iv(12) ‖ ver(1)` wire layout, has **no** build-static AES
> master key, and there is **no** AES (virtualised or otherwise) in the n path.
> The real construction is a custom 32-byte ARX hash (`284`), a 32-byte-state
> stream generator (`888`), and a 31-bit modular-permutation container (`1188`),
> keyed by the per-challenge JWT `d` claim XOR a 32-byte build-static constant
> `K`:
>
> ```
> raw    = b64decode(n) = 0x00 ‖ leftover ‖ W×u32le ‖ 0x05      (len = 4W+3)
> sealed = inv1188(raw)
> payload = (sealed XOR stream888(hash284(JWT.d) XOR K))[1:]
> ```
>
> See [`ntoken-format.md`](./ntoken-format.md) for the full specification and
> [`../src/hcaptcha/ntoken.py`](../src/hcaptcha/ntoken.py) for a working decoder
> (pinned to build `6ca8b47b`, tested by `tests/test_ntoken.py` with a
> synthetic vector of the same wire shape).
>
> **What this means for the log below.** The entries from 2026-11-30 to
> 2026-12-19 are retained as a historical record of an investigation that
> assumed the wrong cipher. Wherever this document says "AES-256-CTR",
> "build-static n-token master key", "separate AES block", "Rcon AES
> functions", "bytecode VM", or "open residual", that framing is superseded:
> the negative results were negative for a construction the token does not use,
> and the actual per-build constant `K` is present in the bundle (as 32
> byte-valued constants) and the per-challenge key is the JWT `d` claim. The
> 2026-12-18 and 2026-12-19 sections carry individual correction notes.

The request / response (hsw) and the fingerprint (hsj) keys are fully recovered,
verified, and published hourly. The n-token (the `window.hsw(jwt)` output) is
solved as well — it is described in
[`ntoken-format.md`](./ntoken-format.md); the notes below document how the
earlier AES-CTR hypothesis was investigated and eventually falsified.

---

## What the n-token is

`window.hsw(jwt)` returns the **n-token** (the PoW + fingerprint blob). Its
actual format (build `6ca8b47b`) is:

```
raw = b64decode(n) = 0x00 ‖ leftover ‖ W×u32le ‖ 0x05        (len(raw) = 4W+3)
sealed = inv1188(raw)                 # 31-bit bit-pack + modular permutation
buf    = sealed XOR stream888(state)  # buf[0] = 0x00, payload = buf[1:]
state  = hash284(JWT payload "d") XOR K
```

The key material is the **per-challenge JWT `d` claim** (a 296-char session
string) plus a 32-byte **build-static XOR constant `K`**; there is no
build-static AES master key, no `tag`/`iv`/`version` fields, and no AES in the
n path. See [`ntoken-format.md`](./ntoken-format.md) §1–§2 for the exact
constants, passes, payload tape format, and verification. The remainder of this
file is the historical investigation (kept for the record; see the correction
notes on the 2026-12-18/19 entries).

## What a live dissection shows (build `ad5b825b…`, 2026-11-30)

A full runtime census + memory dissection of `window.hsw(jwt)` on a current build
sharpened the picture considerably and **corrected an earlier assumption** (that
the n-token reused the request-key fixslice path). The reality:

1. **The n-token path is Proof-of-Work-dominated.** During one `hsw(jwt)` the
   u32 virtual writer and the deobf reader fire **tens of millions** of times
   (hashcash/SHA search). The AES body-encrypt is a vanishing fraction of that
   traffic — so any *broad* write/read capture drowns in PoW noise (and a large
   capture region collides with working memory and traps `unreachable`).

2. **The n-token does NOT use the request-key fixslice functions.** The fixslice
   key-schedule / encrypt functions that `hsw(1)` / `hsw(0)` use (the ones the
   write-interception extractor inverts) fire **zero** times during `hsw(jwt)`
   (verified by gated call-census). The n-token body is encrypted by a *separate*
   AES implementation — an AND-heavy (bit-sliced S-box) function that has **no
   direct loads/stores at all**: it reads and writes exclusively through the
   paged virtual-memory helper calls.

3. **Everything sensitive lives in XOR-masked paged virtual memory.** Exhaustive
   scans of raw linear memory, taken right after the call, find **none** of:
   - the 32-byte key (keystream-oracle scan over every window — 0 hits),
   - a self-consistent standard AES-256/192/128 expanded key schedule (0 hits),
   - the token ciphertext or IV (0 hits — see point 4).
   The key schedule exists only as deobfuscated-on-demand paged words, exactly the
   documented anti-RE design.

4. **The ciphertext never materialises contiguously.** `ct`/`iv` are absent from
   linear memory immediately after the call: the token is assembled on the **JS**
   side from WASM output that is freed (and zeroed) before control returns. Gated
   write-interception scoped to the encryptor captures its internal virtual-memory
   writes, but they contain **neither** the ciphertext **nor** an invertible
   fixslice-32 schedule.

5. **The only cleartext in linear memory is a transient page cache** — 320-byte
   deobfuscated pages, each headed by a `u64` refcount (`01 00 00 00 00 00 00 00`
   at stride 328). This is the virtual-memory page cache, *not* the n-token
   plaintext, and it coincidentally matched the old 328-stride plaintext heuristic.

Net: on this build class the n-token key, its schedule, its plaintext, and its
ciphertext all live inside the obfuscated paged virtual address space and never
appear as recoverable contiguous bytes in observable linear memory.

## Deeper dissection — the write/read interception results (pinned ad5b825b)

A follow-up push built a full capture toolkit (all pinned to one build hash,
since indices rotate hourly and cross-build indices are meaningless):

- **Build pinning is mandatory.** Asset bundles stay fetchable by hash, so pin
  one `version` and re-derive every function index *structurally* per run. The
  u32 writer is `find_u32_writer` (sig `(i32,i32,i32)->()`, `320`+`div_u`+`rem_u`,
  most `store8`); the page **readers** are its read analogues (same page
  arithmetic, result `[i32]` — byte + word variants; plus `[i64]`/`[f32]`/`[f64]`).

- **The ciphertext *is* written through the u32 writer, late (post-PoW).** A
  circular ring over the writer (keeping the last N of ~1.08M writes) recovers
  the full `ct` contiguously in the token-assembly region (observed at virtual
  `0x114d28`, 3273/3274 bytes). So the earlier "ct never materialises" was a
  capture-window artefact, not a true absence — but it only appears in the final
  window and the region is **shared with PoW scratch**.

- **The ct producer is a high-level orchestrator (not a leaf).** FNID-tagging
  every non-helper function (write the running index to a cell on entry; have the
  writer record it on each ct-region write) fingerprints the function that writes
  the *correct* final ct bytes. It is a large `(i32)->i32` orchestrator that
  **contains the PoW loop** (gating reads to its scope still captures ~1M SHA-1
  reads: the `67452301/98badcfe/10325476/c3d2e1f0` constants and the ASCII
  hashcash stamp are plainly visible). The AES is a sub-computation nested inside.

- **Every gating axis is PoW-contaminated.** Time-window, address-range, and
  function-scope gating all drown in PoW (which outweighs the AES by ~6 orders of
  magnitude). No clean 60- or 120-word schedule run (read ~once/block) surfaced;
  the high-frequency reads are all SHA-1 state.

The remaining surgical step is to isolate the **innermost** AES routine (the
function that reads the round-key schedule, not the orchestrator), gate the
reader-return capture to *that* function with precise entry/exit flags, and then
forward-test its round-key reads against the keystream. That is a further,
bounded RE effort; the toolkit (pinned structural detection, writer/reader
interception with return-value capture via epilogue `local.tee`, FNID tagging,
circular rings) is now in place to do it.

## The toolkit, packaged — `src/hcaptcha/tools/ntoken_toolkit.py`

The instrumentation machinery is now a single reusable, pinned module. Pin one
build (`NTokenToolkit(version)`); every index is re-derived structurally per run.
API: `locate()` (writer / page readers / fixslice funcs / encrypt entry / AES-core
candidates), `plan()` (core→reader callee map), `census_calls(fns)` (per-function
call counts during `hsw(jwt)`), `attribute_reader(reader)` (per-function dynamic
read attribution), `capture_reads_in_function(target, reader)` (the marquee:
scoped read capture), `capture_ct_writer_ring(fnid=True)` (ct locator + producer),
`forward_test_schedule(rk, iv, ct, pt)` (falsify a schedule vs the keystream).

Two methodological advances over the prior push:

1. **Call-site-redirect scoping.** `capture_reads_in_function` adds a wrapper
   `wrap(a)=reader(a); ring.record(a,ret); return ret` and rewrites only the
   `call reader` sites **inside** `target_fn` to it. This captures a function's
   **direct** reads and excludes reads made by its callees — automatic, precise
   function-scoping with no entry/exit flags and no dead-local hunting. It is the
   right tool to lift the AES out of the PoW, *if* the AES is a distinct function.

2. **Substantial-only FNID tagging.** The paged readers/writer call a tiny leaf
   deobf primitive (on build `07e917ea`, `fn 276`, a 13-byte `(i32)->i64` with no
   store ops). If that leaf is FNID-tagged it clobbers the FNID cell right before
   every read/write and swallows the attribution — the earlier "fn 276 wrote the
   ct / made 139M reads" was this artefact (a leaf that cannot even store).
   Tagging only functions with `body >= ~800` (never readers/writer) makes FNID
   track the real producer. **Always exclude leaf primitives from FNID tagging.**

## Live re-map on build `07e917ea…` (2026-11-30)

With the fixed attribution the n-token pipeline resolves cleanly (`hsw(jwt)`, my
crafted `d:0` JWT, token ≈ 4.1 KB, whole run ~8 s):

- **The request/fixslice path is NOT the n-token path.** `_find_encrypt_entry`
  (`fn 497`) and the fixslice KS funcs (`fn 340`, `654`) fire **0** times during
  `hsw(jwt)` — they are the request/response encryptors. The n-token uses a
  separate path (already stated; now verified by per-function census).
- **The PoW inner loop is `fn 930`/`503`/`1061`/`1203`, each ~200 000 calls.**
  `fn 930` (xor=661, body 13524) is the hash compression; the hashcash search ran
  ~200 k iterations for this token. This is the ~6-orders-of-magnitude flood.
- **The ciphertext IS written to linear memory and its emitter is `fn 1203`.**
  A 40 k-slot circular writer ring with correct FNID recovers the ct at virtual
  **`0x115d58`, 4093/4094 bytes**, all attributed to `fn 1203`. But `fn 1203` is
  **inside the PoW loop** (200 k calls) and is AND-heavy (and=70, xor=3) — a
  byte-deobf **emitter** that reads a small scratch via the byte reader and copies
  the finished ct out. It is not the AES.
- **The AES-CTR encrypt fires once** (loops the whole buffer internally). The
  once-firing XOR-heavy paged read+write cores (`fn 904` xor=463, `1045` xor=214,
  `551`, `363`) were each scope-captured. Their direct reads are **scattered**
  (e.g. `fn 1045`: 455 distinct words read once each) — **no contiguous stride-4
  round-key run, and no 120-word window reproduces a fixslice schedule** in
  address order or capture order.

**The wall, confirmed twice.** Across two deep sessions the round-key schedule
never surfaces as a recoverable fixslice run through the paged readers from any
single function. Either the n-token AES holds its round keys in WASM **locals**
after a one-time load (so they are never re-read from paged memory), or its
bitslice representation / key-read layout differs from the request path's
RustCrypto `fixslice32`. The documented invariant holds: *the master key never
materialises as 32 contiguous bytes, nor as an invertible schedule in observable
paged memory.*

**Attacks exhausted this session (all negative — do not repeat; build
`3dc66794`, single pinned process so indices stay consistent):**
- Scope-captured the five once-firing XOR-heavy paged read+write cores
  (`942`/`569`/`290`/`521`/`826`) through **every** reader width — word, byte,
  and the **i64** reader (round keys read as 64-bit pairs → stride-4 words). The
  i64 reader returns the same ~8300 scattered words for *every* core (shared
  hash/state buffer at large virtual addresses like `0x47932eb3`), i.e. it is not
  a key path. No core's reads contain a contiguous stride-4 run, an address- or
  read-ordered 120-word fixslice window, or a `_masters_from_stream` hit.
- **Two-token intersection** (round keys are build-static, plaintext/IV vary):
  captured each core's reads for two distinct tokens and kept only the
  `(addr→value)` pairs identical across both. Core `942` reads 455 words that are
  *all* build-static but scattered (longest contiguous run = 1); `569` similar;
  `826` has 1918 static of ~7500. None of the static residues invert to a
  schedule.
- **8-word master brute**: the 32-byte master = 8 build-static u32 words, so every
  8-consecutive-word window of the static/read-ordered sets was tried as an
  AES-256-CTR key (little- and big-endian, reversed, counters 0/1/2), gated by the
  plaintext-shape oracle. No hit — the master is not read as 8 consecutive words
  on the encrypt path.

Net: the key material is genuinely not observable through the paged **reads** of
the encrypt path. The next real lever is a bytecode-level tap of the AES core's
round loop (log the `local.get`/XOR round-key operands directly), which first
needs the round structure located in the core's bytecode — a larger manual RE
effort, and it assumes the identified cores are the AES rather than fused/inlined
with surrounding ops. The toolkit now carries i64-reader capture + the two-token
and master-brute primitives to resume from.

**The plaintext is walled too (key-free "read your own n-token" does not work
by memory observation).** The n-token CTR is *not* in-place over an observable
buffer: capturing the u32 writer stream and taking the **first** value written to
each ciphertext address (the pre-XOR plaintext, if in-place) yields the
ciphertext again, not plaintext — those addresses are written exactly once (the
ct store). Only the finished ct reaches linear memory (confirmed at virtual
`0x114d28`, 3220/3226 bytes); the plaintext is assembled and encrypted entirely
inside the obfuscated paged space. So decrypting even your *own* token still needs
either the key or a round-loop/local-state tap, not a buffer snapshot.

## Reproducible toolkit CLI

The toolkit is runnable directly (re-derives everything structurally per build):

    python -m hcaptcha.tools.ntoken_toolkit map        # structural map (deterministic)
    python -m hcaptcha.tools.ntoken_toolkit locate-ct  # ct address + emitter (best-effort)
    python -m hcaptcha.tools.ntoken_toolkit aes-cores   # ranked AES-core candidates
    python -m hcaptcha.tools.ntoken_toolkit selftest    # forward-test oracle (offline, PASS)

`map` is deterministic and the right starting point on any (hourly-rotating)
build; `locate-ct` is best-effort (retries 3x — the circular writer ring can miss
the ct under a variable PoW flush); `selftest` proves `forward_test_schedule`
recovers a known master from a correct schedule+keystream and rejects a wrong one.

**Next-class attacks (each a distinct, larger effort), for a future run:**
- **Local-state capture.** If the round keys live in locals, scope-capturing
  paged reads can't see them. Splice a counter/value tap at the AES core's
  `add_round_key` XOR sites (the `local.get rk_i` operands) to log the round-key
  words as they are consumed — needs locating the core's round loop in bytecode.
- **Keystream known-plaintext → algebraic key recovery.** Capture the plaintext
  (upstream of `fn 1203`) to get `keystream = ct XOR pt` as exact ground truth,
  then attack the specific bitslice AES with the keystream/counter pairs.
- **Init-time schedule write.** If the schedule is computed at module
  instantiation (before `hsw(jwt)`), capture the writer **ungated from the first
  instantiation write** (the current gate opens only for the call), not mid-call.

## The strongest remaining lead (the experiment to finish)

Use **known-keystream as ground truth**, but source the three pieces from the
encryptor's *virtual* I/O (not raw memory):

1. Instrument the deobf **reader** (not the writer), gated to the single n-token
   encrypt call, to record every `(virtual_addr → deobfuscated_word)` the
   encryptor consumes. Among these are the plaintext words and the round-key
   words it reads.
2. Reconstruct the plaintext `pt` from the ordered reads; take `ct`/`iv` from the
   returned token → `keystream = ct XOR pt` (a correctly-aligned pair at last).
3. From the same read trace, pull the round-key array the encryptor uses and
   **forward-test it directly** against the keystream:
   `aes_encrypt(captured_round_keys, iv||be32(start)) == keystream_0` ?
   iterate the representation (bit-slice layout, word/byte order, whitening) until
   it reproduces the keystream. The keystream makes every hypothesis falsifiable.

Alternatively, isolate the **key-schedule write-burst**: the n-token schedule is
written **once at instantiation** to virtual memory. Gate writer-capture to the
key-schedule function during instantiation only, with a small bounded ring (to
dodge the working-memory collision), and recover the burst there.

Both are bounded but genuine multi-step RE tasks; neither is a quick win, because
the reader/writer helpers are shared with the PoW inner loop and must be scoped
precisely to the AES call.

## What works today without the key

- **request / response / hsj keys** — fully recovered + verified + published.
- **n-token** — **solved**: decoded with the per-challenge JWT `d` claim and
  the build constant `K` (`src/hcaptcha/ntoken.py`, see
  [`ntoken-format.md`](./ntoken-format.md)). No memory capture is needed, and
  no key "recovery" is involved: the `d` claim is carried in the request's
  `c.req` JWT, and `K` is a 32-byte constant embedded in the build.

## Status

**Solved (2026-12-31).** The n-token is not AES-CTR and does not use a
build-static AES master key; it is `1188(seal(payload))` with
`seal = (0x00 ‖ payload) XOR stream888(hash284(JWT.d) XOR K)`, as specified in
[`ntoken-format.md`](./ntoken-format.md). The "open residual" framing and the
AES-CTR/bytecode-VM diagnosis below are retained only as a historical record of
the investigation.

## Update 2026-12-07: Broad census + function identification

### Session summary

Build tested: `1ec86753c01650a95eef6334...` (sha256 `3499bb6cea72...`)

### Validated findings

| Discovery | Status | Evidence |
|-----------|--------|----------|
| Keystream ground-truth | ✅ | `pt[0:32]=zeros` → `ks[0:16]==ct[0:16]` |
| Oracle for forward-test | ✅ | `AES(K, iv\|\|be32(0)) == ks_block0` |
| Request/response keys ≠ n-token | ✅ | All extracted keys tested, none match |
| Surgical capture via paged readers | ✅ | 0 reads across all candidates |
| Fixslice functions (275,331,412,511) | ✅ | Fire 0 times during hsw(jwt) |
| Gating mechanism | ✅ | Works correctly (fixslice fires during hsw(1,pt)) |
| Wasabi instrumentation | ✅ | 178 hooks inserted, 37MB output |

### Function census during hsw(jwt)

**High-frequency (PoW/SHA path):**
| fn | calls | body | role |
|----|-------|------|------|
| 344 | 1,042,963 | 1988 | SHA-1 core |
| 853 | 816,167 | 9683 | PoW helper |
| 893 | 814,101 | 2013 | PoW helper |
| 899 | 814,078 | 1103 | PoW helper |
| 816 | 814,044 | 1011 | PoW helper |
| 1091 | 456,265 | 1752 | PoW helper |
| 630 | 275,697 | 1668 | PoW helper |
| 399 | 273,650 | 1862 | PoW helper |
| 525 | 273,626 | 1461 | PoW helper |
| **567** | **273,597** | **8523** | **SHA-1 hashcash (confirmed)** |

**Low-frequency (potential AES/assembly):**
| fn | calls | body | notes |
|----|-------|------|-------|
| 960 | 158 | 1966 | Control/orchestration |
| 239 | 102 | 1099 | SipHash-like (i64.xor + i64.rotl) |
| 387 | 76 | 9486 | Unknown |
| 1048 | 57 | 5217 | Unknown |

### fn 567: SHA-1 hashcash (confirmed)

**Captured byte reads reveal SHA-1 IVs:**
```
val=0x67452301  (SHA-1 H0)
val=0xefcdab89  (SHA-1 H1)
val=0x98badcfe  (SHA-1 H2)
val=0x10325476  (SHA-1 H3)
val=0xc3d2e1f0  (SHA-1 H4)
```

**Hashcash stamp in ASCII:**
- `30323a31` = "1:20" (hashcash v1 format)
- fn 567 is definitively the **SHA-1 PoW solver**, NOT AES

**Reader attribution:**
- fn 567 → 44M byte reads via fn 552 (byte reader)
- fn 567 → 509k word reads via fn 233 (word reader)

### fn 960 / fn 239: NOT AES

**fn 960:**
- Low AES fingerprint (11 AND, 2 XOR)
- Control/index data reads (values: 1, 3, 4, 6, 8, addresses)
- Calls: byte reader 27x, word reader 5x, fn 498 13x

**fn 239:**
- Uses i64.xor (12) + i64.rotl (12) → SipHash pattern
- Reads ASCII-like data (`0x6f726373` = "scro", `0x6c6c` = "ll")
- NOT AES encryption

### Critical insight: fixslice functions never fire

The fixslice functions (275, 331, 412, 511) have the perfect AES fingerprint:
- fn 412: 258 AND, 776 XOR, 4 fixslice masks
- fn 275: 179 AND, 635 XOR, 4 fixslice masks

But they fire **0 times** during hsw(jwt), only during hsw(1,pt).

This confirms the n-token uses a **completely separate encryption path**.

### Revised hypothesis

The n-token AES-256-CTR encryption must be:
1. **Inlined** into a function we haven't identified
2. Using **different structure** than fixslice (no masks 0x55555555, etc.)
3. Possibly in a **low-call-count function** (1-50 calls) for final assembly

The 112 functions that fire include many with 10-50 calls that weren't deeply analyzed.

### Tools created this session

| File | Purpose |
|------|---------|
| `tools/census_aes.py` | Census call counts for AES candidates |
| `tools/census_enc.py` | Verify gating works via hsw(1,pt) |
| `tools/census_broad.py` | Broad census of all substantial functions |
| `tools/analyze_960_239.py` | Deep analysis of mid-frequency candidates |
| `tools/analyze_567.py` | Deep analysis of fn 567 |
| `tools/find_small_aes.py` | Find small functions with AES fingerprint |
| `tools/capture_567_bytes.py` | Capture byte reads from fn 567 |
| `tools/capture_960_239.py` | Capture reads from fn 960/239 |
| `tools/check_567_calls.py` | Check direct vs indirect calls in fn 567 |
| `tools/check_498.py` | Analyze fn 498 (intermediary) |

### Next steps

1. **Census low-frequency functions** (1-50 calls) for AES fingerprint
2. **Check functions that fire AFTER PoW** completes (the final encrypt step)
3. **Instrument fn 387** (76 calls, 9486 body) - large unexplored function
4. **Wasabi load hook** on direct i32.load sites to capture memory addresses
5. **Memory dump** at multiple points during hsw(jwt) to find round-key patterns

## Update 2026-12-07 (continued): Deep function analysis

### Single-fire functions with 10/10 AES Rcon

Found 9 functions that fire **exactly once** during hsw(jwt) and contain all 10 AES Rcon values:

| fn | body | AND | XOR | word_reads | byte_reads | i64_reads |
|----|------|-----|-----|------------|------------|-----------|
| 1075 | 30064 | 52 | 234 | 741 | 274 | 10 |
| 212 | 13594 | 16 | 141 | 476 | 89 | - |
| 799 | 15840 | 94 | 54 | 108 | 73 | 98 |
| 451 | 8938 | 108 | 27 | 10 | 29 | 1 |
| 1127 | 11393 | 28 | 86 | 107 | 59 | 22 |
| 1172 | 16185 | 50 | 57 | 171 | 142 | 91 |
| 268 | 33541 | 63 | 25 | 121 | 465 | 130 |
| 970 | 24114 | 75 | 2 | 60 | 251 | 31 |
| 824 | 12110 | 35 | 37 | 114 | 127 | 23 |

All are initialization/setup functions that run once per token generation.

### fn 1074: Best direct-load candidate

From subagent analysis (capture-direct-loads):

| fn | loads | instrs | rot | xor | reader_calls | Notes |
|----|-------|--------|-----|-----|--------------|-------|
| **1074** | 77 | 5103 | 0 | 135 | 41 | No rotates (not SHA). Best AES candidate |
| 1012 | 72 | 3546 | 128 | 35 | 17 | SHA-like (rotates) |
| 903 | 67 | 3670 | 128 | 33 | 17 | SHA-like (rotates) |
| 567 | 22 | 4308 | 224 | 363 | 21 | SHA-1 hashcash (confirmed) |

fn 1074 fires **1 time** during hsw(jwt) and reads from memory table at base **0x101624**:
- `0x671660b3` at offset 0x04
- `0x20832045` at offset 0x10
- `0xcd7ceed1` at offset 0x14
- `0x7864bdc6` at offset 0x1c
- `0x8d0c209a` at offset 0x20

These values did NOT match the keystream oracle when tested as an AES key.

### fn 1127: i64 reader candidate

fn 1127 makes 1772 i64 reads with 32-bit values that look like potential key material:
- `0x447024cb`, `0xde300e5e`, `0x2d271a23`, `0x15d0a1b0`
- `0x36e6f75f`, `0xafeccee7`, `0x47dc9b83`, `0xee490265`

Tested first 8 values + sliding windows: **no keystream match**.

### Key insight: paged readers return bytes, not words

All paged reader captures return **byte-sized values** (0-255) even through the "word reader". The values are likely:
1. S-box lookups (AES S-box entries)
2. Individual bytes of key material that need reconstruction
3. Obfuscated data that needs XOR-demasking

### Ghidra WASM analysis

Downloaded ghidra-wasm-plugin v2.4.0 for static analysis:
- `C:\Users\opastorello\Desktop\ghidra-wasm-plugin.zip`
- Requires installation in Ghidra (File → Install Extensions)

### Conclusion so far

The n-token AES key is NOT directly observable through any single paged reader capture.
The key may be:
1. Computed inline from multiple sources
2. Stored in WASM locals (not memory)
3. Assembled from byte-sized lookups that need reconstruction

## Update 2026-12-07: Ghidra WASM Static Analysis

Successfully loaded hsw.wasm into Ghidra with patched ghidra-wasm-plugin (fixed checkAncestry compatibility for Ghidra 12.1.3).

### Key Function Identifications via Decompilation

**fn 1075 = AES-256 Key Expansion** (address: 800d1812)
- 312,867 chars decompiled code (massive function)
- 235 XOR operations
- 486 shift operations  
- Contains Rcon values: 0x1b (4x), 0x36 (3x)
- 741 calls to fn 233 (word reader)
- 274 calls to fn 552 (byte reader)
- 323 calls to fn 498

**fn 1077 = CTR XOR step** (address: 800d8d9b)
- Called from export `fd` with param_1 == -0x15c0e2f0
- Core operation: `keystream = fn_241(offset) ^ param_2`
- Writes XORed bytes to memory buffer

**fn 241 = Keystream table lookup** (address: 8000e2e1)
- Simple: `return *(param1 % 0x60 + 100)`
- Reads from 96-byte table at linear memory offset 100

**Export `fd`** = Main dispatcher (address: 800fdfb0)
- Dispatches based on param_1 magic values to different operations

### Linear Memory Data (Initialized)

```
0x00: 11 00 00 00 08 00  (header)
0x06: 06 03 0b 0f 0e 0a 0d 04 07 01 0c 02 05 09  (permutation table - 14 bytes)
0x64: 2a cd 54 3e 9a 44 aa e4 6a 69 37 33 ...    (96-byte table used by fn 241)
```

### Next steps for key extraction

1. **Deep analyze fn 1075** - capture its round key generation at runtime
2. **Hook memory writes** at addresses where round keys are stored after fn 1075 runs
3. **Trace fn 241** lookups to understand keystream generation mechanism
4. **Decompile fn 498** (323 calls from key expansion) - may be S-box lookup
5. **Analyze initialized data at 0x64** - this 96-byte table feeds the keystream

## Update 2026-12-07: Full binary scan + browser analysis

### Exhaustive binary scan results

**Key NOT found as contiguous 32 bytes in WASM binary:**
- Scanned entire data section (63,449 bytes)
- Scanned entire code section (1,037,097 bytes)
- Tested every 32-byte window against multiple (IV, CT[0:16]) pairs
- **Result: No match** - confirms the key is never materialized contiguously

### Browser-based n-token analysis (build 5709b5d2...)

Generated real n-tokens via `window.hsw(jwt)` in hCaptcha iframe:

**Plaintext structure is NOT zeros:**
```
CT[0:4] samples:
  0011c264, 00121720, 000294e3, 000a7531, 00020762
```
- CT[0] is ALWAYS 0x00
- CT[1:4] varies per token

**Interpretation:** `pt[0] = ks[0]` (plaintext's first byte is SET to equal keystream's first byte).
This makes `ct[0] = ks[0] XOR pt[0] = 0x00` as a constant marker byte.
**The plaintext is designed to mask keystream's first byte.**

### Function usage confirmed via census

| fn | calls | role |
|----|-------|------|
| 1075 | 1 | AES key expansion |
| 498 | 175M | Paged XOR writer (PoW + encrypt) |
| 241 | 529M | 96-byte table lookup |
| 1077 | **0** | NOT used (despite Ghidra showing XOR logic) |
| fixslice (275,331,412,511) | **0** | NOT used for n-token |

### Revised status

The n-token key is:
1. **Not contiguous in binary** - computed from scattered sources
2. **Not visible through paged readers** - reads are byte-sized S-box lookups
3. **Not passed through crypto.subtle** - all encryption in WASM
4. **Build-static** - same key for all tokens of a given build

**Remaining attack surface:**
- Hook the 198 WASM imports (a-z, A-Z, ...) to capture what JS passes to WASM
- Instrument fn 1075 entry with custom WASM patching
- Reverse the key derivation from initialized data section

## Update 2026-12-07: Key derivation analysis (exhaustive)

### Derivation methods tested - ALL NEGATIVE

| Method | Test | Result |
|--------|------|--------|
| SHA256(version) | Hash of 32-byte build version | ✗ |
| version[:32] | Raw version bytes as key | ✗ |
| SHA256(wasm) | Hash of entire WASM binary | ✗ |
| SHA256(data_section) | Hash of WASM data section | ✗ |
| data_section[:32] | First 32 bytes of data section | ✗ |
| XOR(block_i, block_j) | XOR of adjacent 32-byte blocks in init data | ✗ |
| XOR(init_data, version) | XOR of init data with version | ✗ |
| HMAC(salt, version) | HKDF-style with salts (hcaptcha, n-token, hsw, aes, key) | ✗ |
| Binary scan | Every 32-byte window in 1.1MB WASM | ✗ |

### Conclusion

**The n-token master key derivation is genuinely complex.** It is not a simple hash, HMAC, or XOR of observable data. The key is likely:

1. **Computed through the WASM execution** - not derivable from static analysis alone
2. **Dependent on import function return values** - JS provides runtime inputs
3. **Assembled from scattered sources** - no single contiguous read

### Why this is hard

The design appears intentional:
- Key expansion (fn 1075) fires ONCE and reads through obfuscated paged memory
- Captured reads are byte-sized (S-box entries), not key material
- 198 JS imports provide runtime values that influence computation
- The hsw.js is 1.7MB of obfuscated code

### Viable next steps (significant effort required)

1. **WASM binary patching**: Inject logging instructions into fn 1075 to capture locals
2. **Browser debugging**: Set breakpoints in DevTools WASM debugger during hsw() call
3. **Full decompilation**: Analyze the 312K-char fn 1075 decompilation to trace data flow
4. **Import function hooking**: Intercept WASM instantiation and wrap all imports

### Browser-based capture attempts (2026-12-07)

**Approach 1: Hook WebAssembly.instantiate**
- Hooks installed in main frame before navigation
- BUT: iframe has separate JS context - hooks don't apply
- WASM loaded in iframe before hooks can be injected

**Approach 2: Script instrumentation via camoufox-reverse**
- Attempted to rewrite hsw.js (1.7MB) with call taps
- Result: `unsupported_program_syntax` - too obfuscated for regex mode
- AST mode would need property filters but file too large

**Approach 3: Direct memory access**
- WASM Memory object hidden inside JS closures
- Not exposed on window or _sharedLibs.packages
- Global search found 0 ArrayBuffers > 100KB

**Key function identification (current build):**

| fn | calls | body size | XOR ops | role |
|----|-------|-----------|---------|------|
| 221 | 1 | 18008 | 561 | KEY EXPANSION (new build) |
| 498 | 1 | 30038 | 241 | Paged XOR writer |
| 586 | 1 | 14765 | 160 | Unknown |
| 1075 | 1 | 242 | 3 | Wrapper (old build it was larger) |

**fn 221 analysis:**
- 1827 i32.const values, 820 large (>=65536)
- Calls fn 1010 (u32_writer) 90 times
- Calls byte reader fn 203 25 times
- NO 32-byte key found as consecutive i32.const values

### Status: Parked

The n-token key extraction is parked as a **bounded but significant RE project**. The request/response keys are solved and shipping. This key would enable third-party n-token decryption but is not required for the primary use cases.

### Collected IV/CT pairs (for future cryptanalysis)

See `tools/browser_pairs.json` - 8 pairs across 2 builds, all CT[0] = 0x00.

## Final session 2026-12-07: Exhaustive analysis

### All approaches exhausted

| Approach | Result |
|----------|--------|
| Binary scan (1.1MB WASM) | 0 matches in any 32-byte window |
| Data section (63KB, 11 segments) | 0 matches |
| Linear memory (1.2MB after hsw) | 0 matches |
| i32.const from fn 221 (624 unique large values) | 0 matches in 617 combinations |
| Known-plaintext XOR attack | 0 matches |
| Paged reader captures | Only control values (0x14, 0x06) |
| Browser WASM memory intercept | Memory in iframe closure, inaccessible |
| Chrome DevTools heap snapshot | 21MB, too complex to parse |

### Conclusion

**The n-token master key is genuinely protected:**
- NOT stored contiguously anywhere (binary, memory, data sections)
- NOT derivable from i32.const values in key expansion function
- NOT captured through paged memory readers
- Computed through complex runtime operations that combine scattered sources

### Manual debugging required

The only viable path forward is **manual WASM debugging** in Chrome DevTools:

1. Navigate to hCaptcha demo in Chrome
2. Open DevTools > Sources > find hsw.wasm
3. Set breakpoint at fn 221 entry
4. Trigger hsw() call
5. Inspect locals and stack at key expansion points
6. Trace how the 32-byte key is assembled

This requires human interaction with the debugger and cannot be automated through MCP tools.

### Status: PARKED

The n-token key extraction is parked. The request/response keys work. This key would enable third-party n-token decryption but requires significant manual RE effort.

## Final WASM patching attempt (2026-12-07)

### Approach: Instrument fn 221 to capture output buffers

Patched fn 221 (key expansion) to store arg0/arg1 pointers at function ENTRY, then read their contents after hsw() completes.

**Results:**
```
arg0 = 0xfebb8 (output buffer pointer)
arg1 = 0xff1d0 (output buffer pointer)
*arg0 = 00000000...00000000 (32 zeros)
*arg1 = 00000000...00000000 (32 zeros)
```

**Interpretation:** The output buffers are STILL zeros after hsw() completes. This means:
1. fn 221 is NOT the active key expansion for the n-token path, OR
2. The key is computed and used in-place without being stored to these buffers, OR
3. The buffers are cleared before control returns

### Full linear memory search post-hsw()

Searched entire 1.25MB linear memory after hsw() for any 32-byte window that produces the oracle keystream:
- **Result: 0 matches**

### Definitive conclusion

**The n-token AES-256 key NEVER exists as 32 contiguous bytes in observable memory at any point.**

The implementation uses one of:
1. **Streaming/incremental key derivation** - key bytes computed on-demand and immediately consumed
2. **WASM locals/registers** - key held in CPU registers during encryption, never written to memory
3. **Bit-sliced representation** - key stored in orthogonal bit-plane format, never as bytes

This is sophisticated anti-RE design that defeats all automated extraction approaches.

### Files cleaned up

Removed 42 experimental scripts from `tools/`:
- All `analyze_*.py`, `capture_*.py`, `census_*.py` experimental scripts
- All `check_*.py`, `find_*.py`, `test_*.py` debug scripts
- All intermediate JSON files except oracle data

**Retained:**
- `tools/update_keys.py` - main key extraction script
- `tools/ntoken_keystream.json` - keystream oracle for future work
- `tools/browser_pairs.json` - collected IV/CT pairs

## Update 2026-12-18: the live n-token tools were aimed at the wrong AES path

> **Correction (2026-12-31):** the conclusion that these single-fire "Rcon"
> functions are a *different* AES implementing the n-token is wrong. There is
> no AES in the n path at all (`research/ntoken-format.md` §1.5): the actual
> pipeline is `284`/`888`/`1188`/`618`. The inline AES-256 Rcon constants and
> "virtualised interpreter" signature are a false lead; the tools below were
> instrumenting the wrong primitives, not the wrong AES variant.

A fresh pinned-build session (build `c1200102fe22…`, wasm sha256 `8bf8de28…`,
1168 functions) produced a concrete diagnosis that **corrects** the live tooling
and re-confirms the wall from a new angle. Everything below is reproducible with
the `ntoken_toolkit` census + a pinned `--version`.

### The mis-targeting bug (why the automated n-token path never worked)

`recover_n_token_plaintext()` and `recover_ntoken_master_live()` both locate
their target with `_find_encrypt_entry()`, which ranks functions by **fixslice**
key-schedule callees. On this build that returns **fn 1323** — and a gated
call-census proves the fixslice KS funcs **and** that entry fire **zero times
during `hsw(jwt)`**:

| role | funcs | calls during `hsw(jwt)` |
|------|-------|--------------------------|
| fixslice KS (request/response path) | 626, 1000, 1323 | **0** |
| `_find_encrypt_entry()` result | 1323 | **0** |

So the plaintext tap never fires: `recover_n_token_plaintext()` returns a buffer
that is still **all zeros** (`_looks_like_ntoken_plaintext → False`), and the
"keystream" `ct ⊕ pt` degenerates to `ct`. The request/response extractor is
correct for *its* path (hsw(1)/hsw(0)), but the n-token uses a **different** AES
that the fixslice fingerprint cannot see. This is exactly why the automated
n-token recovery has always come back empty.

### The real n-token AES functions (identified structurally)

A broad call-census (all functions, `body ≥ 120`, gated to `hsw(jwt)`) plus an
AES fingerprint pass locates the n-token path by a different signature:
**single-fire functions carrying the full AES-256 round-constant set inline**
`{0x01,0x02,0x04,0x08,0x10,0x1b,0x20,0x36,0x40,0x80}` and writing through the
same u32 writer (fn `320`) the request path uses:

| fn | calls | body | inline Rcon | shl | writes via fn320 |
|----|-------|------|-------------|-----|------------------|
| 932  | 1 | 18010 | 10/10 | 400 | 239 |
| 1245 | 1 | 14491 | 10/10 | 397 | 192 |
| 1025 | 1 | 17120 | 10/10 | 235 | 189 |
| 1147 | 1 | 28779 | 10/10 |  71 | 263 |
| 1260 | 1 | 18097 | 10/10 |  12 |  94 |

These fire during `hsw(jwt)` (the fixslice funcs do not), so they — not the
fixslice path — are the n-token AES. The PoW flood is elsewhere (fn `762`
≈7.5M calls, `906` ≈1.8M, `620/641` ≈0.7M).

### Scoped writer capture of those functions — still no key (wall re-confirmed)

Redirecting only the `call 320` sites **inside** the union of the Rcon functions
to a recording wrapper (precise function-scoping, no PoW contamination) captured
**715 direct writes** in one `hsw(jwt)`. They are **virtual-machine bookkeeping,
not AES round keys** — page pointers (`0x00110df0`, `0x00110f20`), small control
ints (`0x36`, `0x14`, `0x09`), repeated `0x80000000` bit-plane masks, u64
refcounts. No contiguous stride-4 schedule run survives; the longest is 14 words.
Every reconstruction — address-ordered and capture-ordered 8-word windows (LE/BE,
reversed), stride-8 bitslice pairs, low-byte packing, and the fixslice
`_masters_from_stream` inversion — was falsified against the live token by the
key-free oracle (`AES-256-CTR decrypt → _looks_like_ntoken_plaintext`). **Zero
hits.**

Net: the n-token AES runs inside the **virtualized/paged interpreter** (the Rcon
functions dispatch every memory op through helper leaves; their direct writes are
only VM state), so the round-key schedule never materialises as contiguous words
in the writer stream — the same invariant as before, now shown for the *correct*
functions, not the request path.

### Sharpened next lever

The paged **write** interception is exhausted on the n-token path too. The
remaining falsifiable experiments, in order of leverage:

1. **Key-free real keystream first.** Retarget the plaintext tap away from
   `_find_encrypt_entry` (fixslice) onto the n-token encrypt orchestrator (one of
   the single-fire Rcon functions, or the ct emitter from `locate_ciphertext`),
   so `ct ⊕ pt` yields a *correctly-aligned* keystream on a live build (the
   existing tap returns zeros). That keystream makes every subsequent key
   hypothesis instantly falsifiable with `forward_test_schedule` / a raw
   `AES_ECB(key, iv‖be32(0))` check.
2. **Interpreter-level operand tap.** Because add-round-key is executed by a
   helper call (not an inline `i32.xor`), capture the **arguments** of the
   arithmetic/XOR helper while scoped to the n-token encrypt — the round-key word
   is one operand. This needs the helper's role pinned first.
3. Manual WASM debugging in DevTools remains the fallback, as previously noted.

Reusable harness added this session: a structural n-token-AES locator (inline
full-Rcon + fires-on-jwt) and a scoped **writer** capture (the read-scoped
marquee's write analogue), both pinned per build.

## Update 2026-12-19: the post-run memory dump does NOT yield a keystream

> **Correction (2026-12-31):** the memory observations are consistent with the
> real construction — raw linear memory is an encrypted image and the wasm
> works on logical (paged) memory — but the inferences from them are not. The
> n-token is not AES-CTR, so "no keystream from a dump" says nothing about a
> key; `raw[0] = 0x00` is the 1188 container header (not a ciphertext byte) and
> the trailing bytes are packed container words plus the literal `0x05` (not
> `tag(16)‖iv(12)‖ver(1)`). The real plaintext/keystream are described in
> `research/ntoken-format.md`.

Followed the "real keystream first" lever (dump linear memory after `hsw(jwt)`,
find the plaintext, `ks = ct ^ pt`). It does not work, for two independently
confirmed reasons — a useful dead-end to record so it is not retried blindly.

### `_looks_like_ntoken_plaintext` false-positives on a STATIC buffer

A full-memory dump after `hsw(jwt)` has exactly one region that passes
`_looks_like_ntoken_plaintext`: a ~2 KB buffer at a stable address (`0x104810`
on build `c1200102fe22`). It is **static** — byte-identical across three runs
with three different tokens/IVs except a single byte at offset 2064. A real
per-token plaintext (timing, fingerprint, counters) cannot be static, so this
is a constant template/scratch region, not the plaintext. The heuristic is too
loose on raw memory (>=700 B + >=3 `01 00..00` u64 markers is trivially met by a
mostly-zero structured buffer). `ct ^ (that buffer)` is therefore meaningless,
and its leading bytes look falsely "constant" only by coincidence.

### The ciphertext is not contiguous in linear memory

Searching the dump for the token's own `ct[:32]` (and `ct[64:96]`) returns
**NOT FOUND**: the n-token ciphertext is never laid down as a contiguous block
in linear memory (it is assembled scattered/paged, or written straight into the
returned base64). So there is no in-memory `ct` to align a plaintext against —
the dump-and-XOR premise has no ground truth.

Diffing two runs' full dumps, the per-token data lives in a scattered/paged
working area: the largest varying block is ~12 KB at `0x118aec` (carrying `u64=1`
markers), plus ~20 smaller varying runs (256 B–4 KB) around `0x116000-0x11e000`.
None is a clean contiguous plaintext or ciphertext.

### Consequence for the earlier key scans

The exact-oracle memory scans (raw 32-byte master; AES-256 key-expansion
recurrence, fwd/rev, all ct alignments) were run against the **invalid**
keystream above, so their negative results are **inconclusive** — they must be
re-run once a *true* keystream is obtained, not cited as "key absent from
memory."

### Call graph of the AES nest (for the next lever)

`1147 -> 846 -> {932, 1025, 232, 948, 823}`. A scoped read capture on hub `846`
via word-reader `404` (7194 reads) is dominated by a constant template
(`read[0] = 0x51ca7dcb = LE(buf[8:12])`; top-repeated words match the static
buffer), i.e. 846/404 reads the template, not round keys.

### Corrected next lever

A true keystream/plaintext requires a **mid-encryption tap**, not a post-run
dump: capture the CTR-XOR operands (plaintext word and keystream word as they
are combined) or the per-block keystream output as it is produced, scoped to the
encrypt driver. Only then is `AES(K, iv||be32(start)) == ks_block0` a valid
oracle; the master is still not in linear memory in any plain/expanded form
observed so far (locals or bitsliced). DevTools WASM breakpoints remain the
fallback.

---

## Update 2026-12-19 (session 2) — a validated oracle, dead-ends closed, root cause found

> **Correction (2026-12-31):** this section's oracle and "root cause" are
> invalid. `pt = ct XOR AES_ECB(K, iv‖be32(start+i))` assumes the wrong cipher
> and the wrong wire split (`ct`/`iv` are not fields of the real container), so
> its self-test only checks AES-CTR self-consistency and every candidate scan
> is negative by construction. The n-token is not AES-CTR: the keystream is
> `888(hash284(JWT.d) XOR K)` and the container is `1188`; no bytecode-VM AES
> exists to reverse-engineer. The build-static 32-byte `K` **is** a compiled
> constant (extractable from the wasm), while the per-challenge `d` claim is
> the other half of the seed. See `research/ntoken-format.md` and
> `src/hcaptcha/ntoken.py`.

The previous update left the memory scans "inconclusive" for want of a true
keystream. That was the wrong framing: a keystream is not needed to *verify* a
candidate key. A build-static key `K` is correct iff decrypting a **real
captured token's ciphertext** with it yields *structured* plaintext.

### The verification oracle (no keystream required)

For a candidate 32-byte `K` and a real token `(iv, ct)`:

```
pt = ct XOR AES_ECB(K, iv || be32(start + i))   for each 16-byte block i
```

try `start in {0,1,2}` (CTR vs GCM counter origin) and wire offset `in {0,1}`.
A correct key yields structured plaintext — `01 00 00 00 00 00 00 00` (u64 = 1)
markers, many zero bytes, Shannon entropy < 7.2, or > 55% printable — whereas a
wrong key gives uniform-random bytes. A **self-test** (encrypt synthetic
structured plaintext under a known key, then recover it through this path)
confirms the oracle fires on the correct key and not on noise.

### What this rules out (all under the validated oracle)

- **Static code immediates** — every window of 8 `i32.const` (little/big-endian,
  forward/reversed; 500,698 candidates), `i64.const` quads, and byte-valued
  `i32.const` runs: none decrypt.
- **Data section** — all 6 segments (64 KB), raw plus XOR-0xFF / byte-reverse /
  nibble-swap (256,736 candidates): none decrypt.
- **Captured runtime reads** (hub `846`, 7,194 reads) and **writes** (the inline
  Rcon AES functions, 715 writes): no 8-word window (raw or inverse-bitsliced)
  decrypts.
- **Post-run linear memory** — the IV, the counter blocks `iv||be32(k)`, the
  ciphertext, and any natural AES-256 key schedule are all **absent**: the crypto
  working state is wiped/relocated before `hsw(jwt)` returns.

So the key is **not** a compiled constant, and it never appears in any standard
layout in any artifact capturable from outside the encryption.

### Root cause — the AES runs inside a bytecode VM

A per-function call census of one `hsw(jwt)` explains why. The most
AES-arithmetic function (fn `1180`: 662 XORs, 224 `rotl`, 14 KB body) is called
**355,292** times, and a small helper (fn `762`) **7.47 million** times — orders
of magnitude above blocks x rounds. These are per-element handlers of a
**bytecode interpreter**: the AES is virtualized. That is exactly why
function-scoped read/write capture only ever yields VM bookkeeping (page
pointers, refcounts) and never clean round keys.

### The remaining lever

Recovering the key now means reverse-engineering the VM itself: locate the
interpreter dispatch, identify the handlers implementing the logical AES
key-schedule and round operations, and trace the key through them. That is
manual, multi-session work. The upside is that the verification oracle above
makes any future candidate — however it is obtained — instantly checkable, which
is the piece that was missing before.
