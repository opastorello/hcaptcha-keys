# The n-token key — the open residual (research notes)

The request / response (hsw) and the fingerprint (hsj) keys are fully recovered,
verified, and published hourly. The **n-token key is the one that resists** — and
this note documents, honestly, *why*, with the concrete leads for a future crack.
It matches the pre-existing project note ("the per-build n-token master key is
never materialised as 32 contiguous bytes").

---

## What the n-token is

`window.hsw(jwt)` returns the **n-token** (the PoW + fingerprint blob). Cipher:
**AES-256-CTR**, counter block `iv || be32(counter)`. The token wire form is
`ct(N) || tag(16) || iv(12) || ver(1)`; the 16-byte trailing block is a separate
AES block, not a MAC. The key is **build-static** (same for every n-token of a
given asset build), so recovering it would decrypt any third party's n-token for
that build.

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
- **Reading your *own* n-tokens** — a key-free plaintext capture is possible once
  the encrypt entry's virtual read-trace is reconstructed (path 1 above).
  Decrypting a *third party's* n-token is what still needs the key.

## Status

Parked as the **open residual**, with a materially sharper diagnosis this session:
the n-token uses a distinct, paged-virtual-memory, bit-sliced AES behind a heavy
PoW, so the fixslice write-interception that solved request/response does not
transfer. The three protocol keys that matter are solved and shipping; the n-token
key is a separate, bounded RE project with the clear, falsifiable next experiments
above.
