# The hsw n-token — format and construction (reversed, build `6ca8b47b`)

**Status: solved.** This document replaces the earlier "n-token key is the open
residual" framing in [`ntoken-residual.md`](./ntoken-residual.md). The n-token
is **not** AES-CTR, has **no** `ct‖tag‖iv‖ver` wire layout, and has **no**
build-static AES master key. It is a custom construction:

```
n (base64 text)
  → raw    = b64decode(n) = 0x00 ‖ leftover ‖ W×u32le ‖ 0x05
  → sealed = inv1188(raw)                 # 31-bit pack + modular permutation
  → buf    = sealed XOR stream888(state)  # buf[0] = 0x00, payload = buf[1:]
  → state  = hash284(JWT payload "d") XOR K_build
```

* The key material is the **JWT payload `d` claim** (the per-challenge 296-char
  session string) combined with a 32-byte **build-static XOR constant `K`**.
  `K` alone does not decrypt anything: a different `d` gives a different
  keystream. Both the `d` claim and the JWT travel in the request (`c.req`), so
  decrypting a captured request body does not require a secret master key.
* There is **no AES anywhere in the n path** (and no SHA-2/xxHash; the only
  other crypto in `hsw` is ChaCha-family RNG / memory-image encryption). The
  fixslice AES functions that `hsw(1)`/`hsw(0)` use fire **zero** times during
  `hsw(jwt)` — not because a "different AES" is virtualised in a bytecode VM,
  but because the n-token does not use AES at all.
* Every constant below (modulus, 1188 passes, `K`, the 284/888 tables, the
  payload tape codec, header magic) is **randomised per build**, as are the
  wasm function indices. The values here are for build `6ca8b47b`; the
  reference implementation in [`../src/hcaptcha/ntoken.py`](../src/hcaptcha/ntoken.py)
  is pinned to that build and tested by [`../tests/test_ntoken.py`](../tests/test_ntoken.py)
  with a synthetic vector of the same wire shape (3027-byte raw `n`, 2928-byte
  payload).

Notation: `‖` is byte concatenation; `u32le` is a little-endian 32-bit word;
`be32` is big-endian; `L` is the sealed-buffer length, `N = L − 1` the payload
length.

---

## 1. Container (`wasm 1188` + `618` trailer)

```
raw = base64.b64decode(n)            # len(raw) = 4W + 3
raw[0]        = 0x00                 # 1188 header byte (always 0)
raw[1]        = r                    # leftover bits, 1..31 (31 encodes 0 mod 31)
raw[2 : 2+4W] = W × u32le            # each word < M
raw[-1]       = 0x05                 # literal trailer appended by 618
```

* `W = ceil(8L / 31)`; `bits = 31·(W − 1) + r = 8L` must be divisible by 8.
* The trailing byte is **not** a version byte, and the 16/12 bytes before it are
  **not** a tag/IV: `raw[2 : 2+4W]` is one contiguous array of packed words.
  Flipping a payload byte changes the tail as well (the 1188 passes mix the
  whole word array). For the pinned token: raw = 3027 bytes = 4·756 + 3,
  `r = 27`, `L = 2929`, `N = 2928`.
* `W = 1` edge cases skip the multi-word passes (see code).

### 1.1 `1188` — bit pack + modular permutation

1. Pack the `L`-byte sealed buffer LSB-first into 31-bit words (`w[0..W-1]`,
   each `< 2^31`). The unused top bits of the last word are `r`.
2. Apply the per-build pass list over modulus `M` (here
   `M = 0xCEFEDE5B = 53003 · 65521`, `φ(M) = 3472691040`). For `6ca8b47b`:

| # | pass | constants |
|---|------|-----------|
| 1 | affine with incrementing key: `w[i] = w[i]·A + c`, `c += B` | `A=3466893198`, `c0=65671205`, `B=1447073417` |
| 2 | backward chained add (`i = W−2..0`): `w[i] += c_i + w[i+1]·C`, `c` steps by `−K` | `C=754606538`, `K=2136968534`, `c_{W−2}=((W−2)·K + 1015153377) mod M` |
| 3 | negate: `w[i] = M−1−w[i]` | — |
| 4 | power: `w[i] = w[i]^E mod M` | `E=311056289` |
| 5 | reverse word order | — |
| 6 | power | `E=13715207` |
| 7 | affine with incrementing key | `A=2291765034`, `c0=541748230`, `B=3101868278` |
| 8 | rotate left by `1244427115 mod W` | — |
| 9 | forward chained add (`i = 1..W−1`, chained): `w[i] += c_i + w[i−1]·C` | `C=271211718`, `c_1=796954144`, `B=1755076686` |
| 10 | forward chained add (`i = 0..W−2`, chained): `w[i+1] += c_i + w[i]·C` | `C=1568549956`, `c_0=1293651324`, `B=734896738` |
| 11 | rotate left by `2823678642 mod W` | — |

(Steps 8/11 are no-ops for `W = 1`.) Every multiplier/exponent is invertible
mod `M` (`gcd(A, M) = 1`, `gcd(E, φ) = 1`), so the inverse is obtained by
reversing the passes: rotate right, undo chained adds in reverse order, subtract
and multiply by `A⁻¹`, raise to `E⁻¹ mod φ(M)`, reverse, un-negate, undo the
backward add, undo pass 1, then unpack the 31-bit stream.
`src/hcaptcha/ntoken.py` implements forward and inverse and round-trips the
pinned token byte-for-byte.

### 1.2 `618` — seal

```
buf    = 0x00 ‖ payload                 # leading zero byte
ks     = stream888(seed)                # 32-byte blocks, truncated to L
sealed = buf XOR ks                     # sealed[0] = ks[0]  (because buf[0] = 0)
n      = base64( fwd1188(sealed) ‖ 0x05 )
```

Note: the leading `0x00` of `buf` makes the first **sealed** byte equal the
first keystream byte. This is what earlier notes observed as "pt[0] = ks[0]";
it is a property of the seal layout, not a special cipher design. The first
**raw** byte `raw[0] = 0x00` is separately the 1188 header.

### 1.3 `284` — 32-byte ARX hash of the key

Custom BLAKE2b-style hash over 64-bit words, state `(A, B, C, D)` initialised
with Pi-derived IVs:

```
A0 = 0x082EFA98EC4E6C89   B0 = 0x13198A2E03707344
C0 = 0xA4093822299F31D0   D0 = 0x243F6A8885A308D3
```

Half-step (rotations 32/24/16/63):

```
v1 = B + (m XOR D)
v2 = rotl64(v1 XOR A XOR a_xor, 32)
v3 = v2 + (C XOR c_xor)
v4 = rotl64(v3 XOR partner, 24)
v5 = v1 + v4
v6 = rotl64(v5 XOR v2, 16)
v7 = v6 + v3
v8 = rotl64(v4 XOR v7, 63)
(A,B,C,D) = (v6, v5, v7, v8)
```

Each 8-byte little-endian key block runs 3 half-steps (`m = block` on the
first, `0` afterwards; `partner` is the previous step's `v8`, initially `B`),
then a 4th half-step assigned with `B`/`D` swapped. The tail block is the
remaining `len % 8` bytes padded with `0x80` and zeros; its first half-step
XORs the byte length into `A`, its 5th half-step XORs `0xff` into `C`; then two
more half-steps and a final 7th half-step ending in permutation
`(A,B,C,D) = (b,d,a,c)`. A final 4-qword mixing step is stored at offsets
`0, 24, 16, 8` (little-endian).

### 1.4 `888` — keystream generator

State is 32 bytes. `next_block()` returns the **current** state, then updates
it using only `s = state[24:32]`:

```
new[0:8]   = s
new[8:16]  = s
new[16:24] = LE64( LE64(s) >> (TA[TB[s[0]]] & 63) )
new[24:32] = TC[s[0]], TC[s[1]], ..., TC[s[7]]
```

`TA`, `TB`, `TC` are three 256-byte permutations built by the wasm from 96
`i64` constants (the tables for `6ca8b47b` are in `ntoken.py`). The first
keystream block is the seed state itself:
`seed = hash284(d) XOR K`, with

```
K = 3c e3 7f 0c d3 f2 c1 af d7 1d 6a dd 17 36 a9 97
    d0 aa 7f ea 39 e0 34 eb fa c8 8a 97 17 8f 1c 2b
```

(`K` is build-static and is extractable from the wasm as 32 byte-valued
constants; it is **not** an AES key and does not decrypt without `d`.)

### 1.5 What the "residual" really was

The earlier investigation assumed `raw = ct(N) ‖ tag(16) ‖ iv(12) ‖ ver(1)`
with AES-256-CTR and looked for a 32-byte build-static master. That model is
incorrect: the trailing bytes are packed container words plus the literal
`0x05`, and the keystream is `888(284(d) XOR K)`, which is a function of the
per-challenge `d` as well as the build constant `K`. Negative scans for an AES
key/schedule therefore say nothing about this construction; the per-build `K`
is present in the bundle (obfuscated as individual byte constants), and the
decoder above recovers real tokens.

---

## 2. Payload tape format (decoded `payload = buf[1:]`)

`payload` is **not** msgpack. It is a custom binary "tape" produced by the wasm
serializer (wasm `252` via `859`/`1108`), with a fixed header and a sequence of
records. Layout for the pinned stub token (`"A"*100`, `N = 2928`):

```
payload[0:8)      header: 36 40 3d 38 0e 05 e3 62   (magic + marker + map tag/count)
payload[8:924)    preamble: 3 ints + challenge string + JWT input JSON string + marker
payload[924:2927) entries tape (root map fields)
payload[2927]     0x71 (terminator appended by 1108)
N = 8 + 916 + 2003 + 1 = 2928
```

The root map has three fields (in order):

| # | field | value |
|---|-------|-------|
| 1 | `stamp` | string `1:<bits>:YYYY-MM-DD:<d>::<8-char rand>:<counter>` (hashcash v1 stamp) |
| 2 | `proof_spec` | string `["<d>",<c>,<s>,"<l>",<f>,"<t>","tup_<hex>"]` (JWT inputs) |
| 3 | `signals` | array of `[uint id, value]` fingerprint/probe records |

String bytes are **S-encoded** bytewise (build `6ca8b47b`):
`S(x) = (((x ^ 0xA5) · 97) ^ 0x67) & 0xFF` (a bijection; apply `INV_SBOX` to
read text). Integers use a **T-encoded 6-bit LSB-first varint**: digit byte
`T((digit << 1) | cont)` with `cont = 1` on all but the last byte,
`T(x) = ((((x·99) ^ 0xFFFFFFE4)·93) − 72) ^ 0x26 & 0xFF`.

Recovered contents after `INV_SBOX`: the stamp
(`1:<bits>:YYYY-MM-DD:<d>::<rand>:<counter>`), the
JWT input JSON (`d`, `c=1000.0`, `s=4`, `l`, `f=0`, `t="w"`, `tup_…`),
environment strings (`en-US`, `Win32`, …), probe errors, RNG/time record and
the fingerprint records. `N` grows with the token record length:
`N = 2826 + len(token) + varint_len(len(token))` for the stub; a real run
embedding the abt token has a larger payload.

The **tape codec is per-build** (tag bytes, S/T tables, float mix, varint
layout, map/array framing, header magic all rotate; several format variants
have been observed). `src/hcaptcha/ntoken.py` decodes the container and seal for
`6ca8b47b`; the tape grammar for that build is described above and can be
extended with a per-build `TapeSpec`.

---

## 3. Per-build variation

| component | rotates per build? | notes |
|---|---|---|
| wasm function indices | yes | 1188/618/284/888 etc. are only roles |
| `M` + 1188 pass list | yes | modulus, pass count/order/constants, rotations |
| `K` (32 B) | yes | build-static XOR mask for the seed |
| `284` IVs / `888` tables | yes | randomised constants/tables |
| payload tape codec | yes | tags, S/T tables, float mix, framing, header magic |
| JWT `d` claim | **per challenge** | 296-char session string; not build-static |

The n-token is therefore **not** decryptable with a single build-static key:
decoding needs the `d` claim of the JWT that produced the token (it is part of
the request's `c.req` JWT). A decoder for another build needs that build's
parameter set; `6ca8b47b` is the reference build pinned here.

---

## 4. Verification

```bash
uv run --extra test pytest tests/test_ntoken.py -q
```

The test vector is a **synthetic** token (deterministic 296-char key and
2928-byte payload) chosen to match the wire shape of real build-`6ca8b47b`
tokens (raw 3027 bytes = 4·756+3, leftover 27, sealed L=2929, payload N=2928);
no captured session data is embedded. The implementation was validated against
real captured tokens during development. The tests check the container
invariants, decode with the `d` claim, rejection of a wrong key, byte-exact
re-encode, and the 284/888 oracle vectors.

Reference implementation: [`src/hcaptcha/ntoken.py`](../src/hcaptcha/ntoken.py).
The legacy AES-CTR module [`hsw_n_token_decrypt.py`](../src/hcaptcha/hsw_n_token_decrypt.py)
is superseded and kept only for historical reference.
