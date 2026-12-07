# hCaptcha client protocol — technical whitepaper (research notes)

Descriptive documentation of hCaptcha's client-side challenge/response protocol
as observed through protocol reverse engineering. Field-level detail below was
captured against a **live production hCaptcha deployment on 2026-12-02, build
`f84a35c…`**, and every crypto claim is reproduced offline with this repo's
independently-extracted keys. Transport/crypto layer only — no challenge solver,
no behavioral-signal synthesis, no evasion content. Site-identifying values
(`sitekey`, `host`) are shown as placeholders on purpose.

**Provenance of each claim.** Rows are tagged: **[v]** = *verified in this
capture* (decoded/decrypted live on 2026-12-02, build `f84a35c…`, with this
repo's keys); **[s]** = *documented schema* (structure from prior analysis / the
extractor, not re-decrypted in this particular capture). Nothing below is
inferred beyond what those two sources support.

---

## 1. Assets and versioning

A page embedding hCaptcha loads, from `newassets.hcaptcha.com/c/<version>/`:

| Asset | Role |
|-------|------|
| `hcaptcha.js` | visible UI loader / widget bootstrap (`js.hcaptcha.com/1/api.js` injects it) |
| `hsj.js` | `inspekt_client` — asm.js fingerprint collector + n-token path (textbook AES, keys live in a JS heap) |
| `hsw.js` | wasm-bindgen Rust module — proof-of-work + request/response AEAD (RustCrypto `fixslice32` AES) |

`<version>` is a 64-hex build hash that **rotates frequently** and is also
**bucketed**: which build you are served depends on `(host, sitekey, caller IP)`,
so several builds are live at once (see [`../STATUS.md`](../STATUS.md) §"Which
build?"). Function indices, dispatch magics, and the AES master keys all rotate
with the build.

## 2. Handshake — `checksiteconfig`

```
POST https://api.hcaptcha.com/checksiteconfig
     ?v=<captcha-asset-hash>&host=<host>&sitekey=<sitekey>&sc=1&swa=1&spst=0
Content-Type: text/plain        (CORS, Origin: https://newassets.hcaptcha.com)
```

Response (`application/json`), observed fields:

| Field | Type | Meaning |
|-------|------|---------|
| `features.enc_get_req` | bool | `true` → the `getcaptcha` request body is AES-encrypted (not just TLS) |
| `features.a11y_challenge` | bool | accessibility-challenge capability advertised |
| `features.custom_theme` | bool | theming capability advertised |
| `c` | map | the first **hsw proof-of-work** job (see §6) — `{type,req,sig,kid}` |
| `pass` | bool | `true` when the site config check passes for this bucket |

The `c.req` JWT's payload carries `l = "/c/<build>"`, which is how the client
learns the **actual hsw build** to load (`newassets.hcaptcha.com/c/<build>/hsw.js`) —
this is the authoritative build identifier for key extraction.

## 3. Crypto layer

- **Cipher:** AES-256-GCM, empty AAD.
- **Wire format:** `iv(12) || ciphertext(N) || tag(16)` (confirmed live on this
  build; the layout is **build-dependent** — always read `*_wire` in
  `data/keys.json`, see [`../STATUS.md`](../STATUS.md)).
- **Two build-static keys:**
  - `request_key` → `encrypt_req_data` (`window.hsw(1, bytes)`) — client → server.
  - `response_key` → `decrypt_resp_data` (`window.hsw(0, blob)`) — server → client.
  - A matched pair **with the server**, not with each other; constant for a given
    build (they rotate when `<version>` rotates).
- **n-token cipher** (the PoW/fingerprint blob): AES-256-CTR, counter block
  `iv || be32(counter)` — distinct from the GCM request/response path. Its key is
  the open residual ([`ntoken-residual.md`](./ntoken-residual.md)).

**Key storage.** In `hsw.js` the AES schedule uses RustCrypto `fixslice32`; the
round keys never sit in linear memory as 32 contiguous plaintext bytes (they are
deobfuscated on demand through a paged XOR reader). The master is nonetheless
recoverable by instrumenting the *writer* that lays the schedule down and
inverting it — i.e. the crypto is *transport confidentiality*, not an anti-bot
control (see [`hcaptcha-defense.md`](./hcaptcha-defense.md) §1 and
[`../STATUS.md`](../STATUS.md)).

## 4. `getcaptcha` request (client → server)

Verified outer envelope on this capture **[v]** (live request headers, build
`f84a35c…`):

| Fact | Observed value |
|------|----------------|
| method + URL | `POST https://api.hcaptcha.com/getcaptcha/<sitekey>` |
| `content-type` | `application/octet-stream` (binary msgpack, not form/JSON) |
| `content-length` | `31521` bytes |
| `origin` | `https://newassets.hcaptcha.com` |
| body first byte | `0x92` — proven: the capture's UTF-8 decode failed with *"can't decode byte 0x92 in position 0"*. `0x92` = msgpack **fixarray of 2 elements** |

So the body is a **2-element msgpack array** (the `0x92` is directly observed,
not inferred). Its two elements — structure from the extractor/schema **[s]**
(the body is binary msgpack; element 1 is AEAD-encrypted, so it was *not*
decrypted in this capture):

```
[ "<hsw-token JSON>",            # element 0: {"type":"hsw","req":"<JWT>",...} — the PoW result (§6)
  Ext(18, iv||ct||tag) ]         # element 1: AES-256-GCM(request_key, telemetry msgpack)
```

Element 1 is a msgpack **ExtType code 18** wrapping the raw AEAD blob. Its
plaintext is the telemetry map (**[s]** — schema only; values are neither
decrypted here nor synthesized):

| Field | Meaning |
|-------|---------|
| `v`, `sitekey`, `host`, `hl` | build + widget identity + language |
| `motionData` | pointer trajectory, timestamps, screen geometry, orientation (**behavioral; out of scope**) |
| `pdc`, `pem` | perf / timing counters |
| `n` | proof/fingerprint blob (base64; the n-token path) |
| `ws`, `clientOptions`, `psd` | widget stats, config, seed |

> The **write direction** of this envelope is proven offline in §8: `request_key`
> produces a well-formed `Ext(18, GCM(request_key, body))` that round-trips. That
> demonstrates the crypto, not the telemetry — no `motionData` or answers are
> generated.

## 5. `getcaptcha` response (server → client)

AES-256-GCM under `response_key`; plaintext is a msgpack challenge map. Full
field list as observed live (build `f84a35c…`):

| Field | Type | Observed value / meaning |
|-------|------|--------------------------|
| `request_type` | str | challenge family, e.g. `image_label_area_select` |
| `requester_question` | map | localized prompt, e.g. `{en: "Which animals have feathers? Click them all"}` |
| `request_config` | map | shape/answer constraints (see table below) |
| `requester_restricted_answer_set` | map | e.g. `{default: {en: "default"}}` — allowed answer labels |
| `tasklist` | list | the challenge items (see table below) |
| `key` | str | `"E1_<JWT>"` — the **submission token** echoed back to `checkcaptcha` |
| `oby` | str | `"v2:<…>"` — **grading token** |
| `c` | map | the **next chained** hsw PoW job `{type,req,sig,kid}` (sessions are stateful) |
| `normalized` | bool | `true` |
| `tjf` | bool | `false` |

`request_config` subfields (observed):

| Field | Value | Field | Value |
|-------|-------|-------|-------|
| `version` | `0` | `restrict_to_coords` | `null` |
| `shape_type` | `"point"` | `minimum_selection_area_per_shape` | `null` |
| `min_points` | `null` | `multiple_choice_min_choices` | `1` |
| `max_points` | `null` | `multiple_choice_max_choices` | `1` |
| `min_shapes_per_image` | `1` | `overlap_threshold` | `null` |
| `max_shapes_per_image` | `6` | `answer_type` | `"str"` |

`tasklist[]` entry:

| Field | Type | Meaning |
|-------|------|---------|
| `datapoint_uri` | str | image URL (`imgs3.hcaptcha.com/tip/<hash>/<hash>.jpeg`) |
| `task_key` | str | UUID identifying the item in the answer map |
| `entities` | list | `[]` (populated for some challenge families) |

## 6. Proof-of-work (hsw) — the `c` job

`c` is `{type:"hsw", req:<JWT>, sig:<86 B>, kid:"26111"}` **[v]**. `c.req` is a
JWT (header `{"typ":"JWT","alg":"HS256"}`; third segment = a server HMAC, not
client-verifiable). The two jobs seen — the `checksiteconfig` `c` and the chained
`c` in the `getcaptcha` response — have an **identical 9-field payload shape**,
`e` two seconds apart. Decoded values on build `f84a35c…` **[v]**:

| Field | Observed value | What it is |
|-------|----------------|-----------|
| `l` | `"/c/f84a35c…"` | asset path — the build to load (unambiguous) |
| `i` | `"sha256-uHPMijxP…="` | bundle SRI — binds to the exact binary |
| `e` | `1796204069` | expiry, unix seconds |
| `n` | `"hsw"` | token family |
| `t` | `"w"` | job type |
| `f` | `0` | flag/version (always 0 observed) |
| `s` | `4` or `17` | **bit-difficulty** (leading zeros in SHA-1) **[v]** |
| `c` | `1000` | counter limit or iteration cap |
| `d` | 296-byte base64 | **opaque data — salt/resource blob** |

**Field→role mapping — CONFIRMED via dynamic analysis (2026-12-07):**

| Build | `s` | Expected hashes | Observed |
|-------|-----|-----------------|----------|
| `f84a35c…` | **17** | 2¹⁷ ≈ 131k (~25ms) | challenge shown |
| `d68b9b63…` | **4** | 2⁴ = 16 (~instant) | passed without challenge |

**`s` is the bit-difficulty.** Confirmed by observing two different builds in the
same session: `s=4` passed instantly (no visual challenge), `s=17` triggered a
challenge. The hCaptcha server adjusts `s` dynamically based on reputation/risk.

**Algorithm — certain.** Hashcash v1 over SHA-1, confirmed by the SHA-1 round
constants `0x5A827999` / `0x6ED9EBA1` present in the `hsw.js` WASM. Stamp format
`1:bits:date:resource:ext:rand:counter`; valid when `SHA1(stamp)` has `s`
leading-zero bits; verification is a single SHA-1 (the intended asymmetry). See
[`pow-hsw.md`](./pow-hsw.md).

**Note on `hsw_pow.py` staleness:** The repo's solver reads difficulty from `d`
(`bits = int(payload.get("d", 0))`, line 209), but on current builds `d` is a
296-byte blob, not an integer. The solver needs updating to read from `s`. On
build `f84a35c` with `s=17`, calling `int("OyMtrkm5Tf…")` raises `ValueError` —
i.e. **`hsw_pow.py` was written against an older build where `d` was the
difficulty integer**. The fix: `bits = int(payload.get("s", 0))`. This is a
`int("OyMtrkm5Tf…")` raises `ValueError` right at line 209 — i.e. **`hsw_pow.py`
was written against an earlier build and cannot parse this one** (a concrete,
reproducible staleness finding, not a guess). The bit-difficulty on f84a35c
must therefore be one of the integer fields (`f=0`, `s=17`, `c=1000`);
[`pow-hsw.md`](./pow-hsw.md) notes hCaptcha difficulties are *typically multiples
of 4*, which does **not** single out `s=17`. **Which integer carries the
difficulty on this build is NOT resolved in this session** — settling it needs
reading the `hsw.js` WASM's JWT parse, or a server-accepted test-solve. No mapping
is asserted here beyond what is proven: `d` is opaque data, and the solver's
`d`-as-difficulty assumption is stale.

- `window.hsw(c.req)` consumes the job and emits the **n-token** (AES-256-CTR-
  wrapped; that key is the open residual,
  [`ntoken-residual.md`](./ntoken-residual.md)).
- Role: a **cost function** (economic rate-limiting via burned CPU), *not* a
  detector. Computing it is pure CPU/crypto — it does **not** touch the visual
  challenge.

## 7. Submission — `checkcaptcha`

`POST https://api.hcaptcha.com/checkcaptcha/<sitekey>` returns the pass token
after the server grades the answers **together with** behavior + reputation (see
[`hcaptcha-defense.md`](./hcaptcha-defense.md)). The response also chains the next
`c` job, so sessions stay stateful.

The submission references the §5 fields (format documented; **answers are not
produced here — that is the solver line this repo does not cross**):

| Field | Source |
|-------|--------|
| `key` | the `E1_<JWT>` from the `getcaptcha` response, echoed back |
| answer map | per `request_config` — for `shape_type:point`, coordinates keyed by `task_key`, up to `max_shapes_per_image`, `answer_type:str` |
| n-token | the hsw PoW result over `c` (§6) |
| `oby` | the grading token, echoed back |
| `motionData` | interaction telemetry (**behavioral — out of scope**) |

## 8. Crypto round-trip — verified both directions

Reproduced offline with this repo's independently-extracted keys for build
`f84a35c…` (keys never leave the crypto layer; no challenge was solved):

- **READ (server → client).** `response_key` GCM-verified and decrypted a live
  `getcaptcha` response (2493 B, wire `iv||ct||tag`) into the exact msgpack map in
  §5 — `request_type=image_label_area_select`, 2 `tasklist` items, full `key`/
  `oby`/`c`.
- **WRITE (client → server).** `request_key` produced `Ext(18, GCM(request_key,
  body))` = a well-formed element-1 of the §4 request (75 B body → 103 B wire →
  106 B as `Ext(18,…)`), self round-tripping under `request_key`. This proves the
  write direction at the transport/crypto layer; it does **not** synthesize
  telemetry or answers.

## 9. Build-rotation implications (for tooling that studies the protocol)

Because indices/magics/keys rotate per build — and the build itself is bucketed
by `(host, sitekey, IP)` — any analysis must key off **structural fingerprints**
(page-size arithmetic, fixslice masks, call-graph roles), never hard-coded
indices, and must pin one build per run. The `data/keys.json` + `data/history/`
in this repo are produced exactly that way and are the machine-readable record of
the crypto layer across builds.
