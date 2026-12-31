# hcaptcha-keys

[![Update keys](https://github.com/opastorello/hcaptcha-keys/actions/workflows/update-keys.yml/badge.svg)](https://github.com/opastorello/hcaptcha-keys/actions/workflows/update-keys.yml)
![updates every 30 min](https://img.shields.io/badge/updates-every%2030%20min-brightgreen)
![last commit](https://img.shields.io/github/last-commit/opastorello/hcaptcha-keys)
![cipher](https://img.shields.io/badge/cipher-AES--256--GCM-blue)
![verified](https://img.shields.io/badge/keys-verified-success)
![license](https://img.shields.io/github/license/opastorello/hcaptcha-keys)

> **Auto-updating hCaptcha AES-256 keys** — extracted and verified **independently**
> from hCaptcha's own bundle, every 30 minutes. No third-party key feed.

The current build's `request_key` / `response_key` live in
**[`data/keys.json`](data/keys.json)**; every build ever seen is archived under
**[`data/history/`](data/history/)**.

- 🔑 **Both bundles** — `hsw` always; `hsj` (fingerprint) when it shares the same keys (`matches_hsw`)
- ✅ **Verified** — every key is proven against the bundle's own AES before it ships (nothing guessed)
- 🔁 **Build-robust** — keys rotate several times a day; structural detection follows automatically, no hard-coded indices
- 🧩 **Pure crypto** — use the keys in plain AES-256-GCM, no WASM/JS runtime in the loop
- 🔬 **Documented** — a full [`research/`](research/SUMMARY.md) set on the protocol & defense design

---

## Contents

- [Quick start](#quick-start)
- [Schema](#schema)
- [Examples](#examples)
- [Verification](#verification)
- [How extraction works](#how-extraction-works)
- [Repository layout](#repository-layout)
- [Run it yourself](#run-it-yourself)
- [Research notes](#research-notes)
- [Disclaimer](#disclaimer)

---

## Quick start

```bash
# latest keys, straight from the repo
curl -s https://raw.githubusercontent.com/opastorello/hcaptcha-keys/main/data/keys.json | jq .hsw
```

```python
import requests
KEYS = "https://raw.githubusercontent.com/opastorello/hcaptcha-keys/main/data/keys.json"
k = requests.get(KEYS).json()
request_key  = bytes.fromhex(k["hsw"]["request_key"])
response_key = bytes.fromhex(k["hsw"]["response_key"])
```

## Schema

`data/keys.json`:

```json
{
  "version": "<asset build hash>",
  "last_checked": "<iso8601>",
  "last_updated": "<iso8601>",
  "hsw": {
    "cipher": "AES-256-GCM",
    "request_key":  "<64 hex>",
    "request_wire": "iv(12) || ct(N) || tag(16)",
    "response_key": "<64 hex>",
    "response_wire": "iv(12) || ct(N) || tag(16)",
    "verified": true,
    "extraction_method": "fixslice bitslice write interception + module oracle",
    "wasm_sha256": "...",
    "bundle_sha256": "...",
    "functions": { "u32_writer": 0, "fixslice_functions": [] },
    "extracted_at": "<iso8601>"
  },
  "hsj": {                               // present when hsj shares the hsw keys
    "cipher": "AES-256-GCM",
    "request_key":  "<64 hex>",          // == hsw.request_key
    "response_key": "<64 hex>",          // == hsw.response_key
    "request_wire": "iv(12) || ct(N) || tag(16)",
    "response_wire": "iv(12) || ct(N) || tag(16)",
    "verified": true,
    "matches_hsw": true,
    "extraction_method": "hsj oracle key-equivalence (shares hsw keys)",
    "extracted_at": "<iso8601>"
  }
}
```

| Field | Meaning |
|-------|---------|
| `version` | the hCaptcha asset build hash the keys belong to |
| `hsw.request_key` | `encrypt_req_data` — `window.hsw(1, …)` (client → server) |
| `hsw.response_key` | `decrypt_resp_data` — `window.hsw(0, …)` (server → client) |
| `*_wire` | AEAD byte layout **for this build** — read it, it varies across builds (e.g. `iv(12) \|\| ct(N) \|\| tag(16)` now, `ct(N) \|\| tag(16) \|\| iv(12)` on some builds). Don't hard-code the order. |
| `hsj` | the fingerprint / `inspekt_client` bundle; included only when verified to reuse the hsw keys (`matches_hsw`), else omitted |

Keys are **build-static** and rotate with the asset build (several times a day).
`data/keys.json` reflects the **most recent CI run** (every 30 min), so it can trail
the live build by up to ~30 min. hCaptcha also serves **several builds
concurrently** — which one you get is bucketed by host, sitekey **and caller IP** —
so the CI (datacenter IP) can land on a different live build than your own browser
at the same instant. It is still a valid live build; to target one **exact** build,
pin it with `--version` (see [Run it yourself](#run-it-yourself)).

## Examples

### Encrypt / decrypt (Python, pure AES — no WASM)

The AEAD byte layout **varies by build**, so parse it from the published
`*_wire` field instead of hard-coding the order (see [Schema](#schema)).

```python
import json, os
from Crypto.Cipher import AES

k = json.load(open("data/keys.json"))["hsw"]
request_key  = bytes.fromhex(k["request_key"])
response_key = bytes.fromhex(k["response_key"])

IV_LEN, TAG_LEN = 12, 16

def _order(wire: str):                                # "iv(12) || ct(N) || tag(16)" -> ["iv","ct","tag"]
    return [p.strip().split("(")[0] for p in wire.split("||")]

def hsw_encrypt(pt: bytes, key: bytes, wire: str) -> bytes:
    iv = os.urandom(IV_LEN)
    ct, tag = AES.new(key, AES.MODE_GCM, nonce=iv).encrypt_and_digest(pt)
    piece = {"iv": iv, "ct": ct, "tag": tag}
    return b"".join(piece[name] for name in _order(wire))

def hsw_decrypt(blob: bytes, key: bytes, wire: str) -> bytes:
    size = {"iv": IV_LEN, "tag": TAG_LEN, "ct": len(blob) - IV_LEN - TAG_LEN}
    parts, i = {}, 0
    for name in _order(wire):
        parts[name], i = blob[i:i + size[name]], i + size[name]
    return AES.new(key, AES.MODE_GCM, nonce=parts["iv"]).decrypt_and_verify(parts["ct"], parts["tag"])

blob = hsw_encrypt(b"hello", request_key, k["request_wire"])
assert hsw_decrypt(blob, request_key, k["request_wire"]) == b"hello"
```

### Inspect a captured `getcaptcha` response (protocol analysis)

The server's `getcaptcha` body is AES-256-GCM under `response_key`; the
plaintext is **msgpack**:

```python
import msgpack
blob = open("getcaptcha_response.bin", "rb").read()
pt = hsw_decrypt(blob, response_key, k["response_wire"])
challenge = msgpack.unpackb(pt, raw=False, strict_map_key=False)

print(challenge["request_type"])        # e.g. "image_label_area_select"
print(challenge["requester_question"])  # e.g. {"en": "Select the shape that is different"}
print(len(challenge["tasklist"]))       # challenge images
```

The `getcaptcha` **request** body is msgpack `[hsw-token, Ext(18, GCM(request_key, telemetry))]`.
Full field reference: [`research/protocol.md`](research/protocol.md).

### Node.js

```js
const crypto = require("crypto");
const k = require("./data/keys.json").hsw;
const key = Buffer.from(k.response_key, "hex");
const IV_LEN = 12, TAG_LEN = 16;

function hswDecrypt(blob, wire) {             // wire e.g. "iv(12) || ct(N) || tag(16)"
  const order = wire.split("||").map(s => s.trim().split("(")[0]);
  const size = { iv: IV_LEN, tag: TAG_LEN, ct: blob.length - IV_LEN - TAG_LEN };
  const parts = {}; let i = 0;
  for (const name of order) { parts[name] = blob.subarray(i, i + size[name]); i += size[name]; }
  const d = crypto.createDecipheriv("aes-256-gcm", key, parts.iv);
  d.setAuthTag(parts.tag);
  return Buffer.concat([d.update(parts.ct), d.final()]);
}
// hswDecrypt(fs.readFileSync("getcaptcha_response.bin"), k.response_wire)
```

## Verification

Every published key is checked against the build's own bundle before it ships —
nothing is guessed:

- **request_key**: GCM-decrypting the bundle's own `hsw(1, pt)` output under
  the key returns `pt`.
- **response_key**: `hsw(0, iv || GCM(key, iv, pt) || tag)` returns `pt`.
- Both masters are also **self-verified**: the recovered 32-byte key must
  regenerate the full 120-word fixslice AES-256 schedule captured live
  (120/120 word match).
- **hsj**: verified by key-equivalence against hsj's own `hsj(1)` / `hsj(0)`.

## How extraction works

The bundle's AES is RustCrypto `fixslice32`. The round-key schedule never
appears as 32 contiguous bytes in memory (it is deobfuscated on-demand per
4-byte read). But it is *written* to that store through virtual-memory writer
functions `writer(base, value, offset)` where `value` is the **plaintext**
word. We splice a capture prologue into the `u32` writer, record the schedule
as it is written during a gated `hsw(1)` / `hsw(0)` call, reassemble it in the
clear, and invert it to the master key — then verify as above.

Everything is located by **structural fingerprint**, never by hard-coded
function index, so it survives the frequent build rotations automatically.

See [`STATUS.md`](STATUS.md) and `src/hcaptcha/hsw_keys_local.py`.

## Repository layout

```
data/keys.json              current build's verified keys
data/history/<version>.json per-build archive
tools/update_keys.py        CI runner (detect build → extract → write)
.github/workflows/          30-minute CI workflow
src/hcaptcha/               the extractor (hsw_keys_local, hsj_keys_local, …)
research/                   protocol & defense analysis (SUMMARY.md first)
tests/                      schema + crypto unit tests
```

## Run it yourself

```bash
pip install pycryptodome xxhash msgpack jsbeautifier requests
npm ci                      # jsdom + canvas (Node 18+)
python tools/update_keys.py --data-dir data
```

Pick a specific build instead of the default dummy bucket:

```bash
# any build, by hash — bucket/IP-independent, most reliable for an exact match:
python tools/update_keys.py --version <build-hash> --data-dir data

# track a real site's bucket (host + sitekey of the site you target):
HCAPTCHA_HOST=yoursite.com HCAPTCHA_SITEKEY=<sitekey> \
  python tools/update_keys.py --data-dir data
#   (or the --host / --sitekey flags; set repo variables of the same names to
#    apply them in CI. Caller IP is also a bucket factor, so matching host+sitekey
#    narrows but does not guarantee a match with a residential browser session.)
```

## Research notes

Descriptive, defensive/educational analysis of hCaptcha's protocol and defense
design (no solver / no bypass):

- **[`research/SUMMARY.md`](research/SUMMARY.md) — start here: executive summary + findings**
- [`research/protocol.md`](research/protocol.md) — client protocol & crypto whitepaper
- [`research/crypto-analysis.md`](research/crypto-analysis.md) — encryption/decryption construction analysis (AEAD, IV, keys, n-token)
- [`research/ntoken-format.md`](research/ntoken-format.md) — the n-token format: `1188` container + `284`/`888` stream cipher (not AES), keyed by JWT `d` + build constant `K`
- [`research/ntoken-residual.md`](research/ntoken-residual.md) — historical log of the earlier AES-CTR n-token investigation (superseded; see correction banner)
- [`research/hcaptcha-defense.md`](research/hcaptcha-defense.md) — visual challenge taxonomy + layered defense
- [`research/motiondata-signal.md`](research/motiondata-signal.md) — behavioral signal analysis (detection view)
- [`research/pow-hsw.md`](research/pow-hsw.md) — hsw proof-of-work cost analysis (Hashcash/SHA-1)
- [`research/captcha-comparison.md`](research/captcha-comparison.md) — hCaptcha vs Turnstile vs reCAPTCHA v3
- [`research/turnstile-architecture.md`](research/turnstile-architecture.md) — Turnstile architecture deep-dive
- [`research/recaptcha-enterprise.md`](research/recaptcha-enterprise.md) — reCAPTCHA Enterprise signal-level analysis
- [`research/recaptcha-v3-why-opaque.md`](research/recaptcha-v3-why-opaque.md) — why v3 resists client-side extraction
- [`research/measurement-design.md`](research/measurement-design.md) — responsible study methodology

## Disclaimer

For security research and interoperability testing. Uses only hCaptcha's own
publicly-served bundle. No affiliation with hCaptcha / Intuition Machines.
This repository characterizes the transport/crypto layer and defense *design*;
it contains **no challenge solver, no behavioral-signal synthesis, and no bypass**.
