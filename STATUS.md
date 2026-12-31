# hCaptcha Keys Local — Status

## Current state

The project does **independent encrypt, decrypt AND raw master-key extraction**
for the current hCaptcha build, using **only hCaptcha's own freely-downloaded
bundle**. There is **no dependency on any third-party key feed** — the only
network traffic is fetching the bundle from the hCaptcha asset server.

The current build's verified `request_key` / `response_key` are published to
**[`data/keys.json`](data/keys.json)** (archived per build under
`data/history/`). That file — not this document — is the **source of truth** for
the live function indices, wire layout and bundle hashes, because they rotate
with every build.

```python
from hcaptcha.keys_provider import KeysProvider

provider = KeysProvider()             # auto-detects the current build
blob  = provider.encrypt(payload)     # request encrypt  (local)
pt    = provider.decrypt(server_blob) # response decrypt (local)
token = provider.solve(req_jwt)       # proof-of-work    (local)
```

## Raw master-key extraction — WORKING (write-interception method)

Raw 32-byte master-key extraction **succeeds on current builds**, and every
published key is **self-verified + oracle-verified** before it ships
(`"verified": true`, `"extraction_method": "fixslice bitslice write interception
+ module oracle"` in `data/keys.json`).

How it works: the bundle's AES is RustCrypto `fixslice32`. The round-key
schedule never appears as 32 contiguous bytes in memory — it is deobfuscated
on-demand per 4-byte read. An earlier **reader**-interception attempt (hooking
the paged *reader*) returned nothing, because the schedule does not flow through
the reader as contiguous key material. The breakthrough was to hook the u32
**writer** instead: `writer(base, value, offset)` receives each schedule word as
a **plaintext** `value` as it is written to the virtual store. We splice a
capture prologue into that writer, record the schedule during a gated
`hsw(1)` / `hsw(0)` call, reassemble it in the clear, invert it to the master,
and gate on a full **120/120-word** fixslice schedule re-derivation (never
fabricates a key). Then an oracle check: a GCM round-trip under the recovered key
against the bundle's own `hsw(1)` / `hsw(0)`.

Everything is located by **structural fingerprint** (320-byte page arithmetic +
store8 for the writer; fixslice masks for the key schedule), never by hard-coded
index — builds rotate several times a day and function indices change every
time. *Illustrative snapshot* (build `ba74db99…`; **rotates** — read
`data/keys.json` for live values): `u32_writer: 887`,
`fixslice_functions: [270, 1087]`.

> **Historical note.** An earlier revision of this file (build `840714c6…`,
> 2026-11-23) concluded the raw key was "not recoverable" and that layer 1
> returned `[]`. That was specific to the **reader**-interception approach on
> that build; switching to **writer** interception recovered both masters, which
> is what the CI now publishes. This document has been updated to match.

## Which build? (discovery is bucketed)

`version.latest_version()` asks hCaptcha's `checksiteconfig` which asset build is
current. hCaptcha serves **several builds concurrently**, and the one returned is
bucketed by `(host, sitekey, caller IP)`. Measured 2026-12-02 within the same
minute:

| Bucket | Build |
|--------|-------|
| dummy host/sitekey, **residential** IP | `f84a35c…` (matched the live browser) |
| Discord host+sitekey, residential IP   | `9d4a3323…` |
| dummy host/sitekey, **datacenter** (CI) IP | `7468f66c…` |

Three concurrent live builds, each with **different** keys — none is "wrong".

- Pin an **exact** build (bucket/IP-independent): `--version <hash>` — the bundle
  is served by hash at `newassets.hcaptcha.com/c/<hash>/`.
- Track a **real site's** bucket: `--host` / `--sitekey` (or `HCAPTCHA_HOST` /
  `HCAPTCHA_SITEKEY`, also wired as CI repo variables). This narrows the gap, but
  the runner's datacenter IP is itself a bucket factor, so it does not guarantee a
  match with a residential browser session.

## Two local layers (no third parties)

| Layer | What it is | When it is used |
|-------|-----------|-----------------|
| 1. Self-verifying key extraction | `hsw_keys_local` recovers the AES-256 masters from the live bundle via **writer interception** and proves them (120/120 schedule + oracle round-trip). | **Primary path** on current builds. Lets the AEAD crypto run in pure Python, no WASM in the loop. |
| 2. Local WASM oracle | `HSWBridge` runs the same local bundle and calls its native `encrypt_req_data` (`hsw(1)`) and `decrypt_resp_data` (`hsw(0)`). | Fallback whenever a build does not expose an invertible schedule. |

Both layers are 100% independent — neither contacts a third party.

## Wire format (build-dependent — read `*_wire`)

The AEAD byte layout is **not constant across builds**. The current build ships
`iv(12) || ct(N) || tag(16)` (AES-256-GCM); the `840714c6…` build shipped
`ct(N) || tag(16) || iv(12)`. **Always read the `request_wire` / `response_wire`
field published next to each key in `data/keys.json`** instead of assuming a
fixed layout — the extractor auto-detects the exact layout by matching the
bundle's own output, so the published field is authoritative and the pure-Python
path can never silently diverge.

`request_key` (encrypt) and `response_key` (decrypt) are **different** keys (a
matched pair with the server, not with each other), so a locally-encrypted
request blob does not round-trip through the local decrypt entry — expected, not
a bug.

## The n-token — solved (not AES)

The n-token (`window.hsw(jwt)` output) is **not** AES-256-CTR and has no
build-static master key. It is a custom construction: the per-challenge JWT `d`
claim is hashed with a 32-byte ARX hash (`284`), XORed with a 32-byte
build-static constant `K`, expanded by a 32-byte-state stream generator (`888`),
and wrapped in a reversible `1188` container
(`raw = 0x00 ‖ leftover ‖ W×u32le ‖ 0x05`). Decoding needs the token's JWT `d`
claim (carried in the request's `c.req`); `K` is embedded in the bundle.

- Full specification: [`research/ntoken-format.md`](research/ntoken-format.md)
- Reference decoder/encoder: `src/hcaptcha/ntoken.py` (pinned to build
  `6ca8b47b`, tested with a synthetic vector by `tests/test_ntoken.py`)
- The earlier AES-CTR investigation is kept as a historical log in
  [`research/ntoken-residual.md`](research/ntoken-residual.md) (with a
  correction banner); `src/hcaptcha/hsw_n_token_decrypt.py`,
  `hsw_n_key_capture.py` and `tools/ntoken_toolkit.py` are superseded on the
  n-token model.

## Implementation files

- `src/hcaptcha/keys_provider.py`        - main interface (local only; no third parties)
- `src/hcaptcha/hsw_keys_local.py`       - self-verifying local master-key extraction (writer interception)
- `src/hcaptcha/hsw_bridge.py`           - local WASM oracle: encrypt (hsw 1) + decrypt (hsw 0)
- `src/hcaptcha/hsw_crypto.py`           - pure-Python AES-256-GCM encrypt/decrypt
- `src/hcaptcha/ntoken.py`               - n-token codec (reference build 6ca8b47b; not AES)
- `src/hcaptcha/hsw_n_token_decrypt.py`  - legacy AES-CTR n-token code (superseded)
- `src/hcaptcha/tools/fixslice.py`       - faithful RustCrypto fixslice32 port (+ self-test)
- `src/hcaptcha/tools/ntoken_toolkit.py` - pinned/structural WASM instrumentation harness (legacy n-token notes)
- `src/hcaptcha/tools/wasm_disasm.py` / `wasm_writer.py` - WASM parse/patch

## References

- [RustCrypto aes-soft fixslice32](https://github.com/RustCrypto/block-ciphers/blob/master/aes/src/soft/fixslice32.rs)
