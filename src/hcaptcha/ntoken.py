"""hCaptcha hsw n-token codec — reference implementation (build ``6ca8b47b``).

The ``n`` token is the base64 string returned by ``window.hsw(jwt)`` (the
server-issued challenge JWT from ``/checksiteconfig`` / ``/getcaptcha``).  It
is **not** AES-CTR and has no ``ct||tag||iv||ver`` wire layout; the earlier
AES-256-CTR model in ``hsw_n_token_decrypt.py`` is superseded by this module.
See ``research/ntoken-format.md`` for the full specification.

Pipeline (reverse order for decoding)::

    n_b64 --base64--> raw = 0x00 || leftover || W x u32le || 0x05
    sealed  = inv1188(raw)                  # 31-bit pack + modular permutation
    buf     = sealed XOR stream888(state)   # buf[0] == 0x00, payload = buf[1:]
    state   = hash284(JWT payload "d") XOR K

* ``key`` is the JWT payload claim ``d`` (the per-challenge 296-char session
  string), **not** the abt token and **not** a build-static key.
* ``K`` is a 32-byte build-static XOR constant (one input to the keystream
  seed, not a master key: a different ``d`` produces a different keystream).
* ``1188`` is a per-build reversible container: an LSB-first 31-bit bit pack
  followed by a sequence of modular passes over ``M`` (``0xCEFEDE5B`` here).
* ``284`` is a custom 32-byte ARX hash; ``888`` is a 32-byte-state stream
  generator backed by three 256-byte permutation tables (``TA``/``TB``/
  ``TC``).  No AES (and no SHA-2 / xxHash) is involved anywhere in the n path.
* The decoded payload is a custom binary "tape" record stream (not msgpack);
  see ``research/ntoken-format.md`` §2 for the framing / string / varint
  encodings of this build.

Per-build rotation
------------------
Every constant in this file (``M``, the 1188 pass constants, ``K``,
``TA``/``TB``/``TC``, the 284 IVs, and the payload tape codec) is randomised
per asset build, as are the wasm function indices.  The reference values
below belong to build ``6ca8b47b`` and are pinned by ``tests/test_ntoken.py``
with a synthetic vector of the same wire shape.  Treat this module as the normative description
of the construction + a working decoder for that build, not as a universal
decoder for arbitrary builds.

Public API
----------
``decode_n(n_b64, key=None, *, jwt=None) -> bytes | None``
    Decode an n-token to its payload bytes (``None`` if the container or the
    leading ``0x00`` seal marker is invalid).
``decode_n_full(...) -> dict | None``
    Same, but also returns ``raw``, ``sealed``, ``W``, ``leftover``, ``L``.
``encode_n(payload, key=None, *, jwt=None) -> str``
    Forward path: seal + pack + base64 (used by round-trip tests).
``key_from_jwt(jwt) -> bytes``
    Extract the ``d`` claim used as the 618 key.
"""
from __future__ import annotations

import base64
import json
import struct

# ---------------------------------------------------------------------------
# Build 6ca8b47b parameters (all rotate per build — see module docstring)
# ---------------------------------------------------------------------------

#: 1188 container modulus (53003 * 65521, not prime)
M = 0xCEFEDE5B
_PHI = 3472691040  # lcm(53002, 65520)

_A1, _C1_0, _C1_STEP = 3466893198, 65671205, 1447073417
_A2, _C2_MUL, _C2_ADD = 754606538, 2136968534, 1015153377
_E1, _E2 = 311056289, 13715207
_A7, _C7_0, _C7_STEP = 2291765034, 541748230, 3101868278
_ROT1 = 1244427115
_A8, _C8_0, _C8_STEP = 271211718, 796954144, 1755076686
_A9, _C9_0, _C9_STEP = 1568549956, 1293651324, 734896738
_ROT2 = 2823678642  # (-1471288654) & 0xFFFFFFFF

_INV_A1 = pow(_A1, -1, M)
_INV_A7 = pow(_A7, -1, M)
_INV_E1 = pow(_E1, -1, _PHI)
_INV_E2 = pow(_E2, -1, _PHI)

#: 618 stream-seed XOR constant (build-static, 32 bytes)
K = bytes([
    60, 227, 127, 12, 211, 242, 193, 175, 215, 29, 106, 221, 23, 54, 169, 151,
    208, 170, 127, 234, 57, 224, 52, 235, 250, 200, 138, 151, 23, 143, 28, 43,
])

#: 284 initial state (Pi-derived IVs)
_A0 = 0x082EFA98EC4E6C89
_B0 = 0x13198A2E03707344
_C0 = 0xA4093822299F31D0
_D0 = 0x243F6A8885A308D3

#: 888 permutation tables, built by the wasm from 96 i64 constants
TA = bytes.fromhex(
    'b7c515da050420e858866d996935502bd5b2720ac1986a1337d0c9fec2e70ff7'
    '7402de93ce4fe3ba2cbc4c215fcf3929166ca6d223eb807f847d97bf5c4361b8'
    '9d6bf49e9a0e36f55e11ec88c4a408a07b71400bfbffa95d54e696b02f1079e4'
    'd40d483331f97a898277db83fc6ecd606659eec7005b03be3dfddd7e184992c0'
    '098b1db691a7acd6a5383478e251b1d9641ba32d451495d7249ff376ad7590df'
    'c8dc533217f84d73a24e2ab3ed468ecc1fefbd8dd35652ab94c6f23fca01557c'
    '8112266f1e2ef14bf6fa4aa88a288c3e6527685a06c39c5719e1afe542441c67'
    '62d1221a3a47b9d8cbb48587eae9aabb413b9b8ff0aeb5e0633c070c7030a125')
TB = bytes.fromhex(
    '89b3417f91050de99f5867aacf26e78575f24465ca97c5a395784dfac3e890b8'
    'e6274fa52474ff4376b2e5e2168d6149fc3d0e12edc98fa8b53bdb1cc63518ac'
    '99dfbaa7c0a6c4efbf9b87d3d8f11de3c7b1b936cc191b2c291af5eadd1184cd'
    '0431d7b4d292b0826d4c3a25e1714b5aa4f9ec88f47c836cab30da4659231462'
    '507d483e68fb575645725ff61715bc1e06559e7b28607e52a113f70032eb4a22'
    '092b515daf6bc8988a96d6d48b6f0c37a9d5c254812ffe70632a0a070fb73f1f'
    'dc5b73f821775e0b5cfdb6869c6e409a01d9692dce206479109df0d0084e5393'
    'de39cba2428c3c7aeeadbdd1bb38039466a0e00247be802eaec1338e6af334e4')
TC = bytes.fromhex(
    '5b77400f80144865e499f3e1922e9ce8d6c4cd29db66c1abe700b24aa39d5958'
    '64573ed97e753507e61ea7a18bf184af3ab463fe20037102ccdd902d3d55bb4d'
    '1668e3b3aeeedee06e9525a25f08b0467c899344317b972bff36c8f9ce22c3f5'
    'd2e534df4f88b54310d4189e74609b2c38510d7073837dd1eb8cca39015eb6ad'
    '52f2da452a8a7842d391d8e972c994eca49650a6d0aa7f8e37ea13271d28dc49'
    '534c3b192f6930b75d1241bd8217ac54bf3ff821f085f79a06243347671a796a'
    'ef09fbfd7a0bc0ed0abec5bae28dd55a114bfc6156861fa9c2bc5c982326cfc6'
    '81fa1504b80ca09f1bb1f676a5c7626f4e0e6b326d3c87d71cb96ca8f4cb8f05')

#: payload tape codec transforms (build 6ca8b47b; per-build random)
SBOX = [(((x ^ 0xA5) * 97) ^ 0x67) & 0xFF for x in range(256)]
INV_SBOX = [0] * 256
for _i, _v in enumerate(SBOX):
    INV_SBOX[_v] = _i

#: header magic of the decoded payload for build 6ca8b47b
PAYLOAD_MAGIC = bytes.fromhex('36403d380e05e362')


# ---------------------------------------------------------------------------
# 1188 — container: 31-bit bit pack + modular permutation (forward + inverse)
# ---------------------------------------------------------------------------

def _rot_left(a, s):
    n = len(a)
    if n == 0:
        return a
    s %= n
    return a[s:] + a[:s]


def _rot_right(a, s):
    n = len(a)
    if n == 0:
        return a
    s %= n
    return a[n - s:] + a[:n - s] if s else a


def pack_words(src: bytes):
    """Pack bytes LSB-first into 31-bit words; returns ``(words, leftover)``."""
    bits = 8 * len(src)
    W = (bits + 30) // 31
    words = [0] * W
    acc = 0
    nb = 0
    w = 0
    for b in src:
        acc |= b << nb
        nb += 8
        while nb >= 31:
            words[w] = acc & 0x7FFFFFFF
            w += 1
            acc >>= 31
            nb -= 31
    if nb:
        words[w] = acc & 0x7FFFFFFF
        w += 1
        leftover = nb
    else:
        leftover = 31 if W else 0
    if w != W:
        raise ValueError('internal pack error')
    return words, leftover


def fwd1188(src: bytes) -> bytes:
    """Forward 1188: bit-pack + modular passes -> container body (no 0x05)."""
    words, leftover = pack_words(src)
    W = len(words)
    if W:
        c = _C1_0
        for i in range(W):
            words[i] = (words[i] * _A1 + c) % M
            c = (c + _C1_STEP) % M
        if W != 1:
            c = ((W - 2) * _C2_MUL + _C2_ADD) % M
            for i in range(W - 2, -1, -1):
                words[i] = (words[i] + ((c + words[i + 1] * _A2) % M)) % M
                c = (c - _C2_MUL) % M
        for i in range(W):
            words[i] = M - 1 - words[i]
        for i in range(W):
            words[i] = pow(words[i], _E1, M)
        if W != 1:
            words.reverse()
        for i in range(W):
            words[i] = pow(words[i], _E2, M)
        c = _C7_0
        for i in range(W):
            words[i] = (words[i] * _A7 + c) % M
            c = (c + _C7_STEP) % M
        words = _rot_left(words, _ROT1 % W)
        if W != 1:
            c = _C8_0
            prev = words[0]
            for i in range(1, W):
                words[i] = (words[i] + ((c + prev * _A8) % M)) % M
                prev = words[i]
                c = (c + _C8_STEP) % M
            c = _C9_0
            for i in range(W - 1):
                words[i + 1] = (words[i + 1] + ((c + words[i] * _A9) % M)) % M
                c = (c + _C9_STEP) % M
        words = _rot_left(words, _ROT2 % W)
    out = bytearray([0, leftover])
    for x in words:
        out += struct.pack('<I', x)
    return bytes(out)


def _inv1188_words(words):
    W = len(words)
    if not W:
        return words
    words = _rot_right(words, _ROT2 % W)
    if W != 1:
        c = _C9_0
        c9 = [0] * (W - 1)
        for i in range(W - 1):
            c9[i] = c
            c = (c + _C9_STEP) % M
        for i in range(W - 2, -1, -1):
            words[i + 1] = (words[i + 1] - ((c9[i] + words[i] * _A9) % M)) % M
        c = _C8_0
        c8 = [0] * W
        for i in range(1, W):
            c8[i] = c
            c = (c + _C8_STEP) % M
        for i in range(W - 1, 0, -1):
            words[i] = (words[i] - ((c8[i] + words[i - 1] * _A8) % M)) % M
    words = _rot_right(words, _ROT1 % W)
    c = _C7_0
    for i in range(W):
        words[i] = ((words[i] - c) * _INV_A7) % M
        c = (c + _C7_STEP) % M
    for i in range(W):
        words[i] = pow(words[i], _INV_E2, M)
    if W != 1:
        words.reverse()
    for i in range(W):
        words[i] = pow(words[i], _INV_E1, M)
    for i in range(W):
        words[i] = M - 1 - words[i]
    if W != 1:
        for i in range(W - 1):
            c = (i * _C2_MUL + _C2_ADD) % M
            words[i] = (words[i] - ((c + words[i + 1] * _A2) % M)) % M
    c = _C1_0
    for i in range(W):
        words[i] = ((words[i] - c) * _INV_A1) % M
        c = (c + _C1_STEP) % M
    return words


def parse_container(raw: bytes):
    """Validate ``raw = 0x00 || leftover || W*u32le || 0x05``.

    Returns ``(words, leftover, L)`` where ``L`` is the sealed-buffer length.
    """
    if len(raw) < 3 or raw[0] != 0 or raw[-1] != 0x05:
        raise ValueError('bad container header/trailer')
    if (len(raw) - 3) % 4 != 0:
        raise ValueError('bad container length (must be 4W+3)')
    W = (len(raw) - 3) // 4
    leftover = raw[1]
    if W == 0:
        if leftover != 0 or len(raw) != 3:
            raise ValueError('bad leftover for empty container')
        return [], 0, 0
    if not (1 <= leftover <= 31):
        raise ValueError(f'bad leftover {leftover}')
    words = list(struct.unpack(f'<{W}I', raw[2:2 + 4 * W]))
    if any(w >= M for w in words):
        raise ValueError('container word >= M')
    bits = 31 * (W - 1) + leftover
    if bits % 8:
        raise ValueError(f'bits not byte aligned: {bits}')
    return words, leftover, bits // 8


def inv1188(raw: bytes) -> bytes:
    """Invert the container back to the sealed buffer (``L`` bytes)."""
    words, _leftover, L = parse_container(raw)
    if L == 0:
        return b''
    words = _inv1188_words(words)
    n = 0
    for i, w in enumerate(words):
        n |= w << (31 * i)
    if n >= (1 << (8 * L)):
        raise ValueError('unpacked integer exceeds L bytes')
    return n.to_bytes(L, 'little')


# ---------------------------------------------------------------------------
# 284 (hash) / 888 (stream) / 618 (seal)
# ---------------------------------------------------------------------------

_M64 = (1 << 64) - 1


def _rotl64(x: int, n: int) -> int:
    return ((x << n) | (x >> (64 - n))) & _M64


def _half_step(A, B, C, D, m, partner, a_xor=0, c_xor=0):
    v1 = (B + (m ^ D)) & _M64
    v2 = _rotl64(v1 ^ A ^ a_xor, 32)
    v3 = (v2 + (C ^ c_xor)) & _M64
    v4 = _rotl64(v3 ^ partner, 24)
    v5 = (v1 + v4) & _M64
    v6 = _rotl64(v5 ^ v2, 16)
    v7 = (v6 + v3) & _M64
    v8 = _rotl64(v4 ^ v7, 63)
    return v6, v5, v7, v8


def hash284(key: bytes) -> bytes:
    """32-byte ARX hash of the JWT ``d`` claim (wasm 284)."""
    A, B, C, D = _A0, _B0, _C0, _D0
    n = len(key)
    nfull = n & ~7
    for off in range(0, nfull, 8):
        m = int.from_bytes(key[off:off + 8], 'little')
        A, B, C, D = _half_step(A, B, C, D, m, B)
        A, B, C, D = _half_step(A, B, C, D, 0, D)
        A, B, C, D = _half_step(A, B, C, D, 0, D)
        a, b, c, d = _half_step(A, B, C, D, 0, D)
        A, B, C, D = a, d, c, b

    rem = key[nfull:]
    tail = rem + b'\x80' + b'\x00' * (7 - len(rem))
    m = int.from_bytes(tail, 'little')
    A, B, C, D = _half_step(A, B, C, D, m, B, a_xor=n)
    A, B, C, D = _half_step(A, B, C, D, 0, D)
    A, B, C, D = _half_step(A, B, C, D, 0, D)
    A, B, C, D = _half_step(A, B, C, D, 0, D)
    A, B, C, D = _half_step(A, B, C, D, 0, D, c_xor=0xFF)
    A, B, C, D = _half_step(A, B, C, D, 0, D)
    a, b, c, d = _half_step(A, B, C, D, 0, D)
    A, B, C, D = b, d, a, c

    T = (A + B) & _M64
    X = _rotl64(T ^ C, 32)
    Y = (D + X) & _M64
    Z = _rotl64(B ^ Y, 24)
    W = (Z + T) & _M64
    U = _rotl64(X ^ W, 16)
    V = (U + Y) & _M64
    out = bytearray(32)
    out[0:8] = W.to_bytes(8, 'little')
    out[8:16] = _rotl64(V ^ Z, 63).to_bytes(8, 'little')
    out[16:24] = V.to_bytes(8, 'little')
    out[24:32] = U.to_bytes(8, 'little')
    return bytes(out)


class Stream888:
    """Keystream generator (wasm 888): yields 32-byte blocks, mutates state."""

    def __init__(self, state: bytes):
        if len(state) != 32:
            raise ValueError('888 state must be 32 bytes')
        self.state = bytes(state)

    def next_block(self) -> bytes:
        S = self.state
        block = S
        x = int.from_bytes(S[24:32], 'little')
        shift = TA[TB[S[24]]] & 63
        new = bytearray(32)
        new[0:8] = S[24:32]
        new[8:16] = S[24:32]
        new[16:24] = (x >> shift).to_bytes(8, 'little')
        new[24:32] = bytes(TC[b] for b in S[24:32])
        self.state = bytes(new)
        return block


def stream888(state: bytes, nbytes: int) -> bytes:
    """``nbytes`` of keystream from a 32-byte seed state (wasm 888)."""
    s = Stream888(state)
    out = bytearray()
    while len(out) < nbytes:
        out += s.next_block()
    return bytes(out[:nbytes])


def _seed(key: bytes) -> bytes:
    h = hash284(key)
    return bytes(a ^ b for a, b in zip(h, K))


def seal(payload: bytes, key: bytes) -> bytes:
    """618 seal: ``fwd1188((0x00 || payload) XOR stream888(seed)) || 0x05``."""
    buf = b'\x00' + payload
    ks = stream888(_seed(key), len(buf))
    return fwd1188(bytes(a ^ b for a, b in zip(buf, ks))) + b'\x05'


def unseal(sealed: bytes, key: bytes) -> bytes:
    """Inverse of :func:`seal` without the container step (``L`` bytes)."""
    ks = stream888(_seed(key), len(sealed))
    return bytes(a ^ b for a, b in zip(sealed, ks))


# ---------------------------------------------------------------------------
# Public API
# ---------------------------------------------------------------------------

def key_from_jwt(jwt: str) -> bytes:
    """Return the JWT payload ``d`` claim (UTF-8 bytes) — the 618 key."""
    part = jwt.split('.')[1]
    part += '=' * (-len(part) % 4)
    payload = json.loads(base64.urlsafe_b64decode(part))
    return payload['d'].encode('utf-8')


def _resolve_key(key, jwt) -> bytes:
    if jwt is not None:
        return key_from_jwt(jwt)
    if isinstance(key, dict):
        return key['d'].encode('utf-8')
    if isinstance(key, str):
        if key.count('.') == 2:
            return key_from_jwt(key)
        return key.encode('utf-8')
    if isinstance(key, (bytes, bytearray)):
        return bytes(key)
    raise TypeError('key must be the JWT "d" claim, a JWT string, or bytes')


def decode_n_full(n_b64, key=None, *, jwt=None):
    """Decode ``n``; returns a dict (raw/sealed/payload/W/leftover/L/key) or None."""
    try:
        if isinstance(n_b64, (bytes, bytearray)):
            n_b64 = bytes(n_b64).decode('ascii')
        raw = base64.b64decode(n_b64, validate=True)
        words, leftover, L = parse_container(raw)
        sealed = inv1188(raw)
        key_bytes = _resolve_key(key, jwt)
        buf = unseal(sealed, key_bytes)
        if len(buf) != L or buf[0] != 0:
            return None
        return {
            'raw': raw, 'words': words, 'W': len(words), 'leftover': leftover,
            'L': L, 'sealed': sealed, 'buf': buf, 'payload': buf[1:],
            'key': key_bytes,
        }
    except Exception:
        return None


def decode_n(n_b64, key=None, *, jwt=None):
    """Return the decoded payload bytes (``N = L - 1``), or ``None`` on failure.

    ``key`` is the JWT payload claim ``d`` (str/bytes), a full JWT string, or
    pass ``jwt=``.  Passing the abt token yields ``None``.
    """
    res = decode_n_full(n_b64, key, jwt=jwt)
    return None if res is None else res['payload']


def encode_n(payload: bytes, key=None, *, jwt=None) -> str:
    """Forward path: seal ``payload`` and return the base64 ``n`` token."""
    return base64.b64encode(seal(payload, _resolve_key(key, jwt))).decode('ascii')


def decode_payload_strings(payload: bytes) -> bytes:
    """Apply the build's string S-box inverse to a decoded payload.

    Convenience helper for inspection: the payload's strings are bytewise
    S-encoded; the result exposes readable text (stamp, JWT inputs, env
    strings) while non-string tape bytes remain transformed.
    """
    return bytes(INV_SBOX[b] for b in payload)
