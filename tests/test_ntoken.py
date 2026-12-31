"""Reference n-token codec (``hcaptcha.ntoken``) — synthetic test vector.

All bytes in this file are **synthetic** (no captured session data).  The
token is ``encode_n(payload, key)`` for the deterministic 296-char key and
2928-byte payload below, chosen so the container has the same wire shape as
real build-``6ca8b47b`` tokens: raw ``n`` = 3027 bytes (W=756, leftover 27,
sealed L=2929, payload N=2928).
"""
import base64
import json

import pytest

from hcaptcha import ntoken

# deterministic 296-char key (the real key is the JWT payload "d" claim)
SYNTH_KEY = "synthetic-session-key-" + "x" * 274

# deterministic 2928-byte payload (starts with the build-6ca8b47b tape magic)
SYNTH_PAYLOAD = bytes.fromhex("36403d380e05e362") + bytes(
    (i * 37 + 11) & 0xFF for i in range(2920)
)

SYNTH_N_B64 = (
    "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"
    "cWLhTQkF"
)


def _b64url(obj) -> str:
    raw = json.dumps(obj).encode()
    return base64.urlsafe_b64encode(raw).rstrip(b'=').decode()


def test_container_invariants():
    raw = base64.b64decode(SYNTH_N_B64)
    assert len(raw) == 3027
    assert len(raw) % 4 == 3
    assert raw[0] == 0x00 and raw[-1] == 0x05
    W = (len(raw) - 3) // 4
    assert W == 756
    words, leftover, L = ntoken.parse_container(raw)
    assert len(words) == W and leftover == 27 and L == 2929
    assert all(w < ntoken.M for w in words)


def test_decode_known_vector():
    payload = ntoken.decode_n(SYNTH_N_B64, SYNTH_KEY)
    assert payload == SYNTH_PAYLOAD
    assert len(payload) == 2928
    assert payload[:8] == ntoken.PAYLOAD_MAGIC
    assert ntoken.decode_payload_strings(payload) == bytes(
        ntoken.INV_SBOX[b] for b in payload
    )


def test_decode_with_jwt_and_wrong_key():
    jwt = "eyJ0eXAiOiJKV1QifQ." + _b64url({"d": SYNTH_KEY}) + ".sig"
    assert ntoken.decode_n(SYNTH_N_B64, jwt=jwt) == SYNTH_PAYLOAD
    assert ntoken.decode_n(SYNTH_N_B64, "A" * 296) is None
    assert ntoken.decode_n(SYNTH_N_B64, SYNTH_KEY[:-1] + "X") is None


def test_encode_roundtrip():
    assert ntoken.encode_n(SYNTH_PAYLOAD, SYNTH_KEY) == SYNTH_N_B64


def test_rejects_bad_container():
    assert ntoken.decode_n("", SYNTH_KEY) is None
    assert ntoken.decode_n("AAAA", SYNTH_KEY) is None
    raw = bytearray(base64.b64decode(SYNTH_N_B64))
    raw[-1] = 0x00
    assert ntoken.decode_n(base64.b64encode(bytes(raw)).decode(), SYNTH_KEY) is None


def test_hash284_and_stream888_vectors():
    # vectors from the wasm oracle (dbg284 / dbg888)
    assert ntoken.hash284(b"").hex() == (
        "71fc8eff3821ddf24253e36b399f6ae8e7aebad82598b80ecc0d3b01cd12824e")
    assert ntoken.hash284(b"A" * 100).hex() == (
        "9a214b487d507c4633dc5b4d3c4e930a681eb7362eabe6eac03e545881ac958c")
    s = ntoken.Stream888(bytes(range(32)))
    assert s.next_block() == bytes(range(32))
    assert s.state.hex() == (
        "18191a1b1c1d1e1f18191a1b1c1d1e1f"
        "b1c1d1e1f1010000e700b24aa39d5958")
    z = ntoken.Stream888(bytes(32))
    assert ntoken.stream888(bytes(32), 64) == z.next_block() + z.next_block()


@pytest.mark.parametrize("bad", [b"", b"short"])
def test_key_from_jwt_rejects_bad_jwt(bad):
    with pytest.raises(Exception):
        ntoken.key_from_jwt(bad.decode())
