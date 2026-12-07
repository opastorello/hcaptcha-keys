# hCaptcha motionData schema — behavioral telemetry (research notes)

Pre-encryption payload structure captured via `window.hsw(1, buffer)` hook.
Build `d68b9b63…`, captured 2026-12-07.

**Provenance:** `[v]` = verified this capture; `[p]` = pending real-event capture.

---

## 1. Capture method

```javascript
// Install in the challenge frame (frame_url: *hcaptcha.html*frame=challenge*)
// BEFORE any interaction — hsw() is called early
const originalHsw = window.hsw;
window._hswCaptures = [];
window.hsw = function(mode, data, ...rest) {
  if (mode === 1) {
    // mode=1 is encrypt; data is the pre-crypto payload
    window._hswCaptures.push({ ts: Date.now(), mode, data });
    console.log('[PRE-ENCRYPT]', data);
  }
  return originalHsw.apply(this, [mode, data, ...rest]);
};
```

## 2. Top-level buffer (msgpack) **[v]**

The `hsw(1, buffer)` payload is msgpack containing:

| Field | Type | Example | Meaning |
|-------|------|---------|---------|
| `v` | str | `"5709b5d…"` | hCaptcha asset build version |
| `sitekey` | str | `"352e5376-…"` | site's hCaptcha key |
| `host` | str | `"chat.deepseek.com"` | embedding site hostname |
| `hl` | str | `"en"` | locale |
| `psd` | str | `"1339da079e0a0a3b"` | page session data (16 hex chars = 8 bytes) |
| `motionData` | str | `"{…}"` | **JSON string** — behavioral telemetry (§3) |

## 3. motionData structure **[v]**

The `motionData` field is a JSON string (not nested msgpack):

```json
{
  "st": 1796685511040,
  "ud": false,
  "udcb": false,
  "udch": false,
  "v": 1,
  "session": [],
  "widgetList": ["063s755wnq8f"],
  "widgetId": "063s755wnq8f",
  "topLevel": { … }
}
```

| Field | Type | Meaning |
|-------|------|---------|
| `st` | int | start timestamp (ms since epoch) |
| `ud` | bool | user dismissed? |
| `udcb` | bool | user dismissed via close button? |
| `udch` | bool | user dismissed via challenge? |
| `v` | int | motionData schema version |
| `session` | array | **behavioral events** — see §4 |
| `widgetList` | array | widget IDs on page |
| `widgetId` | str | current widget ID |
| `topLevel` | object | screen/window/navigator info — see §5 |

## 4. Behavioral events **[v]** (captured 2026-12-07)

The motionData contains several event arrays. **Empty arrays = automation signal.**

### 4.1 Pointer moves (`pm`)

```json
"pm": [
  [351, 66, 1796686105401],   // [x, y, timestamp_ms]
  [246, 54, 1796686105433],
  [184, 53, 1796686105465],
  ...
],
"pm-mp": 19.043478260869566   // mean period between moves (ms)
```

Format: `[x, y, timestamp]` — coordinates relative to widget, epoch ms.

### 4.2 Mouse moves (`mm`)

```json
"mm": [
  [301, 59, 1796686105404],
  [246, 54, 1796686105434],
  [167, 51, 1796686105465],
  ...
]
```

Same format as `pm`. Both `pm` and `mm` track pointer movement — `pm` may be
pointer events (touch/pen), `mm` specifically mouse.

### 4.3 vm_data (in JWT call args)

Additional behavioral data in a different format:

```json
"vm_data": {
  "112": [[779,408,1,0,297486], [745,369,1,0,297517], ...],
  "113": 33.266666666666666
}
```

Format of `112`: `[x, y, button, flags, relativeTime_ms]`
- `button`: mouse button (1=left, 2=right, etc.)
- `flags`: modifier flags
- `relativeTime`: ms since session start

`113`: mean period between events (ms)

### 4.4 Bot vs Human detection

| Field | BOT (automation) | HUMAN (real) |
|-------|-----------------|---------------|
| `session` | `[]` empty | populated |
| `pm` | absent/empty | array of [x,y,ts] |
| `mm` | absent/empty | array of [x,y,ts] |
| `pm-mp` | absent | ~19-50ms (realistic) |

The behavioral analysis likely checks:
- Event presence (empty = bot)
- Timing variance (too regular = bot)
- Velocity/acceleration patterns
- Coordinate distribution

## 5. topLevel structure **[v]**

```json
{
  "st": 1796685510758,
  "sc": {
    "availWidth": 1366,
    "availHeight": 720,
    "width": 1366,
    "height": 768,
    "colorDepth": 24,
    "pixelDepth": 24,
    "mozOrientation": "landscape-primary"
  },
  "or": "landscape",
  "wi": [1338, 638],
  "nv": { /* navigator properties */ }
}
```

| Field | Type | Meaning |
|-------|------|---------|
| `st` | int | top-level start timestamp |
| `sc` | object | `window.screen` properties |
| `or` | str | screen orientation |
| `wi` | array | `[innerWidth, innerHeight]` |
| `nv` | object | navigator fingerprint (userAgent, platform, etc.) |

## 6. Detection model (inference)

Based on the structure:

1. **Empty `session`** is a strong automation signal — real users generate events
2. **Timing** (`st`, `topLevel.st`) establishes interaction timeline
3. **Screen/navigator** fingerprint for consistency checks
4. **Event patterns** in `session` likely analyzed for humanness (velocity, jitter, etc.)

The PoW (`s` field difficulty) may be adjusted based on this behavioral score —
observed: `s=4` (instant pass) vs `s=17` (challenge shown).

---

## References

- [`protocol.md`](./protocol.md) — full hCaptcha protocol (checksiteconfig → getcaptcha → checkcaptcha)
- [`pow-hsw.md`](./pow-hsw.md) — PoW cost analysis
- [`hcaptcha-defense.md`](./hcaptcha-defense.md) — detection model analysis
