import base64
import json
import re
import gzip
import zlib

import msgpack
from flask import Flask, render_template, request, jsonify

app = Flask(__name__)


# ── helpers ──────────────────────────────────────────────────────────────────

def text_preview(b: bytes) -> str:
    """Human-readable preview: printable ASCII shown as-is, others as \\xNN."""
    out = []
    for byte in b:
        if 0x20 <= byte < 0x7f:
            out.append(chr(byte))
        else:
            out.append(f"\\x{byte:02x}")
    return "".join(out)


def decode_blob(b: bytes):
    """Try to make sense of a raw bytes leaf value."""
    # Always store original bytes as base64 — never reconstruct from lossy text.
    raw_b64 = base64.b64encode(b).decode()

    # Human-readable preview (non-ASCII shown as \xNN, no corruption)
    preview = text_preview(b)

    # 1. Look for embedded JSON  { ... }  in the raw bytes
    json_offset = b.find(b"{")
    if json_offset != -1:
        json_candidate = b[json_offset:]
        json_end = json_candidate.rfind(b"}")
        if json_end != -1:
            json_bytes = json_candidate[:json_end + 1]
            try:
                parsed = json.loads(json_bytes.decode("utf-8"))
                return {
                    "_type": "blob",
                    "_raw_b64": raw_b64,         # lossless
                    "_json_offset": json_offset,  # byte offset of '{'
                    "json": parsed,               # editable JSON portion
                    "preview": preview,           # readable view for UI
                }
            except Exception:
                pass

    # 2. Try nested base64-encoded msgpack
    try:
        inner = base64.b64decode(b, validate=True)
        obj = msgpack.unpackb(inner, raw=False)
        return {
            "_type": "nested_msgpack",
            "_raw_b64": raw_b64,
            "decoded": walk(obj),
            "preview": preview,
        }
    except Exception:
        pass

    # 3. Plain binary blob — lossless hex + readable preview
    return {
        "_type": "blob",
        "_raw_b64": raw_b64,
        "hex": b.hex(),
        "preview": preview,
    }


def walk(obj):
    if isinstance(obj, dict):
        result = {k: walk(v) for k, v in obj.items()}
        # Store original key order so encode can restore it exactly
        result["_key_order"] = list(obj.keys())
        return result
    if isinstance(obj, list):
        return [walk(v) for v in obj]
    if isinstance(obj, bytes):
        return decode_blob(obj)
    return obj


def try_decode(data: bytes):
    """Try msgpack directly; if that fails try gzip/zlib first."""
    try:
        return msgpack.unpackb(data, raw=False)
    except Exception:
        pass
    try:
        return msgpack.unpackb(gzip.decompress(data), raw=False)
    except Exception:
        pass
    try:
        return msgpack.unpackb(zlib.decompress(data), raw=False)
    except Exception:
        pass
    raise ValueError("Could not unpack as msgpack (tried raw, gzip, zlib)")


def decode_pipeline(text: str):
    """
    Auto-detect layers:
      base64 → [gzip/zlib] → msgpack
    Returns the walked Python object and the raw bytes for hex display.
    """
    text = text.strip()
    raw = base64.b64decode(text)
    obj = try_decode(raw)
    return walk(obj), raw


# ── re-encoder helpers ────────────────────────────────────────────────────────

def preview_to_bytes(s: str) -> bytes:
    # Parse a preview string back to raw bytes.
    # Printable ASCII chars are taken as-is; backslash-x-NN sequences become that byte.
    result = []
    i = 0
    while i < len(s):
        if s[i] == '\\' and i + 4 <= len(s) and s[i + 1] == 'x':
            try:
                result.append(int(s[i + 2:i + 4], 16))
                i += 4
                continue
            except ValueError:
                pass
        result.append(ord(s[i]) & 0xFF)
        i += 1
    return bytes(result)


def auto_fix_length_prefixes(original: bytes, edited: bytes) -> bytes:
    # After a text edit the length byte before a string may be stale.
    # Strategy:
    #   1. Find every position in ORIGINAL where byte[i] == N and the
    #      next N bytes are all printable ASCII and byte[i+N+1] is not
    #      (i.e. a genuine length-prefixed string).
    #   2. At that same position in EDITED, if the length byte is still N
    #      but the actual ASCII run is now a different length, update it.
    result = bytearray(edited)
    i = 0
    while i < len(original) - 1:
        N = original[i]
        if 1 <= N <= 127 and i + 1 + N <= len(original):
            segment = original[i + 1: i + 1 + N]
            if all(0x20 <= b < 0x7f for b in segment):
                end = i + 1 + N
                # confirm the byte AFTER the string is not printable ASCII
                if end >= len(original) or not (0x20 <= original[end] < 0x7f):
                    # valid length-prefixed string found in original at offset i
                    if i < len(result) and result[i] == N:
                        # count the actual ASCII run at this position in edited
                        j = i + 1
                        while j < len(result) and 0x20 <= result[j] < 0x7f:
                            j += 1
                        actual = j - (i + 1)
                        if 0 < actual <= 255 and actual != N:
                            result[i] = actual  # fix the length byte
                    i += N + 1  # jump past the string
                    continue
        i += 1
    return bytes(result)


def rebuild_blob(node):
    # Reconstruct original bytes and apply any user edits.
    # JSON blob:  keep binary prefix, splice in edited JSON.
    # Plain blob: re-parse preview string (edits to text or hex-escapes take effect).
    # Fallback:   use hex field or original raw_b64.
    if isinstance(node, dict):
        t = node.get("_type")
        if t == "blob":
            # ── JSON blob: splice edited JSON into original binary prefix ──
            if "json" in node and "_json_offset" in node:
                raw_b64 = node.get("_raw_b64")
                original: bytes = base64.b64decode(raw_b64) if raw_b64 else b""
                offset = node["_json_offset"]
                new_json = json.dumps(node["json"], separators=(",", ":")).encode("utf-8")
                return original[:offset] + new_json

            # ── Plain blob: reconstruct from (possibly edited) preview ──
            # Also auto-fix any length-prefix bytes that precede changed strings.
            if "preview" in node:
                raw_b64 = node.get("_raw_b64")
                original = base64.b64decode(raw_b64) if raw_b64 else None
                rebuilt = preview_to_bytes(node["preview"])
                if original:
                    rebuilt = auto_fix_length_prefixes(original, rebuilt)
                return rebuilt

            # ── Fallback: hex or original bytes ──
            if "hex" in node:
                return bytes.fromhex(node["hex"])
            raw_b64 = node.get("_raw_b64")
            return base64.b64decode(raw_b64) if raw_b64 else b""
        if t == "nested_msgpack":
            raw_b64 = node.get("_raw_b64")
            inner_obj = rebuild_blob(node["decoded"])
            packed = msgpack.packb(inner_obj, use_bin_type=True)
            # if the result is identical to original, return original bytes exactly
            if raw_b64:
                original = base64.b64decode(raw_b64)
                orig_inner = base64.b64decode(original)
                orig_obj = msgpack.unpackb(orig_inner, raw=False)
                if orig_obj == inner_obj:
                    return original
            return base64.b64encode(packed)
        # Regular dict — rebuild in original key order
        key_order = node.get("_key_order", [])
        rebuilt = {k: rebuild_blob(v) for k, v in node.items() if not k.startswith("_")}
        # Re-insert keys in original order, then any new keys the user added
        ordered = {}
        for k in key_order:
            if k in rebuilt:
                ordered[k] = rebuilt[k]
        for k, v in rebuilt.items():
            if k not in ordered:
                ordered[k] = v
        return ordered
    if isinstance(node, list):
        return [rebuild_blob(v) for v in node]
    return node


def encode_pipeline(obj) -> str:
    """Pack obj with msgpack, base64-encode, return string."""
    rebuilt = rebuild_blob(obj)
    packed = msgpack.packb(rebuilt, use_bin_type=True)
    return base64.b64encode(packed).decode()


# ── routes ───────────────────────────────────────────────────────────────────

@app.route("/")
def index():
    return render_template("index.html")


@app.route("/api/decode", methods=["POST"])
def api_decode():
    body = request.get_json(force=True)
    b64 = body.get("data", "").strip()
    if not b64:
        return jsonify({"error": "No data provided"}), 400
    try:
        obj, raw = decode_pipeline(b64)
        return jsonify({
            "decoded": obj,
            "hex": raw.hex(),
            "bytes": len(raw),
        })
    except Exception as e:
        return jsonify({"error": str(e)}), 400


@app.route("/api/encode", methods=["POST"])
def api_encode():
    body = request.get_json(force=True)
    obj = body.get("data")
    if obj is None:
        return jsonify({"error": "No data provided"}), 400
    try:
        result = encode_pipeline(obj)
        return jsonify({"encoded": result})
    except Exception as e:
        return jsonify({"error": str(e)}), 400


@app.route("/api/pack_raw", methods=["POST"])
def api_pack_raw():
    """Pack a plain JSON object straight to base64-msgpack (no blob unwrapping)."""
    body = request.get_json(force=True)
    obj = body.get("data")
    if obj is None:
        return jsonify({"error": "No data provided"}), 400
    try:
        packed = msgpack.packb(obj, use_bin_type=True)
        return jsonify({
            "encoded": base64.b64encode(packed).decode(),
            "hex": packed.hex(),
        })
    except Exception as e:
        return jsonify({"error": str(e)}), 400


if __name__ == "__main__":
    app.run(debug=True, port=5000)
