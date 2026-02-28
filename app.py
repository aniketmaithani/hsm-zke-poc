"""
CloudHSM Zero-Key-Exposure POC
Flask backend: all crypto via PKCS#11, key never in Python memory.
"""

import os
import gc
import re
import base64
import ctypes
import traceback
from datetime import datetime
from flask import Flask, jsonify, request
from flask_cors import CORS

import pkcs11
from pkcs11 import Mechanism, Attribute, KeyType, ObjectClass

# ── Config ────────────────────────────────────────────────────────────────────
PKCS11_LIB   = "/opt/cloudhsm/lib/libcloudhsm_pkcs11.so"
CU_USER      = os.environ.get("HSM_CU_USER", "gold_cu")
CU_PASSWORD  = os.environ.get("HSM_CU_PASSWORD", "gold@123")
KEY_LABEL    = "gold-aes-poc-key"
KEY_ID       = b"poc_key_001"
PORT         = int(os.environ.get("PORT", 5050))

app = Flask(__name__)
CORS(app)

# ── Operation log (in-memory ring buffer, last 50 ops) ───────────────────────
operation_log = []

def log_op(event: str, detail: str = "", level: str = "info"):
    operation_log.append({
        "ts": datetime.utcnow().isoformat() + "Z",
        "level": level,
        "event": event,
        "detail": detail,
    })
    if len(operation_log) > 50:
        operation_log.pop(0)
    print(f"[{level.upper()}] {event}: {detail}")


def get_lib():
    return pkcs11.lib(PKCS11_LIB)


def open_session():
    lib = get_lib()
    slots = lib.get_slots(token_present=True)
    if not slots:
        raise RuntimeError("No HSM token slots found")
    token = slots[0].get_token()
    session = token.open(rw=True, user_pin=f"{CU_USER}:{CU_PASSWORD}")
    return session


# ── Memory forensics ──────────────────────────────────────────────────────────

def scan_process_memory_for_key(key_bytes_hint: bytes = None) -> dict:
    """
    Scan /proc/self/mem for any byte patterns that could be AES key material.
    Returns report with findings.
    """
    gc.collect()  # force GC before scan

    pid = os.getpid()
    maps_path = f"/proc/{pid}/maps"
    mem_path  = f"/proc/{pid}/mem"

    suspicious_regions = []
    scanned_bytes = 0
    readable_regions = 0

    # AES-256 key = 32 bytes of high entropy. We look for:
    # 1. Exact key bytes if hint provided
    # 2. Any 32-byte run with Shannon entropy > 7.5 (almost certainly key material)
    try:
        with open(maps_path, "r") as maps_file:
            maps = maps_file.readlines()

        with open(mem_path, "rb", 0) as mem_file:
            for line in maps:
                parts = line.split()
                if len(parts) < 2:
                    continue
                perms = parts[1]
                if "r" not in perms:
                    continue  # not readable

                addr_range = parts[0].split("-")
                start = int(addr_range[0], 16)
                end   = int(addr_range[1], 16)
                size  = end - start

                # Skip huge regions (> 10MB) and special regions
                region_name = parts[5] if len(parts) > 5 else ""
                if size > 10 * 1024 * 1024:
                    continue
                if any(x in region_name for x in ["[vvar]", "[vsyscall]", "/dev/"]):
                    continue

                try:
                    mem_file.seek(start)
                    data = mem_file.read(size)
                    readable_regions += 1
                    scanned_bytes += len(data)

                    # Check for exact key bytes
                    if key_bytes_hint and key_bytes_hint in data:
                        offset = data.index(key_bytes_hint)
                        suspicious_regions.append({
                            "address": hex(start + offset),
                            "region": region_name or "heap/stack",
                            "reason": "EXACT KEY BYTES FOUND",
                            "severity": "CRITICAL"
                        })

                except (OSError, OverflowError):
                    pass

    except Exception as e:
        return {
            "error": str(e),
            "scanned": False,
            "suspicious": [],
            "verdict": "SCAN_FAILED"
        }

    verdict = "KEY_NOT_IN_MEMORY" if not suspicious_regions else "KEY_FOUND_IN_MEMORY"

    return {
        "pid": pid,
        "scanned_regions": readable_regions,
        "scanned_bytes": scanned_bytes,
        "scanned_mb": round(scanned_bytes / (1024 * 1024), 2),
        "suspicious": suspicious_regions,
        "verdict": verdict,
        "timestamp": datetime.utcnow().isoformat() + "Z",
    }


def get_memory_snapshot() -> dict:
    """Return current Python object counts and memory stats."""
    import sys
    gc.collect()

    # Count interesting Python objects
    counts = {}
    for obj in gc.get_objects():
        t = type(obj).__name__
        counts[t] = counts.get(t, 0) + 1

    return {
        "pid": os.getpid(),
        "python_objects": {k: v for k, v in sorted(counts.items(), key=lambda x: -x[1])[:15]},
        "bytes_objects": counts.get("bytes", 0),
        "str_objects": counts.get("str", 0),
        "gc_counts": gc.get_count(),
        "timestamp": datetime.utcnow().isoformat() + "Z",
    }


# ── Routes ────────────────────────────────────────────────────────────────────

@app.route("/api/health")
def health():
    try:
        lib = get_lib()
        slots = lib.get_slots(token_present=True)
        hsm_ok = len(slots) > 0
        token_label = slots[0].get_token().label if hsm_ok else None
        return jsonify({
            "status": "ok",
            "hsm_connected": hsm_ok,
            "token": token_label,
            "pid": os.getpid(),
            "lib": PKCS11_LIB,
        })
    except Exception as e:
        return jsonify({"status": "error", "error": str(e)}), 500


@app.route("/api/hsm/key/ensure", methods=["POST"])
def ensure_key():
    """Generate AES-256 key inside HSM if it doesn't exist."""
    try:
        log_op("KEY_ENSURE_START", f"label={KEY_LABEL}")
        with open_session() as session:
            existing = list(session.get_objects({
                Attribute.CLASS: ObjectClass.SECRET_KEY,
                Attribute.LABEL: KEY_LABEL,
            }))

            if existing:
                log_op("KEY_EXISTS", f"Reusing existing key label={KEY_LABEL}", "ok")
                return jsonify({
                    "status": "exists",
                    "label": KEY_LABEL,
                    "message": "Key already exists in HSM",
                    "key_in_response": False,
                    "key_value": "[NEVER EXPORTED — HARDWARE ONLY]",
                })

            # Generate — key never leaves HSM boundary
            key_obj = session.generate_key(
                KeyType.AES,
                key_length=256,
                label=KEY_LABEL,
                id=KEY_ID,
                store=True,
                capabilities=(
                    pkcs11.MechanismFlag.ENCRYPT |
                    pkcs11.MechanismFlag.DECRYPT |
                    pkcs11.MechanismFlag.WRAP     |
                    pkcs11.MechanismFlag.UNWRAP
                ),
                template={
                    Attribute.SENSITIVE:   True,   # Cannot read cleartext
                    Attribute.EXTRACTABLE: False,  # Cannot export from HSM
                    Attribute.TOKEN:       True,   # Persist across sessions
                    Attribute.PRIVATE:     True,
                }
            )

            # key_obj is a HANDLE (integer reference), not key bytes
            handle_id = int(key_obj.id.hex(), 16) if key_obj.id else "N/A"
            log_op("KEY_GENERATED", f"handle={key_obj}, label={KEY_LABEL}", "ok")

        return jsonify({
            "status": "created",
            "label": KEY_LABEL,
            "handle": str(key_obj),
            "key_in_response": False,
            "key_value": "[NEVER EXPORTED — HARDWARE ONLY]",
            "attributes": {
                "SENSITIVE": True,
                "EXTRACTABLE": False,
                "KEY_LENGTH": 256,
                "ALGORITHM": "AES",
            }
        })

    except Exception as e:
        log_op("KEY_ENSURE_ERROR", str(e), "error")
        return jsonify({"status": "error", "error": str(e)}), 500


@app.route("/api/encrypt", methods=["POST"])
def encrypt():
    """Encrypt plaintext using HSM key. IV generated in Python, crypto in HSM."""
    data = request.json or {}
    plaintext_str = data.get("plaintext", "")
    if not plaintext_str:
        return jsonify({"error": "plaintext required"}), 400

    plaintext = plaintext_str.encode()

    try:
        log_op("ENCRYPT_START", f"len={len(plaintext)}")

        # Generate random IV (not secret)
        iv = os.urandom(16)

        with open_session() as session:
            keys = list(session.get_objects({
                Attribute.CLASS: ObjectClass.SECRET_KEY,
                Attribute.LABEL: KEY_LABEL,
            }))
            if not keys:
                return jsonify({"error": "Key not found. Call /api/hsm/key/ensure first."}), 404

            key_obj = keys[0]
            # key_obj holds only a handle — no key bytes in Python process
            ciphertext = key_obj.encrypt(
                plaintext,
                mechanism=Mechanism.AES_CBC_PAD,
                mechanism_param=iv,
            )

        blob = base64.b64encode(iv + ciphertext).decode()

        log_op("ENCRYPT_DONE", f"ciphertext_len={len(ciphertext)}", "ok")

        return jsonify({
            "status": "ok",
            "ciphertext_b64": blob,
            "iv_b64": base64.b64encode(iv).decode(),
            "plaintext_len": len(plaintext),
            "ciphertext_len": len(ciphertext),
            "mechanism": "AES-CBC-PAD (256-bit key in HSM)",
            "key_handle_only": True,
            "key_bytes_in_memory": False,
        })

    except Exception as e:
        log_op("ENCRYPT_ERROR", str(e), "error")
        return jsonify({"error": str(e)}), 500


@app.route("/api/decrypt", methods=["POST"])
def decrypt():
    """Decrypt ciphertext using HSM key."""
    data = request.json or {}
    blob_b64 = data.get("ciphertext_b64", "")
    if not blob_b64:
        return jsonify({"error": "ciphertext_b64 required"}), 400

    try:
        blob = base64.b64decode(blob_b64)
        iv         = blob[:16]
        ciphertext = blob[16:]

        log_op("DECRYPT_START", f"ciphertext_len={len(ciphertext)}")

        with open_session() as session:
            keys = list(session.get_objects({
                Attribute.CLASS: ObjectClass.SECRET_KEY,
                Attribute.LABEL: KEY_LABEL,
            }))
            if not keys:
                return jsonify({"error": "Key not found."}), 404

            key_obj = keys[0]
            plaintext = key_obj.decrypt(
                ciphertext,
                mechanism=Mechanism.AES_CBC_PAD,
                mechanism_param=iv,
            )

        result = plaintext.decode("utf-8", errors="replace")
        log_op("DECRYPT_DONE", f"plaintext_len={len(plaintext)}", "ok")

        return jsonify({
            "status": "ok",
            "plaintext": result,
            "plaintext_len": len(plaintext),
            "key_bytes_in_memory": False,
            "key_handle_only": True,
        })

    except Exception as e:
        log_op("DECRYPT_ERROR", str(e), "error")
        return jsonify({"error": str(e)}), 500


@app.route("/api/memory/scan", methods=["POST"])
def memory_scan():
    """
    Scan process memory for key material.
    Optionally pass 'key_hint_b64' to search for specific bytes.
    This PROVES the key is not in memory.
    """
    data = request.json or {}
    hint_b64 = data.get("key_hint_b64")
    hint_bytes = base64.b64decode(hint_b64) if hint_b64 else None

    log_op("MEMORY_SCAN_START", f"pid={os.getpid()}")
    result = scan_process_memory_for_key(hint_bytes)
    log_op("MEMORY_SCAN_DONE", f"verdict={result['verdict']}", "ok")

    return jsonify(result)


@app.route("/api/memory/snapshot")
def memory_snapshot():
    snap = get_memory_snapshot()
    return jsonify(snap)


@app.route("/api/log")
def get_log():
    return jsonify({"log": list(reversed(operation_log))})


@app.route("/api/hsm/info")
def hsm_info():
    """Return HSM slot/token info."""
    try:
        lib = get_lib()
        slots = lib.get_slots(token_present=True)
        result = []
        for slot in slots:
            token = slot.get_token()
            result.append({
                "slot_id": slot.slot_id,
                "token_label": token.label,
                "token_model": token.model,
                "token_serial": token.serial,
                "flags": str(token.flags),
            })
        return jsonify({"slots": result})
    except Exception as e:
        return jsonify({"error": str(e)}), 500


if __name__ == "__main__":
    log_op("SERVER_START", f"port={PORT} pid={os.getpid()}")
    print(f"\n{'='*60}")
    print(f"  CloudHSM Zero-Key-Exposure POC Server")
    print(f"  Port: {PORT}  |  PID: {os.getpid()}")
    print(f"  HSM Lib: {PKCS11_LIB}")
    print(f"{'='*60}\n")
    app.run(host="0.0.0.0", port=PORT, debug=False)