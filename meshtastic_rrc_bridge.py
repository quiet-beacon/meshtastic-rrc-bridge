#!/usr/bin/env python3
"""
Bidirectional Meshtastic (MQTT over Tor SOCKS5) <-> Reticulum RRC Bridge Daemon.

Pure Producer-Consumer architecture (zero chat history database):
- Producer 1 (MQTT) -> `mesh_to_rrc_queue` (heapq sorted by timestamp) -> Consumer 1 (RRC)
    1. Resolves sender name/hash from passive `nodes.json` cache (NODEINFO / MapReport / JSON nodeinfo).
    2. Adds `[<channel> | <sender>]` to the top of the message.
    3. Splits safely on UTF-8 boundaries into <= 300-byte parts (respecting hub limit).
    4. Sends parts sequentially to the RRC room.
- Producer 2 (RRC)  -> `rrc_to_mesh_queue` (heapq sorted by timestamp) -> Consumer 2 (MQTT)
    1. Adds `<Nickname> (<hash6>)` (or `rrc:<hash8>`) to the top of the message.
    2. Strips emojis/control/unsupported characters (keeps ASCII + Hebrew by default; optional ASCII-only).
    3. Splits safely on UTF-8 boundaries into <= 200-byte parts (capped at `max_tx_parts`).
    4. Publishes parts sequentially over Tor SOCKS5 MQTT to OpenComm (`hop_limit=3`, `via_mqtt=True`, `bitfield=1`).

All MQTT traffic travels exclusively through local Tor SOCKS5 (127.0.0.1:9050, ATYP=0x03, fail-closed)
with zero external MQTT or protobuf dependencies.
"""

from __future__ import annotations

import argparse
import base64
import collections
from dataclasses import dataclass
from datetime import datetime, timezone
import heapq
import json
import logging
from logging.handlers import RotatingFileHandler
import os
from pathlib import Path
import random
import select
import signal
import socket
import struct
import sys
import threading
import time
from typing import Any, Callable
import unicodedata

import cbor2
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
import RNS

try:
    from rrcd.constants import (
        B_HELLO_CAPS,
        B_HELLO_NAME,
        B_HELLO_VER,
        B_LIMIT_MAX_MSG_BODY_BYTES,
        B_WELCOME_LIMITS,
        CAP_ACTION,
        CAP_RESOURCE_ENVELOPE,
        K_BODY,
        K_ID,
        K_NICK,
        K_ROOM,
        K_SRC,
        K_T,
        K_TS,
        K_V,
        RRC_VERSION,
        T_ERROR,
        T_HELLO,
        T_JOIN,
        T_JOINED,
        T_MSG,
        T_NOTICE,
        T_PING,
        T_PONG,
        T_WELCOME,
    )
except ImportError:
    RRC_VERSION = 1
    K_V = 0
    K_T = 1
    K_ID = 2
    K_TS = 3
    K_SRC = 4
    K_ROOM = 5
    K_BODY = 6
    K_NICK = 7
    T_HELLO = 1
    T_WELCOME = 2
    T_JOIN = 10
    T_JOINED = 11
    T_MSG = 20
    T_NOTICE = 21
    T_PING = 30
    T_PONG = 31
    T_ERROR = 40
    B_HELLO_NAME = 0
    B_HELLO_VER = 1
    B_HELLO_CAPS = 2
    B_WELCOME_LIMITS = 3
    B_LIMIT_MAX_MSG_BODY_BYTES = 2
    CAP_RESOURCE_ENVELOPE = 0
    CAP_ACTION = 1


LOG = logging.getLogger("meshtastic_rrc_bridge")

BROADCAST_NODE_NUM = 0xFFFFFFFF
PORTNUM_TEXT_MESSAGE_APP = 1
PORTNUM_NODEINFO_APP = 4
PORTNUM_MAP_REPORT_APP = 73

# Meshtastic standard short-key base (AQ== expands to this 16-byte AES-128 key)
MESHTASTIC_DEFAULT_PSK = bytes.fromhex("d4f1bb3a20290759f0bcffabcf4e6901")


# ---------------------------------------------------------------------------
# Protobuf Wire Codec (zero external protobuf dependency)
# ---------------------------------------------------------------------------

def pb_encode_varint(value: int) -> bytes:
    v = int(value)
    if v < 0:
        v &= (1 << 64) - 1
    out = bytearray()
    while True:
        byte = v & 0x7F
        v >>= 7
        if v:
            out.append(byte | 0x80)
        else:
            out.append(byte)
            break
    return bytes(out)


def pb_field_varint(field_num: int, value: int) -> bytes:
    return pb_encode_varint((field_num << 3) | 0) + pb_encode_varint(value)


def pb_field_bytes(field_num: int, data: bytes) -> bytes:
    return pb_encode_varint((field_num << 3) | 2) + pb_encode_varint(len(data)) + data


def pb_field_fixed32(field_num: int, value: int) -> bytes:
    return pb_encode_varint((field_num << 3) | 5) + struct.pack("<I", value & 0xFFFFFFFF)


def _read_varint(data: bytes, pos: int) -> tuple[int, int]:
    result = 0
    shift = 0
    end = len(data)
    while pos < end:
        byte = data[pos]
        pos += 1
        result |= (byte & 0x7F) << shift
        if not (byte & 0x80):
            return result, pos
        shift += 7
        if shift > 63:
            raise ValueError("varint too long")
    raise ValueError("truncated varint")


def parse_protobuf_fields(data: bytes) -> list[tuple[int, int, Any]]:
    """Parse raw protobuf wire bytes strictly into (field_number, wire_type, value)."""
    fields: list[tuple[int, int, Any]] = []
    pos = 0
    end = len(data)
    while pos < end:
        tag, pos = _read_varint(data, pos)
        field_num = tag >> 3
        wire_type = tag & 0x07
        if field_num <= 0:
            raise ValueError(f"invalid protobuf field number {field_num}")
        if wire_type == 0:
            val, pos = _read_varint(data, pos)
        elif wire_type == 1:
            if pos + 8 > end:
                raise ValueError("truncated 64-bit field")
            val = data[pos : pos + 8]
            pos += 8
        elif wire_type == 2:
            length, pos = _read_varint(data, pos)
            if length < 0 or pos + length > end:
                raise ValueError("truncated length-delimited field")
            val = data[pos : pos + length]
            pos += length
        elif wire_type == 5:
            if pos + 4 > end:
                raise ValueError("truncated 32-bit field")
            val = data[pos : pos + 4]
            pos += 4
        else:
            raise ValueError(f"unsupported protobuf wire type {wire_type}")
        fields.append((field_num, wire_type, val))
    return fields


@dataclass
class ServiceEnvelopeData:
    packet: bytes = b""
    channel_id: str = ""
    gateway_id: str = ""


@dataclass
class MeshPacketData:
    from_node: int = 0
    to_node: int = 0
    channel: int = 0
    decoded: bytes = b""
    encrypted: bytes = b""
    packet_id: int = 0
    rx_time: int = 0


@dataclass
class DecodedData:
    portnum: int = 0
    payload: bytes = b""


@dataclass
class UserInfo:
    user_id: str = ""
    long_name: str = ""
    short_name: str = ""


def _safe_utf8(raw: bytes) -> str:
    return raw.decode("utf-8")


def decode_service_envelope(raw: bytes) -> ServiceEnvelopeData:
    env = ServiceEnvelopeData()
    for field_num, wire_type, val in parse_protobuf_fields(raw):
        if field_num == 1 and wire_type == 2:
            env.packet = val
        elif field_num == 2 and wire_type == 2:
            env.channel_id = val.decode("utf-8", errors="replace")
        elif field_num == 3 and wire_type == 2:
            env.gateway_id = val.decode("utf-8", errors="replace")
    return env


def decode_mesh_packet(raw: bytes) -> MeshPacketData:
    pkt = MeshPacketData()
    for field_num, wire_type, val in parse_protobuf_fields(raw):
        if field_num == 1 and wire_type == 5:
            pkt.from_node = struct.unpack("<I", val)[0]
        elif field_num == 2 and wire_type == 5:
            pkt.to_node = struct.unpack("<I", val)[0]
        elif field_num == 3 and wire_type == 0:
            pkt.channel = int(val)
        elif field_num == 4 and wire_type == 2:
            pkt.decoded = val
        elif field_num == 5 and wire_type == 2:
            pkt.encrypted = val
        elif field_num == 6 and wire_type == 5:
            pkt.packet_id = struct.unpack("<I", val)[0]
        elif field_num == 7 and wire_type == 5:
            pkt.rx_time = struct.unpack("<I", val)[0]
    return pkt


def decode_data_payload(raw: bytes) -> DecodedData:
    decoded = DecodedData()
    for field_num, wire_type, val in parse_protobuf_fields(raw):
        if field_num == 1 and wire_type == 0:
            decoded.portnum = int(val)
        elif field_num == 2 and wire_type == 2:
            decoded.payload = val
    if decoded.portnum <= 0 or decoded.portnum > 512:
        raise ValueError(f"invalid portnum {decoded.portnum}")
    return decoded


def decode_user_payload(raw: bytes) -> UserInfo:
    user = UserInfo()
    for field_num, wire_type, val in parse_protobuf_fields(raw):
        if field_num == 1 and wire_type == 2:
            user.user_id = _safe_utf8(val)
        elif field_num == 2 and wire_type == 2:
            user.long_name = _safe_utf8(val)
        elif field_num == 3 and wire_type == 2:
            user.short_name = _safe_utf8(val)
    if not (user.short_name.strip() or user.long_name.strip() or user.user_id.strip()):
        raise ValueError("empty user info")
    return user


def decode_map_report(raw: bytes) -> UserInfo:
    """Decode Meshtastic MapReport (portnum 73): field 1 = long_name, field 2 = short_name."""
    user = UserInfo()
    for field_num, wire_type, val in parse_protobuf_fields(raw):
        if field_num == 1 and wire_type == 2:
            user.long_name = _safe_utf8(val)
        elif field_num == 2 and wire_type == 2:
            user.short_name = _safe_utf8(val)
    if not (user.short_name.strip() or user.long_name.strip()):
        raise ValueError("empty map report")
    return user


def encode_meshtastic_data(portnum: int, payload: bytes, *, ok_to_mqtt: bool = True) -> bytes:
    """Encode Meshtastic Data protobuf (field 1 portnum, field 2 payload, field 9 bitfield)."""
    out = pb_field_varint(1, portnum) + pb_field_bytes(2, payload)
    if ok_to_mqtt:
        out += pb_field_varint(9, 1)  # OK_TO_MQTT bit
    return out


def encode_meshtastic_user(node_num: int, long_name: str, short_name: str, *, hw_model: int = 255) -> bytes:
    """Encode Meshtastic User protobuf for NODEINFO_APP announcements."""
    uid = f"!{node_num & 0xFFFFFFFF:08x}".encode("utf-8")
    return (
        pb_field_bytes(1, uid)
        + pb_field_bytes(2, long_name.encode("utf-8"))
        + pb_field_bytes(3, short_name.encode("utf-8"))
        + pb_field_varint(5, hw_model)
    )


def encode_service_envelope(
    *,
    from_node: int,
    to_node: int,
    channel_hash: int,
    channel_id: str,
    gateway_id: str,
    packet_id: int,
    data_bytes: bytes,
    psk: bytes | None = None,
    hop_limit: int = 3,
    via_mqtt: bool = True,
) -> bytes:
    """Encode a Meshtastic ServiceEnvelope wrapping a MeshPacket for MQTT 2/e/ publishing."""
    body_bytes = data_bytes if psk is None else encrypt_mesh_packet(data_bytes, packet_id, from_node, psk)
    pkt = (
        pb_field_fixed32(1, from_node)
        + pb_field_fixed32(2, to_node)
        + pb_field_varint(3, channel_hash)
        + pb_field_bytes(5, body_bytes)
        + pb_field_fixed32(6, packet_id)
        + pb_field_varint(9, max(0, min(7, int(hop_limit))))
    )
    if via_mqtt:
        pkt += pb_field_varint(14, 1)
    pkt += pb_field_varint(15, max(0, min(7, int(hop_limit))))
    return (
        pb_field_bytes(1, pkt)
        + pb_field_bytes(2, channel_id.encode("utf-8"))
        + pb_field_bytes(3, gateway_id.encode("utf-8"))
    )


# ---------------------------------------------------------------------------
# Meshtastic PSK Expansion & AES-CTR Encryption/Decryption
# ---------------------------------------------------------------------------

def parse_node_id(node_id: str) -> int:
    s = str(node_id or "").strip().lower()
    if s.startswith("!"):
        s = s[1:]
    val = int(s, 16)
    return val & 0xFFFFFFFF


def expand_psk(psk_b64: str) -> bytes | None:
    """Expand a Meshtastic Base64 PSK string into a 16- or 32-byte AES key (None = unencrypted)."""
    if not psk_b64 or not psk_b64.strip():
        return None
    raw = base64.b64decode(psk_b64.strip())
    if not raw or raw == b"\x00":
        return None
    if len(raw) == 1:
        n = raw[0]
        if n == 0:
            return None
        key = bytearray(MESHTASTIC_DEFAULT_PSK)
        key[-1] = (key[-1] + n - 1) & 0xFF
        return bytes(key)
    if len(raw) in (16, 32):
        return raw
    if len(raw) < 16:
        return raw.ljust(16, b"\x00")
    if len(raw) < 32:
        return raw.ljust(32, b"\x00")
    return raw[:32]


def encrypt_mesh_packet(plaintext: bytes, packet_id: int, from_node: int, psk: bytes) -> bytes:
    """Encrypt a Meshtastic MeshPacket Data payload using AES-128/256-CTR."""
    nonce = struct.pack("<QII", packet_id & 0xFFFFFFFF, from_node & 0xFFFFFFFF, 0)
    cipher = Cipher(algorithms.AES(psk), modes.CTR(nonce))
    encryptor = cipher.encryptor()
    return encryptor.update(plaintext) + encryptor.finalize()


def decrypt_mesh_packet(encrypted: bytes, packet_id: int, from_node: int, psk: bytes) -> bytes:
    """Decrypt a Meshtastic MeshPacket encrypted payload using AES-128/256-CTR."""
    nonce = struct.pack("<QII", packet_id & 0xFFFFFFFF, from_node & 0xFFFFFFFF, 0)
    cipher = Cipher(algorithms.AES(psk), modes.CTR(nonce))
    decryptor = cipher.decryptor()
    return decryptor.update(encrypted) + decryptor.finalize()


def _is_allowed_unicode_char(ch: str) -> bool:
    """Allow full UTF-8 Unicode (scripts, emojis, ZWJ, variation selectors, BiDi, niqqud); reject control/surrogates."""
    if ch in ("\t", "\n", "\r"):
        return True
    if ch == "\ufffd":
        return False
    return unicodedata.category(ch) not in ("Cc", "Cs", "Co")


def _is_valid_text_payload(raw: bytes) -> bool:
    if not raw:
        return False
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError:
        return False
    if not text.strip():
        return False
    return all(_is_allowed_unicode_char(ch) for ch in text)


def _validate_decoded_data(decoded: DecodedData) -> bool:
    if decoded.portnum == PORTNUM_TEXT_MESSAGE_APP:
        return _is_valid_text_payload(decoded.payload)
    if decoded.portnum == PORTNUM_NODEINFO_APP:
        try:
            user = decode_user_payload(decoded.payload)
        except Exception:
            return False
        for field in (user.short_name, user.long_name, user.user_id):
            if field and not _is_valid_text_payload(field.encode("utf-8")):
                return False
        return True
    if decoded.portnum == PORTNUM_MAP_REPORT_APP:
        try:
            user = decode_map_report(decoded.payload)
        except Exception:
            return False
        for field in (user.short_name, user.long_name):
            if field and not _is_valid_text_payload(field.encode("utf-8")):
                return False
        return True
    return False


def extract_meshtastic_data(packet: MeshPacketData, psks: list[bytes | None]) -> DecodedData | None:
    """Extract and validate Meshtastic Data from decoded or encrypted/plaintext field 5 bytes."""
    if packet.decoded:
        try:
            decoded = decode_data_payload(packet.decoded)
            return decoded if _validate_decoded_data(decoded) else None
        except Exception:
            return None

    if not packet.encrypted:
        return None

    for psk in psks:
        try:
            if psk is None:
                plaintext = packet.encrypted
            else:
                plaintext = decrypt_mesh_packet(packet.encrypted, packet.packet_id, packet.from_node, psk)
            decoded = decode_data_payload(plaintext)
        except Exception:
            continue
        if _validate_decoded_data(decoded):
            return decoded
    return None


# ---------------------------------------------------------------------------
# Producer-Consumer Queue, Deduplication, Rate Limiting, Node Cache, Splitting
# ---------------------------------------------------------------------------

class TimestampMessageQueue:
    """Bounded thread-safe priority queue ordered by (timestamp_ms, sequence)."""

    def __init__(self, max_size: int = 200) -> None:
        self.max_size = max(1, int(max_size))
        self._cond = threading.Condition()
        self._heap: list[tuple[int, int, Any]] = []
        self._seq = 0
        self.dropped_overflow = 0

    def put(self, ts_ms: int, item: Any) -> None:
        with self._cond:
            if len(self._heap) >= self.max_size:
                heapq.heappop(self._heap)
                self.dropped_overflow += 1
            self._seq += 1
            heapq.heappush(self._heap, (int(ts_ms), self._seq, item))
            self._cond.notify()

    def get(self, timeout: float = 1.0) -> tuple[int, Any] | None:
        deadline = time.monotonic() + max(0.0, timeout)
        with self._cond:
            while not self._heap:
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    return None
                self._cond.wait(timeout=remaining)
            ts_ms, _seq, item = heapq.heappop(self._heap)
            return ts_ms, item

    def get_nowait(self) -> tuple[int, Any] | None:
        with self._cond:
            if not self._heap:
                return None
            ts_ms, _seq, item = heapq.heappop(self._heap)
            return ts_ms, item

    def size(self) -> int:
        with self._cond:
            return len(self._heap)

    def wake(self) -> None:
        with self._cond:
            self._cond.notify_all()


class PacketDeduplicator:
    """Thread-safe bounded TTL deduplicator keyed by (from_node, packet_id)."""

    def __init__(self, ttl_seconds: float = 600.0, max_entries: int = 2000) -> None:
        self.ttl_seconds = float(ttl_seconds)
        self.max_entries = max(1, int(max_entries))
        self._lock = threading.Lock()
        self._entries: collections.OrderedDict[tuple[int, int], float] = collections.OrderedDict()

    def seen_or_add(self, from_node: int, packet_id: int, now: float | None = None) -> bool:
        ts = time.monotonic() if now is None else now
        key = (from_node & 0xFFFFFFFF, packet_id & 0xFFFFFFFF)
        cutoff = ts - self.ttl_seconds
        with self._lock:
            while self._entries:
                oldest_key, oldest_ts = next(iter(self._entries.items()))
                if oldest_ts < cutoff or len(self._entries) > self.max_entries:
                    self._entries.pop(oldest_key)
                else:
                    break
            if key in self._entries:
                return True
            while len(self._entries) >= self.max_entries:
                self._entries.popitem(last=False)
            self._entries[key] = ts
            return False

    def mark(self, from_node: int, packet_id: int, now: float | None = None) -> None:
        self.seen_or_add(from_node, packet_id, now=now)


class RateLimiter:
    """Sliding 60-second window rate limiter."""

    def __init__(self, max_per_minute: int = 30) -> None:
        self.max_per_minute = max(1, int(max_per_minute))
        self._lock = threading.Lock()
        self._timestamps: collections.deque[float] = collections.deque()

    def allow(self, now: float | None = None) -> bool:
        ts = time.monotonic() if now is None else now
        cutoff = ts - 60.0
        with self._lock:
            while self._timestamps and self._timestamps[0] < cutoff:
                self._timestamps.popleft()
            if len(self._timestamps) >= self.max_per_minute:
                return False
            self._timestamps.append(ts)
            return True


class NodeNameCache:
    """Passive cache mapping Meshtastic node numbers to display names (not a chat DB)."""

    def __init__(self, cache_path: Path) -> None:
        self.cache_path = cache_path
        self._lock = threading.Lock()
        self._nodes: dict[str, dict[str, Any]] = {}
        self._load()

    def _load(self) -> None:
        if not self.cache_path.exists():
            return
        try:
            data = json.loads(self.cache_path.read_text(encoding="utf-8"))
            if isinstance(data, dict):
                self._nodes = data
        except Exception as exc:
            LOG.warning("Failed loading node cache %s: %s", self.cache_path, exc)

    def _save(self) -> None:
        try:
            self.cache_path.parent.mkdir(parents=True, exist_ok=True)
            tmp = self.cache_path.with_suffix(".json.tmp")
            tmp.write_text(json.dumps(self._nodes, ensure_ascii=False, indent=2), encoding="utf-8")
            os.replace(tmp, self.cache_path)
        except Exception as exc:
            LOG.warning("Failed saving node cache %s: %s", self.cache_path, exc)

    def update(self, node_num: int, short_name: str = "", long_name: str = "") -> None:
        key = f"{node_num & 0xFFFFFFFF:08x}"
        short_clean = short_name.strip()
        long_clean = long_name.strip()
        if not short_clean and not long_clean:
            return
        with self._lock:
            existing = self._nodes.get(key)
            if (
                isinstance(existing, dict)
                and str(existing.get("short_name") or "") == short_clean
                and str(existing.get("long_name") or "") == long_clean
            ):
                return
            self._nodes[key] = {
                "short_name": short_clean,
                "long_name": long_clean,
                "updated": datetime.now(timezone.utc).isoformat(),
            }
            self._save()

    def label_for(self, node_num: int) -> str:
        key = f"{node_num & 0xFFFFFFFF:08x}"
        with self._lock:
            entry = self._nodes.get(key)
        if isinstance(entry, dict):
            long_name = str(entry.get("long_name") or "").strip()
            short_name = str(entry.get("short_name") or "").strip()
            if long_name and short_name:
                return f"{long_name[:24]} ({short_name})"
            if long_name:
                return long_name[:24]
            if short_name:
                return short_name
        return f"!{key}"

    def count(self) -> int:
        with self._lock:
            return len(self._nodes)


def _collapse_text(text: str) -> str:
    cleaned_chars = []
    for ch in text:
        if ch in ("\r", "\n", "\t"):
            cleaned_chars.append(" ")
        elif _is_allowed_unicode_char(ch):
            cleaned_chars.append(ch)
    return " ".join("".join(cleaned_chars).split())


def sanitize_for_meshtastic(text: str, *, ascii_only: bool = False) -> str:
    """Clean text for Meshtastic: keep full UTF-8/Unicode (or printable ASCII when ascii_only=True); strip control chars."""
    out: list[str] = []
    for ch in text:
        if ch in ("\r", "\n", "\t"):
            out.append(" ")
            continue
        if ascii_only:
            if 0x20 <= ord(ch) <= 0x7E:
                out.append(ch)
        elif _is_allowed_unicode_char(ch):
            out.append(ch)
    return " ".join("".join(out).split())


def _split_body_utf8(body: str, max_chunk_bytes: int) -> list[str]:
    """Split a string into chunks each <= max_chunk_bytes UTF-8 bytes, preferring word boundaries."""
    if max_chunk_bytes <= 0:
        return [body]
    if not body:
        return [""]
    chunks: list[str] = []
    remaining = body
    while remaining:
        rem_bytes = len(remaining.encode("utf-8"))
        if rem_bytes <= max_chunk_bytes:
            chunks.append(remaining.strip())
            break
        # Find max prefix fitting within max_chunk_bytes
        used = 0
        cut_idx = 0
        last_space = -1
        for i, ch in enumerate(remaining):
            cb = len(ch.encode("utf-8"))
            if used + cb > max_chunk_bytes:
                break
            used += cb
            cut_idx = i + 1
            if ch == " ":
                last_space = i
        if cut_idx == 0:
            # Single char wider than budget (shouldn't happen for normal budgets)
            cut_idx = 1
        elif last_space > cut_idx // 3:
            cut_idx = last_space
        chunk = remaining[:cut_idx].strip()
        if chunk:
            chunks.append(chunk)
        remaining = remaining[cut_idx:].lstrip()
    return [c for c in chunks if c] or [""]


def split_utf8_parts(
    header: str,
    body: str,
    max_bytes: int,
    *,
    max_parts: int = 10,
    sep: str = "\n",
) -> list[str]:
    """Format header + body and split into UTF-8-safe parts each <= max_bytes."""
    clean_body = body.strip()
    single = f"{header}{sep}{clean_body}" if clean_body else header
    if len(single.encode("utf-8")) <= max_bytes:
        return [single]

    # Reserve worst-case overhead for "(99/99)" tag
    tag_reserve = len(" (99/99)".encode("utf-8"))
    sep_bytes = len(sep.encode("utf-8"))
    header_bytes = len(header.encode("utf-8"))
    chunk_budget = max_bytes - header_bytes - tag_reserve - sep_bytes

    if chunk_budget < 16:
        # Header itself eats almost the whole budget; fall back to truncating full string
        truncated: list[str] = []
        used = 0
        for ch in single:
            cb = len(ch.encode("utf-8"))
            if used + cb > max_bytes:
                break
            truncated.append(ch)
            used += cb
        return ["".join(truncated)]

    raw_chunks = _split_body_utf8(clean_body, chunk_budget)
    if max_parts > 0 and len(raw_chunks) > max_parts:
        raw_chunks = raw_chunks[:max_parts]

    total = len(raw_chunks)
    if total == 1:
        candidate = f"{header}{sep}{raw_chunks[0]}"
        if len(candidate.encode("utf-8")) <= max_bytes:
            return [candidate]

    parts: list[str] = []
    for idx, chunk in enumerate(raw_chunks, start=1):
        prefix = f"{header} ({idx}/{total}){sep}"
        part = prefix + chunk
        while len(part.encode("utf-8")) > max_bytes and chunk:
            chunk = chunk[:-1]
            part = prefix + chunk.rstrip()
        parts.append(part)
    return parts


def format_rrc_message(channel_label: str, sender_label: str, text: str, max_bytes: int = 340) -> str:
    """Format a Meshtastic text message for RRC, truncating safely on UTF-8 boundaries."""
    clean_text = _collapse_text(text)
    prefix = f"[{channel_label} | {sender_label}] "
    full = prefix + clean_text
    if len(full.encode("utf-8")) <= max_bytes:
        return full

    ellipsis = "…"
    budget = max(0, max_bytes - len(ellipsis.encode("utf-8")))
    prefix_bytes = prefix.encode("utf-8")
    if len(prefix_bytes) >= budget:
        out_chars: list[str] = []
        used = 0
        for ch in full:
            cb = len(ch.encode("utf-8"))
            if used + cb > budget:
                break
            out_chars.append(ch)
            used += cb
        return "".join(out_chars) + ellipsis

    out_chars = []
    used = len(prefix_bytes)
    for ch in clean_text:
        cb = len(ch.encode("utf-8"))
        if used + cb > budget:
            break
        out_chars.append(ch)
        used += cb
    return prefix + "".join(out_chars).rstrip() + ellipsis


# ---------------------------------------------------------------------------
# Fail-Closed SOCKS5 & Pure-Stdlib MQTT 3.1.1 Bidirectional Client
# ---------------------------------------------------------------------------

def _recv_exact(sock: socket.socket, n: int) -> bytes:
    buf = bytearray()
    while len(buf) < n:
        chunk = sock.recv(n - len(buf))
        if not chunk:
            raise ConnectionError("socket closed unexpectedly")
        buf.extend(chunk)
    return bytes(buf)


def open_socks5_connection(
    proxy_host: str,
    proxy_port: int,
    target_host: str,
    target_port: int,
    timeout: float = 25.0,
) -> socket.socket:
    """Open a fail-closed TCP tunnel via SOCKS5 using ATYP=0x03 domain resolution."""
    sock = socket.create_connection((proxy_host, proxy_port), timeout=timeout)
    try:
        sock.settimeout(timeout)
        sock.sendall(b"\x05\x01\x00")
        greeting = _recv_exact(sock, 2)
        if greeting != b"\x05\x00":
            raise ConnectionError(f"SOCKS5 auth negotiation failed: {greeting.hex()}")

        host_bytes = target_host.encode("idna")
        if len(host_bytes) > 255:
            raise ValueError("SOCKS5 target hostname exceeds 255 bytes")
        req = b"\x05\x01\x00\x03" + bytes([len(host_bytes)]) + host_bytes + struct.pack("!H", target_port)
        sock.sendall(req)

        rep = _recv_exact(sock, 4)
        if rep[0] != 0x05 or rep[1] != 0x00:
            raise ConnectionError(f"SOCKS5 CONNECT failed: rep=0x{rep[1]:02x}")
        atyp = rep[3]
        if atyp == 0x01:
            _recv_exact(sock, 6)
        elif atyp == 0x03:
            alen = _recv_exact(sock, 1)[0]
            _recv_exact(sock, alen + 2)
        elif atyp == 0x04:
            _recv_exact(sock, 18)
        else:
            raise ConnectionError(f"SOCKS5 unsupported bound address type: {atyp}")
        return sock
    except Exception:
        try:
            sock.close()
        except Exception:
            pass
        raise


def _mqtt_encode_str(s: str) -> bytes:
    b = s.encode("utf-8")
    return struct.pack("!H", len(b)) + b


def mqtt_encode_remaining_length(length: int) -> bytes:
    if length < 0 or length > 268435455:
        raise ValueError(f"invalid MQTT remaining length: {length}")
    out = bytearray()
    while True:
        encoded = length % 128
        length //= 128
        if length > 0:
            encoded |= 0x80
        out.append(encoded)
        if length == 0:
            break
    return bytes(out)


def mqtt_read_remaining_length(recv_exact: Callable[[int], bytes]) -> int:
    multiplier = 1
    value = 0
    for _ in range(4):
        encoded = recv_exact(1)[0]
        value += (encoded & 0x7F) * multiplier
        if not (encoded & 0x80):
            return value
        multiplier *= 128
    raise ValueError("malformed MQTT remaining length")


def mqtt_build_connect(
    client_id: str,
    username: str | None = None,
    password: str | None = None,
    keepalive_s: int = 60,
) -> bytes:
    flags = 0x02  # clean session
    payload = _mqtt_encode_str(client_id)
    if username is not None:
        flags |= 0x80
        payload += _mqtt_encode_str(username)
    if password is not None:
        flags |= 0x40
        payload += _mqtt_encode_str(password)
    var_header = _mqtt_encode_str("MQTT") + bytes([4, flags]) + struct.pack("!H", max(10, int(keepalive_s)))
    body = var_header + payload
    return b"\x10" + mqtt_encode_remaining_length(len(body)) + body


def mqtt_build_subscribe(packet_id: int, topics: list[str], qos: int = 0) -> bytes:
    body = bytearray(struct.pack("!H", packet_id & 0xFFFF))
    for topic in topics:
        body.extend(_mqtt_encode_str(topic))
        body.append(qos & 0x03)
    return b"\x82" + mqtt_encode_remaining_length(len(body)) + bytes(body)


def mqtt_build_publish(topic: str, payload: bytes, qos: int = 0, packet_id: int | None = None) -> bytes:
    header = 0x30 | ((qos & 0x03) << 1)
    body = _mqtt_encode_str(topic)
    if qos > 0:
        body += struct.pack("!H", (packet_id or 1) & 0xFFFF)
    body += payload
    return bytes([header]) + mqtt_encode_remaining_length(len(body)) + body


def mqtt_parse_publish(header_byte: int, body: bytes) -> tuple[str, bytes, int, int | None]:
    qos = (header_byte >> 1) & 0x03
    if len(body) < 2:
        raise ValueError("truncated MQTT PUBLISH packet")
    topic_len = struct.unpack("!H", body[:2])[0]
    pos = 2
    if pos + topic_len > len(body):
        raise ValueError("truncated MQTT PUBLISH topic")
    topic = body[pos : pos + topic_len].decode("utf-8", errors="replace")
    pos += topic_len
    packet_id: int | None = None
    if qos > 0:
        if pos + 2 > len(body):
            raise ValueError("truncated MQTT PUBLISH packet id")
        packet_id = struct.unpack("!H", body[pos : pos + 2])[0]
        pos += 2
    payload = body[pos:]
    return topic, payload, qos, packet_id


class MqttSubscriber:
    """Bidirectional MQTT 3.1.1 client with Tor SOCKS5 support and auto-reconnect."""

    def __init__(
        self,
        *,
        host: str,
        port: int,
        username: str | None,
        password: str | None,
        topics: list[str],
        keepalive_s: int,
        use_socks5: bool,
        socks5_host: str,
        socks5_port: int,
        connect_timeout_s: float,
        on_message: Callable[[str, bytes], None],
        on_status: Callable[[bool, str | None], None],
        on_connected: Callable[[], None] | None = None,
    ) -> None:
        self.host = host
        self.port = int(port)
        self.username = username
        self.password = password
        self.topics = list(topics)
        self.keepalive_s = max(20, int(keepalive_s))
        self.use_socks5 = bool(use_socks5)
        self.socks5_host = socks5_host
        self.socks5_port = int(socks5_port)
        self.connect_timeout_s = float(connect_timeout_s)
        self.on_message = on_message
        self.on_status = on_status
        self.on_connected = on_connected

        self._stop_event = threading.Event()
        self._thread: threading.Thread | None = None
        self._sock_lock = threading.Lock()
        self._active_sock: socket.socket | None = None
        self._connected = False
        self._last_tx = 0.0

    @property
    def connected(self) -> bool:
        return self._connected

    def start(self) -> None:
        if self._thread is not None and self._thread.is_alive():
            return
        self._stop_event.clear()
        self._thread = threading.Thread(target=self._run_loop, name="mqtt-client", daemon=True)
        self._thread.start()

    def stop(self) -> None:
        self._stop_event.set()
        if self._thread is not None:
            self._thread.join(timeout=5.0)

    def _safe_sendall(self, sock: socket.socket, data: bytes) -> None:
        with self._sock_lock:
            sock.sendall(data)
            self._last_tx = time.monotonic()

    def publish(self, topic: str, payload: bytes) -> bool:
        """Publish a QoS 0 binary payload over the active MQTT socket (thread-safe)."""
        pkt = mqtt_build_publish(topic, payload, qos=0)
        with self._sock_lock:
            sock = self._active_sock
            if sock is None or not self._connected:
                return False
            try:
                sock.sendall(pkt)
                self._last_tx = time.monotonic()
                return True
            except Exception as exc:
                LOG.warning("MQTT PUBLISH failed on %s: %s", topic, exc)
                return False

    def _read_packet(self, sock: socket.socket) -> tuple[int, bytes]:
        hdr = _recv_exact(sock, 1)[0]
        rem_len = mqtt_read_remaining_length(lambda n: _recv_exact(sock, n))
        if rem_len > 1024 * 1024:
            raise ValueError(f"MQTT packet too large: {rem_len}")
        body = _recv_exact(sock, rem_len) if rem_len > 0 else b""
        return hdr, body

    def _run_loop(self) -> None:
        backoff = 2.0
        while not self._stop_event.is_set():
            sock: socket.socket | None = None
            try:
                if self.use_socks5:
                    LOG.info(
                        "Connecting to MQTT %s:%d via SOCKS5 %s:%d",
                        self.host,
                        self.port,
                        self.socks5_host,
                        self.socks5_port,
                    )
                    sock = open_socks5_connection(
                        self.socks5_host,
                        self.socks5_port,
                        self.host,
                        self.port,
                        timeout=self.connect_timeout_s,
                    )
                else:
                    LOG.info("Connecting directly to MQTT %s:%d", self.host, self.port)
                    sock = socket.create_connection((self.host, self.port), timeout=self.connect_timeout_s)

                sock.settimeout(self.connect_timeout_s)
                client_id = f"mesh-il-rrc-{os.urandom(4).hex()}"
                self._safe_sendall(sock, mqtt_build_connect(client_id, self.username, self.password, self.keepalive_s))

                hdr, body = self._read_packet(sock)
                if hdr != 0x20 or len(body) != 2 or body[1] != 0x00:
                    rc = body[1] if len(body) >= 2 else -1
                    raise ConnectionError(f"MQTT CONNACK rejected: hdr=0x{hdr:02x} rc={rc}")

                sub_pid = 1
                self._safe_sendall(sock, mqtt_build_subscribe(sub_pid, self.topics, qos=0))
                sub_deadline = time.monotonic() + 15.0
                suback_body: bytes | None = None
                for _ in range(30):
                    if time.monotonic() >= sub_deadline:
                        raise TimeoutError("MQTT SUBACK timed out")
                    hdr, body = self._read_packet(sock)
                    pkt_type = (hdr >> 4) & 0x0F
                    if pkt_type == 9 and hdr == 0x90:  # SUBACK
                        suback_body = body
                        break
                    if pkt_type == 3:  # early retained PUBLISH before SUBACK
                        topic, payload, qos, pid = mqtt_parse_publish(hdr, body)
                        if qos == 1 and pid is not None:
                            self._safe_sendall(sock, struct.pack("!BBH", 0x40, 2, pid))
                        elif qos == 2 and pid is not None:
                            self._safe_sendall(sock, struct.pack("!BBH", 0x50, 2, pid))
                        try:
                            self.on_message(topic, payload)
                        except Exception as exc:
                            LOG.exception("Error handling early MQTT message on %s: %s", topic, exc)
                    elif pkt_type == 6 and len(body) >= 2:  # PUBREL
                        pid = struct.unpack("!H", body[:2])[0]
                        self._safe_sendall(sock, struct.pack("!BBH", 0x70, 2, pid))
                if suback_body is None or len(suback_body) < 2 + len(self.topics):
                    raise ConnectionError("MQTT SUBACK invalid or missing")
                grants = list(suback_body[2:])
                if any(g == 0x80 for g in grants):
                    raise ConnectionError(f"MQTT subscription rejected: grants={grants}")

                with self._sock_lock:
                    self._active_sock = sock
                    self._connected = True
                    self._last_tx = time.monotonic()
                backoff = 2.0
                self.on_status(True, None)
                LOG.info("MQTT connected and subscribed to %s (grants=%s)", self.topics, grants)
                if self.on_connected is not None:
                    try:
                        self.on_connected()
                    except Exception as exc:
                        LOG.warning("MQTT on_connected callback error: %s", exc)

                last_io = time.monotonic()
                awaiting_ping_since: float | None = None
                ping_interval = max(10.0, self.keepalive_s / 2.0)

                while not self._stop_event.is_set():
                    readable, _, _ = select.select([sock], [], [], 1.0)
                    now = time.monotonic()
                    if readable:
                        sock.settimeout(10.0)
                        hdr, body = self._read_packet(sock)
                        last_io = now
                        pkt_type = (hdr >> 4) & 0x0F
                        if pkt_type == 3:  # PUBLISH
                            topic, payload, qos, pid = mqtt_parse_publish(hdr, body)
                            if qos == 1 and pid is not None:
                                self._safe_sendall(sock, struct.pack("!BBH", 0x40, 2, pid))
                            elif qos == 2 and pid is not None:
                                self._safe_sendall(sock, struct.pack("!BBH", 0x50, 2, pid))
                            try:
                                self.on_message(topic, payload)
                            except Exception as exc:
                                LOG.exception("Error handling MQTT message on %s: %s", topic, exc)
                        elif pkt_type == 13:  # PINGRESP
                            awaiting_ping_since = None
                        elif pkt_type == 6:  # PUBREL
                            if len(body) >= 2:
                                pid = struct.unpack("!H", body[:2])[0]
                                self._safe_sendall(sock, struct.pack("!BBH", 0x70, 2, pid))
                    else:
                        if awaiting_ping_since is not None and (now - awaiting_ping_since) > 15.0:
                            raise TimeoutError("MQTT PINGRESP timed out")
                        if awaiting_ping_since is None and (now - max(last_io, self._last_tx)) >= ping_interval:
                            self._safe_sendall(sock, b"\xc0\x00")
                            awaiting_ping_since = now
                            last_io = now

                try:
                    self._safe_sendall(sock, b"\xe0\x00")
                except Exception:
                    pass
                break
            except Exception as exc:
                with self._sock_lock:
                    self._active_sock = None
                    self._connected = False
                err_msg = f"MQTT error: {exc}"
                LOG.warning("%s (reconnecting in %.0fs)", err_msg, backoff)
                self.on_status(False, err_msg)
            finally:
                with self._sock_lock:
                    self._active_sock = None
                    self._connected = False
                if sock is not None:
                    try:
                        sock.close()
                    except Exception:
                        pass

            if self._stop_event.wait(backoff):
                break
            backoff = min(60.0, backoff * 2.0)


# ---------------------------------------------------------------------------
# RRC Client
# ---------------------------------------------------------------------------

def make_rrc_envelope(
    msg_type: int,
    *,
    src: bytes,
    room: str | None = None,
    body: Any = None,
    nick: str | None = None,
    mid: bytes | None = None,
    ts: int | None = None,
) -> dict[int, Any]:
    """Build a spec-compliant RRC v1 CBOR envelope dict."""
    env: dict[int, Any] = {
        K_V: RRC_VERSION,
        K_T: int(msg_type),
        K_ID: mid or os.urandom(8),
        K_TS: ts if ts is not None else int(time.time() * 1000),
        K_SRC: bytes(src),
    }
    if room is not None:
        env[K_ROOM] = room
    if body is not None:
        env[K_BODY] = body
    if nick:
        env[K_NICK] = nick
    return env


class RrcBridgeClient:
    """Persistent RRC v1 client that joins a hub room and exchanges text messages."""

    def __init__(
        self,
        *,
        hub_dest_hash: str,
        dest_name: str,
        room: str,
        nick: str,
        rns_config_dir: Path,
        identity_path: Path,
        hub_identity_fallback_path: Path | None = None,
        max_msg_body_bytes: int = 340,
        on_status: Callable[[bool, bool, str | None], None] | None = None,
        on_room_message: Callable[[int, bytes, str | None, str], None] | None = None,
        auto_register_room: bool = False,
        room_topic: str = "",
        room_ops: list[str] | None = None,
    ) -> None:
        self.hub_dest_hash_hex = hub_dest_hash.strip().lower()
        self.hub_hash = bytes.fromhex(self.hub_dest_hash_hex)
        self.dest_name = dest_name
        self.room = room.strip().lower()
        self.nick = nick.strip()
        self.rns_config_dir = rns_config_dir
        self.identity_path = identity_path
        self.hub_identity_fallback_path = hub_identity_fallback_path
        self.max_msg_body_bytes = max(64, int(max_msg_body_bytes))
        self.on_status = on_status
        self.on_room_message = on_room_message
        self.auto_register_room = bool(auto_register_room)
        self.room_topic = str(room_topic or "").strip()
        self.room_ops = [str(h).strip().lower() for h in (room_ops or []) if str(h).strip()]
        self._room_setup_done = False

        self._lock = threading.RLock()
        self._stop_event = threading.Event()
        self._stop_hello = threading.Event()
        self._queue: collections.deque[str] = collections.deque(maxlen=50)
        self._reconnect_attempt = 0

        self.reticulum: RNS.Reticulum | None = None
        self.identity = self._load_or_create_identity()
        self.link: RNS.Link | None = None
        self.connected = False
        self.welcomed = False
        self.joined = False

    @property
    def identity_hash_hex(self) -> str:
        return self.identity.hash.hex()

    def _load_or_create_identity(self) -> RNS.Identity:
        self.identity_path.parent.mkdir(parents=True, exist_ok=True)
        if self.identity_path.exists():
            ident = RNS.Identity.from_file(str(self.identity_path))
            if ident is not None:
                return ident
        ident = RNS.Identity()
        ident.to_file(str(self.identity_path))
        return ident

    def _emit_status(self, err: str | None = None) -> None:
        if self.on_status is not None:
            self.on_status(self.connected, self.joined, err)

    def start(self) -> None:
        LOG.info("Initializing Reticulum (configdir=%s)", self.rns_config_dir)
        self.reticulum = RNS.Reticulum(configdir=str(self.rns_config_dir))
        LOG.info("RRC Bridge identity hash: %s", self.identity_hash_hex)
        threading.Thread(target=self._connect_worker, name="rrc-connect", daemon=True).start()

    def stop(self) -> None:
        self._stop_event.set()
        self._stop_hello.set()
        with self._lock:
            link = self.link
            self.link = None
            self.connected = False
            self.welcomed = False
            self.joined = False
        if link is not None:
            try:
                link.teardown()
            except Exception:
                pass
        self._emit_status(None)

    def _recall_hub_identity(self) -> RNS.Identity | None:
        if not RNS.Transport.has_path(self.hub_hash):
            RNS.Transport.request_path(self.hub_hash)
            deadline = time.monotonic() + 15.0
            while time.monotonic() < deadline and not self._stop_event.is_set():
                if RNS.Transport.has_path(self.hub_hash):
                    break
                time.sleep(0.25)

        deadline = time.monotonic() + 15.0
        while time.monotonic() < deadline and not self._stop_event.is_set():
            ident = RNS.Identity.recall(self.hub_hash)
            if ident is not None:
                return ident
            time.sleep(0.25)

        if self.hub_identity_fallback_path and self.hub_identity_fallback_path.exists():
            try:
                full = RNS.Identity.from_file(str(self.hub_identity_fallback_path))
                if full is not None:
                    pub_only = RNS.Identity(create_keys=False)
                    pub_only.load_public_key(full.get_public_key())
                    computed = RNS.Destination.hash_from_name_and_identity(self.dest_name, pub_only)
                    if computed == self.hub_hash:
                        LOG.info("Resolved RRC hub public key via local fallback file")
                        return pub_only
                    LOG.warning("Fallback hub identity hash mismatch: %s != %s", computed.hex(), self.hub_hash.hex())
            except Exception as exc:
                LOG.warning("Failed loading fallback hub identity: %s", exc)
        return None

    def _schedule_reconnect(self, reason: str) -> None:
        if self._stop_event.is_set():
            return
        with self._lock:
            self._reconnect_attempt += 1
            delay = min(60.0, max(2.0, 2.0 ** min(self._reconnect_attempt, 6)))
        LOG.warning("RRC reconnect scheduled in %.0fs (%s)", delay, reason)
        self._emit_status(reason)

        def waiter() -> None:
            if not self._stop_event.wait(delay):
                self._connect_worker()

        threading.Thread(target=waiter, name="rrc-reconnect", daemon=True).start()

    def _connect_worker(self) -> None:
        if self._stop_event.is_set():
            return
        try:
            hub_identity = self._recall_hub_identity()
            if hub_identity is None:
                self._schedule_reconnect("RRC hub identity unknown")
                return

            app_name, aspects = RNS.Destination.app_and_aspects_from_name(self.dest_name)
            hub_dest = RNS.Destination(
                hub_identity,
                RNS.Destination.OUT,
                RNS.Destination.SINGLE,
                app_name,
                *aspects,
            )
            if hub_dest.hash != self.hub_hash:
                self._schedule_reconnect("RRC hub hash mismatch")
                return

            self._stop_hello.clear()
            LOG.info("Opening RNS.Link to RRC hub %s (%s)", self.hub_dest_hash_hex, self.dest_name)
            link = RNS.Link(
                hub_dest,
                established_callback=self._on_established,
                closed_callback=self._on_closed,
            )
            link.set_packet_callback(lambda data, _pkt: self._on_packet(data))
            with self._lock:
                self.link = link
        except Exception as exc:
            self._schedule_reconnect(f"RRC connect error: {exc}")

    def _send_env(self, env: dict[int, Any]) -> None:
        with self._lock:
            link = self.link
        if link is None or link.status != RNS.Link.ACTIVE:
            raise RuntimeError("RRC link not active")
        payload = cbor2.dumps(env)
        pkt = RNS.Packet(link, payload)
        pkt.pack()
        pkt.send()

    def _on_established(self, link: RNS.Link) -> None:
        try:
            link.identify(self.identity)
        except Exception as exc:
            LOG.error("RRC link.identify failed: %s", exc)
            try:
                link.teardown()
            except Exception:
                pass
            return

        with self._lock:
            self.connected = True
            self.welcomed = False
            self.joined = False
            self._reconnect_attempt = 0
        self._emit_status(None)
        LOG.info("RRC link established and identified; sending HELLO as %r", self.nick)

        def hello_loop() -> None:
            attempts = 0
            while not self._stop_hello.is_set() and not self._stop_event.is_set() and not self.welcomed and attempts < 5:
                try:
                    env = make_rrc_envelope(
                        T_HELLO,
                        src=self.identity.hash,
                        nick=self.nick,
                        body={
                            B_HELLO_NAME: "meshtastic-rrc-bridge",
                            B_HELLO_VER: "2.0",
                            B_HELLO_CAPS: {
                                CAP_RESOURCE_ENVELOPE: False,
                                CAP_ACTION: True,
                            },
                        },
                    )
                    self._send_env(env)
                except Exception as exc:
                    LOG.warning("RRC HELLO send failed: %s", exc)
                attempts += 1
                self._stop_hello.wait(3.0)
            if not self.welcomed and not self._stop_event.is_set():
                LOG.warning("RRC WELCOME timeout; tearing down link")
                try:
                    link.teardown()
                except Exception:
                    pass

        threading.Thread(target=hello_loop, name="rrc-hello", daemon=True).start()

    def _on_closed(self, _link: RNS.Link) -> None:
        self._stop_hello.set()
        with self._lock:
            self.link = None
            self.connected = False
            self.welcomed = False
            self.joined = False
        self._schedule_reconnect("RRC link closed")

    def _on_packet(self, data: bytes) -> None:
        try:
            env = cbor2.loads(data)
        except Exception as exc:
            LOG.warning("RRC invalid CBOR packet: %s", exc)
            return
        if not isinstance(env, dict):
            return

        t = env.get(K_T)
        body = env.get(K_BODY)
        room = env.get(K_ROOM)

        if t == T_WELCOME:
            self._stop_hello.set()
            with self._lock:
                self.welcomed = True
                if isinstance(body, dict):
                    limits = body.get(B_WELCOME_LIMITS)
                    if isinstance(limits, dict):
                        hub_max = limits.get(B_LIMIT_MAX_MSG_BODY_BYTES)
                        if isinstance(hub_max, int) and hub_max > 0:
                            self.max_msg_body_bytes = min(self.max_msg_body_bytes, hub_max)
            LOG.info("RRC WELCOME received (max_msg_body_bytes=%d); joining #%s", self.max_msg_body_bytes, self.room)
            try:
                join_env = make_rrc_envelope(T_JOIN, src=self.identity.hash, room=self.room, nick=self.nick)
                self._send_env(join_env)
            except Exception as exc:
                LOG.warning("RRC JOIN send failed: %s", exc)

        elif t == T_JOINED:
            if isinstance(room, str) and room.strip().lower() == self.room:
                do_setup = False
                with self._lock:
                    self.joined = True
                    if self.auto_register_room and not self._room_setup_done:
                        self._room_setup_done = True
                        do_setup = True
                self._emit_status(None)
                LOG.info("RRC joined #%s as %r", self.room, self.nick)
                if do_setup:
                    self._setup_registered_room()
                self._flush_queue()

        elif t == T_MSG:
            if (
                self.on_room_message is not None
                and isinstance(room, str)
                and room.strip().lower() == self.room
                and isinstance(body, str)
                and body.strip()
            ):
                src = env.get(K_SRC)
                if not isinstance(src, (bytes, bytearray)):
                    return
                src_bytes = bytes(src)
                if src_bytes == self.identity.hash:
                    return
                nick = env.get(K_NICK)
                nick_str = nick.strip() if isinstance(nick, str) and nick.strip() else None
                ts = env.get(K_TS)
                ts_ms = int(ts) if isinstance(ts, int) and ts > 0 else int(time.time() * 1000)
                try:
                    self.on_room_message(ts_ms, src_bytes, nick_str, body)
                except Exception as exc:
                    LOG.exception("Error in RRC room message handler: %s", exc)

        elif t == T_PING:
            try:
                pong = make_rrc_envelope(T_PONG, src=self.identity.hash, body=body)
                self._send_env(pong)
            except Exception as exc:
                LOG.debug("RRC PONG send failed: %s", exc)

        elif t == T_ERROR:
            LOG.warning("RRC HUB ERROR (room=%r): %r", room, body)

        elif t == T_NOTICE:
            LOG.info("RRC HUB NOTICE (room=%r): %r", room, body)

    def _setup_registered_room(self) -> None:
        """Register the configured room live on rrcd and configure topic & operators."""
        cmds = [f"/register {self.room}"]
        if self.room_topic:
            cmds.append(f"/topic {self.room} {self.room_topic}")
        for op_hash in self.room_ops:
            cmds.append(f"/op {self.room} {op_hash}")
        for cmd in cmds:
            try:
                env = make_rrc_envelope(
                    T_MSG,
                    src=self.identity.hash,
                    room=self.room,
                    body=cmd,
                    nick=self.nick,
                )
                self._send_env(env)
                LOG.info("Sent room setup command: %s", cmd)
            except Exception as exc:
                LOG.warning("Failed sending room setup command %r: %s", cmd, exc)

    def _flush_queue(self) -> None:
        while True:
            with self._lock:
                if not self.joined or not self._queue:
                    return
                msg = self._queue.popleft()
            if not self._send_room_now(msg):
                with self._lock:
                    self._queue.appendleft(msg)
                return

    def _send_room_now(self, text: str) -> bool:
        try:
            env = make_rrc_envelope(
                T_MSG,
                src=self.identity.hash,
                room=self.room,
                body=text,
                nick=self.nick,
            )
            self._send_env(env)
            return True
        except Exception as exc:
            LOG.warning("RRC send failed: %s", exc)
            return False

    def send_room_message(self, text: str) -> bool:
        with self._lock:
            ready = self.connected and self.joined
        if not ready:
            with self._lock:
                self._queue.append(text)
            LOG.info("RRC not joined yet; queued message (%d in queue)", len(self._queue))
            return False
        return self._send_room_now(text)


# ---------------------------------------------------------------------------
# Bidirectional Producer-Consumer Bridge Service
# ---------------------------------------------------------------------------

def default_data_dir() -> Path:
    if os.name == "nt":
        local_appdata = Path(os.environ.get("LOCALAPPDATA") or (Path.home() / "AppData" / "Local"))
        nnw_dir = local_appdata / "NomadNet-Windows"
        if nnw_dir.exists():
            return nnw_dir / "meshtastic_rrc_bridge"
        return local_appdata / "meshtastic-rrc-bridge"
    return Path.home() / ".meshtastic-rrc-bridge"


def default_rns_config_dir() -> Path:
    if os.name == "nt":
        local_appdata = Path(os.environ.get("LOCALAPPDATA") or (Path.home() / "AppData" / "Local"))
        nnw_rns = local_appdata / "NomadNet-Windows" / "reticulum"
        if nnw_rns.exists():
            return nnw_rns
    return Path.home() / ".reticulum"


def default_hub_fallback_path() -> Path | None:
    if os.name == "nt":
        local_appdata = Path(os.environ.get("LOCALAPPDATA") or (Path.home() / "AppData" / "Local"))
        candidate = local_appdata / "NomadNet-Windows" / "rrcd" / "hub_identity"
        if candidate.exists():
            return candidate
    return None


class BridgeService:
    def __init__(self, config: dict[str, Any], data_dir: Path, dry_run: bool = False) -> None:
        self.config = config
        self.data_dir = data_dir
        self.dry_run = dry_run
        self.data_dir.mkdir(parents=True, exist_ok=True)

        mqtt_cfg = config.get("mqtt", {})
        rrc_cfg = config.get("rrc", {})
        br_cfg = config.get("bridge", {})

        self.channel_label = str(mqtt_cfg.get("channel_label") or "OpenComm")
        self.forward_channels = {
            str(c).strip().lower()
            for c in (mqtt_cfg.get("forward_channels") or [self.channel_label])
            if str(c).strip()
        }
        self.broadcast_only = bool(mqtt_cfg.get("broadcast_only", True))
        self.max_msg_body_bytes = int(br_cfg.get("max_msg_body_bytes", 340))
        self.topics = list(mqtt_cfg.get("topics") or ["msh/US/IL972/#"])

        # Bidirectional TX config (RRC -> Meshtastic MQTT)
        self.bidirectional = bool(br_cfg.get("bidirectional", False))
        self.tx_enabled = bool(mqtt_cfg.get("tx_enabled", False))
        self.tx_topic_prefix = str(mqtt_cfg.get("tx_topic_prefix") or "msh/US/IL972/2/e").rstrip("/")
        self.tx_channel = str(mqtt_cfg.get("tx_channel") or self.channel_label)
        self.tx_channel_hash = int(mqtt_cfg.get("tx_channel_hash", 24))
        self.tx_psk = expand_psk(str(mqtt_cfg.get("tx_psk_b64") or "AA=="))
        self.tx_hop_limit = max(0, min(7, int(mqtt_cfg.get("tx_hop_limit", 3))))
        self.bridge_node_num = parse_node_id(str(mqtt_cfg.get("bridge_node_id") or "!524e5301"))
        self.bridge_node_id_str = f"!{self.bridge_node_num:08x}"
        self.bridge_long_name = str(mqtt_cfg.get("bridge_long_name") or "RNS-IL RRC Bridge")
        self.bridge_short_name = str(mqtt_cfg.get("bridge_short_name") or "RNS")
        self.announce_nodeinfo_interval_s = float(mqtt_cfg.get("announce_nodeinfo_interval_s", 10800))
        self.tx_topic = f"{self.tx_topic_prefix}/{self.tx_channel}/{self.bridge_node_id_str}"

        # Queue & formatting rules
        queue_max_size = int(br_cfg.get("queue_max_size", 200))
        self.mesh_to_rrc_part_bytes = max(64, int(br_cfg.get("mesh_to_rrc_part_bytes", 300)))
        self.rrc_to_mesh_part_bytes = max(64, int(br_cfg.get("rrc_to_mesh_part_bytes", 200)))
        self.meshtastic_tx_ascii_only = bool(br_cfg.get("meshtastic_tx_ascii_only", False))
        self.max_tx_parts = max(1, int(br_cfg.get("max_tx_parts", 5)))
        self.tx_part_delay_s = max(0.0, float(br_cfg.get("tx_part_delay_s", 2.0)))

        self.psks: list[bytes | None] = []
        seen_none = False
        for psk_b64 in mqtt_cfg.get("psks_b64") or []:
            key = expand_psk(str(psk_b64))
            if key is None:
                if not seen_none:
                    self.psks.append(None)
                    seen_none = True
            else:
                self.psks.append(key)

        self.mesh_to_rrc_queue = TimestampMessageQueue(max_size=queue_max_size)
        self.rrc_to_mesh_queue = TimestampMessageQueue(max_size=queue_max_size)

        self.dedup = PacketDeduplicator(
            ttl_seconds=float(br_cfg.get("dedup_ttl_seconds", 600)),
            max_entries=int(br_cfg.get("dedup_max_entries", 2000)),
        )
        self.rate_limiter = RateLimiter(max_per_minute=int(br_cfg.get("rate_limit_per_minute", 30)))
        self.rrc_to_mesh_rate_limiter = RateLimiter(
            max_per_minute=int(br_cfg.get("rrc_to_mesh_rate_limit_per_minute", 12))
        )
        self.node_cache = NodeNameCache(self.data_dir / "nodes.json")

        rns_dir_raw = str(rrc_cfg.get("rns_config_dir") or "").strip()
        self.rns_config_dir = Path(rns_dir_raw).expanduser() if rns_dir_raw else default_rns_config_dir()
        fallback_raw = str(rrc_cfg.get("hub_identity_fallback_path") or "").strip()
        self.hub_fallback = Path(fallback_raw).expanduser() if fallback_raw else default_hub_fallback_path()

        raw_hub_hash = str(rrc_cfg.get("hub_dest_hash") or "").strip().lower()
        if not self.dry_run and (len(raw_hub_hash) != 32 or any(c not in "0123456789abcdef" for c in raw_hub_hash)):
            raise ValueError(
                "rrc.hub_dest_hash must be a valid 32-hex RRC hub destination hash in config.json"
            )
        self.hub_dest_hash = raw_hub_hash or ("0" * 32)
        self.dest_name = str(rrc_cfg.get("dest_name") or "rrc.hub")
        self.room = str(rrc_cfg.get("room") or "general").strip().lower()
        self.nick = str(rrc_cfg.get("nick") or "OpenComm-Bridge").strip()
        self.auto_register_room = bool(rrc_cfg.get("auto_register_room", False))
        self.room_topic = str(rrc_cfg.get("room_topic") or "").strip()
        self.room_ops = [str(h).strip().lower() for h in (rrc_cfg.get("room_ops") or []) if str(h).strip()]

        self._lock = threading.Lock()
        self._stop_event = threading.Event()
        self._workers: list[threading.Thread] = []
        self._last_nodeinfo_tx = 0.0

        self.started_at = datetime.now(timezone.utc).isoformat()
        self.mqtt_connected = False
        self.rrc_connected = False
        self.rrc_joined = False
        self.messages_forwarded = 0
        self.rrc_to_mesh_forwarded = 0
        self.duplicates_dropped = 0
        self.rate_limited_dropped = 0
        self.nodeinfo_updates = 0
        self.decrypt_failed = 0
        self.last_message_at: str | None = None
        self.last_error: str | None = None
        self.status_path = self.data_dir / "status.json"

        self.rrc_client: RrcBridgeClient | None = None
        if not self.dry_run:
            self.rrc_client = RrcBridgeClient(
                hub_dest_hash=self.hub_dest_hash,
                dest_name=self.dest_name,
                room=self.room,
                nick=self.nick,
                rns_config_dir=self.rns_config_dir,
                identity_path=self.data_dir / "bridge_identity",
                hub_identity_fallback_path=self.hub_fallback,
                max_msg_body_bytes=self.max_msg_body_bytes,
                on_status=self._on_rrc_status,
                on_room_message=self._on_rrc_message,
                auto_register_room=self.auto_register_room,
                room_topic=self.room_topic,
                room_ops=self.room_ops,
            )

        self.mqtt = MqttSubscriber(
            host=str(mqtt_cfg.get("host") or "mqtt.meshtastic.org"),
            port=int(mqtt_cfg.get("port", 1883)),
            username=mqtt_cfg.get("username"),
            password=mqtt_cfg.get("password"),
            topics=self.topics,
            keepalive_s=int(mqtt_cfg.get("keepalive_s", 60)),
            use_socks5=bool(mqtt_cfg.get("use_socks5", True)),
            socks5_host=str(mqtt_cfg.get("socks5_host") or "127.0.0.1"),
            socks5_port=int(mqtt_cfg.get("socks5_port", 9050)),
            connect_timeout_s=float(mqtt_cfg.get("connect_timeout_s", 25)),
            on_message=self._on_mqtt_message,
            on_status=self._on_mqtt_status,
            on_connected=self._on_mqtt_connected,
        )

    def _on_mqtt_status(self, connected: bool, err: str | None) -> None:
        with self._lock:
            self.mqtt_connected = connected
            if err:
                self.last_error = err
        self._write_status()

    def _on_mqtt_connected(self) -> None:
        if self.bidirectional and self.tx_enabled and not self.dry_run:
            self._publish_bridge_nodeinfo()

    def _on_rrc_status(self, connected: bool, joined: bool, err: str | None) -> None:
        with self._lock:
            self.rrc_connected = connected
            self.rrc_joined = joined
            if err:
                self.last_error = err
        self._write_status()

    def _write_status(self) -> None:
        with self._lock:
            payload = {
                "pid": os.getpid(),
                "started_at": self.started_at,
                "updated_at": datetime.now(timezone.utc).isoformat(),
                "bridge_identity_hash": self.rrc_client.identity_hash_hex if self.rrc_client else None,
                "bidirectional": self.bidirectional and self.tx_enabled,
                "bridge_node_id": self.bridge_node_id_str,
                "mqtt_connected": self.mqtt_connected,
                "mqtt_topics": self.topics,
                "rrc_connected": self.rrc_connected,
                "rrc_joined": self.rrc_joined,
                "rrc_hub_hash": self.hub_dest_hash,
                "rrc_room": self.room,
                "rrc_nick": self.nick,
                "messages_forwarded": self.messages_forwarded,
                "mesh_to_rrc_forwarded": self.messages_forwarded,
                "rrc_to_mesh_forwarded": self.rrc_to_mesh_forwarded,
                "mesh_to_rrc_queue_size": self.mesh_to_rrc_queue.size(),
                "rrc_to_mesh_queue_size": self.rrc_to_mesh_queue.size(),
                "duplicates_dropped": self.duplicates_dropped,
                "rate_limited_dropped": self.rate_limited_dropped,
                "nodeinfo_cached": self.node_cache.count(),
                "decrypt_failed": self.decrypt_failed,
                "last_message_at": self.last_message_at,
                "last_error": self.last_error,
            }
        try:
            tmp = self.status_path.with_suffix(".json.tmp")
            tmp.write_text(json.dumps(payload, ensure_ascii=False, indent=2), encoding="utf-8")
            os.replace(tmp, self.status_path)
        except Exception as exc:
            LOG.debug("Failed writing status.json: %s", exc)

    # -- Producer 1: MQTT -> mesh_to_rrc_queue ---------------------------------
    def _on_mqtt_message(self, topic: str, payload: bytes) -> None:
        if "/json/" in topic:
            try:
                obj = json.loads(payload.decode("utf-8", errors="replace"))
                if isinstance(obj, dict) and str(obj.get("type") or "").lower() == "nodeinfo":
                    from_num = obj.get("from")
                    pl = obj.get("payload")
                    if isinstance(from_num, int) and isinstance(pl, dict):
                        if from_num == self.bridge_node_num:
                            return
                        short_name = str(pl.get("shortname") or pl.get("short_name") or "").strip()
                        long_name = str(pl.get("longname") or pl.get("long_name") or "").strip()
                        if short_name or long_name:
                            self.node_cache.update(from_num, short_name, long_name)
                            with self._lock:
                                self.nodeinfo_updates += 1
                            LOG.debug("Cached JSON nodeinfo !%08x -> %s / %s", from_num, short_name, long_name)
            except Exception as exc:
                LOG.debug("Ignored malformed JSON on %s: %s", topic, exc)
            return

        try:
            env = decode_service_envelope(payload)
            if not env.packet:
                return
            packet = decode_mesh_packet(env.packet)
        except Exception as exc:
            LOG.debug("Ignored malformed protobuf on %s: %s", topic, exc)
            return

        # Loop prevention: drop our own transmitted packets / gateway echoes
        if packet.from_node == self.bridge_node_num or env.gateway_id.strip().lower() == self.bridge_node_id_str:
            return

        decoded = extract_meshtastic_data(packet, self.psks)
        if decoded is None:
            with self._lock:
                self.decrypt_failed += 1
            return

        if decoded.portnum == PORTNUM_NODEINFO_APP:
            try:
                user = decode_user_payload(decoded.payload)
                self.node_cache.update(packet.from_node, user.short_name, user.long_name)
                with self._lock:
                    self.nodeinfo_updates += 1
                LOG.debug("Cached NODEINFO !%08x -> %s / %s", packet.from_node, user.short_name, user.long_name)
            except Exception as exc:
                LOG.debug("Invalid NODEINFO payload: %s", exc)
            return

        if decoded.portnum == PORTNUM_MAP_REPORT_APP:
            try:
                user = decode_map_report(decoded.payload)
                self.node_cache.update(packet.from_node, user.short_name, user.long_name)
                with self._lock:
                    self.nodeinfo_updates += 1
                LOG.debug("Cached MAP_REPORT !%08x -> %s / %s", packet.from_node, user.short_name, user.long_name)
            except Exception as exc:
                LOG.debug("Invalid MAP_REPORT payload: %s", exc)
            return

        if decoded.portnum != PORTNUM_TEXT_MESSAGE_APP:
            return

        if (env.channel_id or "").strip().lower() not in self.forward_channels:
            return

        if self.broadcast_only and packet.to_node != BROADCAST_NODE_NUM:
            LOG.debug("Skipped non-broadcast DM from !%08x to !%08x", packet.from_node, packet.to_node)
            return

        if self.dedup.seen_or_add(packet.from_node, packet.packet_id):
            with self._lock:
                self.duplicates_dropped += 1
            LOG.debug("Dropped duplicate packet (!%08x, id=%d)", packet.from_node, packet.packet_id)
            return

        text = decoded.payload.decode("utf-8", errors="replace")
        channel_label = env.channel_id or self.channel_label
        ts_ms = (packet.rx_time * 1000) if packet.rx_time > 1_000_000_000 else int(time.time() * 1000)
        self.mesh_to_rrc_queue.put(ts_ms, (channel_label, packet.from_node, text))

    # -- Producer 2: RRC -> rrc_to_mesh_queue ----------------------------------
    def _on_rrc_message(self, ts_ms: int, src: bytes, nick: str | None, text: str) -> None:
        if not (self.bidirectional and self.tx_enabled):
            return
        if self.rrc_client is not None and src == self.rrc_client.identity.hash:
            return
        if nick and nick.strip() == self.nick:
            return
        stripped = text.lstrip()
        if stripped.startswith("/"):
            return
        if stripped.startswith(f"[{self.channel_label} |"):
            return
        self.rrc_to_mesh_queue.put(ts_ms, (src.hex(), nick, text))

    # -- Consumer 1: mesh_to_rrc_queue -> RRC ----------------------------------
    def _dispatch_mesh_to_rrc_item(self, item: tuple[str, int, str]) -> int:
        channel_label, from_node, text = item
        sender_label = self.node_cache.label_for(from_node)
        header = f"[{channel_label} | {sender_label}]"
        clean_text = _collapse_text(text)
        if not clean_text:
            return 0
        rrc_max = self.rrc_client.max_msg_body_bytes if self.rrc_client else self.max_msg_body_bytes
        effective_max = min(self.mesh_to_rrc_part_bytes, rrc_max)
        parts = split_utf8_parts(header, clean_text, max_bytes=effective_max, max_parts=10, sep=" ")

        sent_parts = 0
        for idx, part in enumerate(parts):
            if not self.rate_limiter.allow():
                with self._lock:
                    self.rate_limited_dropped += 1
                LOG.warning("Mesh->RRC rate limit reached; dropped part from !%08x", from_node)
                continue
            LOG.info("Forwarding Mesh->RRC #%s: %s", self.room, part)
            if self.dry_run:
                print(part, flush=True)
                sent_parts += 1
            elif self.rrc_client is not None:
                if self.rrc_client.send_room_message(part):
                    sent_parts += 1
            if idx + 1 < len(parts) and not self._stop_event.is_set() and not self.dry_run:
                self._stop_event.wait(0.3)

        if sent_parts:
            with self._lock:
                self.messages_forwarded += sent_parts
                self.last_message_at = datetime.now(timezone.utc).isoformat()
            self._write_status()
        return sent_parts

    def _mesh_to_rrc_consumer_loop(self) -> None:
        while not self._stop_event.is_set():
            entry = self.mesh_to_rrc_queue.get(timeout=1.0)
            if entry is None:
                continue
            _ts_ms, item = entry
            try:
                self._dispatch_mesh_to_rrc_item(item)
            except Exception as exc:
                LOG.exception("Mesh->RRC consumer error: %s", exc)

    # -- Consumer 2: rrc_to_mesh_queue -> Meshtastic MQTT ----------------------
    def _build_rrc_to_mesh_envelopes(self, item: tuple[str, str | None, str]) -> list[tuple[int, str, bytes]]:
        src_hex, nick, text = item
        sender_header = f"{nick.strip()} ({src_hex[:6]})" if nick and nick.strip() else f"rrc:{src_hex[:8]}"
        clean_text = sanitize_for_meshtastic(text, ascii_only=self.meshtastic_tx_ascii_only)
        if not clean_text:
            return []
        parts = split_utf8_parts(
            sender_header,
            clean_text,
            max_bytes=self.rrc_to_mesh_part_bytes,
            max_parts=self.max_tx_parts,
            sep="\n",
        )
        envelopes: list[tuple[int, str, bytes]] = []
        for part in parts:
            packet_id = random.getrandbits(32) or 1
            data_pb = encode_meshtastic_data(PORTNUM_TEXT_MESSAGE_APP, part.encode("utf-8"), ok_to_mqtt=True)
            env_pb = encode_service_envelope(
                from_node=self.bridge_node_num,
                to_node=BROADCAST_NODE_NUM,
                channel_hash=self.tx_channel_hash,
                channel_id=self.tx_channel,
                gateway_id=self.bridge_node_id_str,
                packet_id=packet_id,
                data_bytes=data_pb,
                psk=self.tx_psk,
                hop_limit=self.tx_hop_limit,
                via_mqtt=True,
            )
            envelopes.append((packet_id, part, env_pb))
        return envelopes

    def _dispatch_rrc_to_mesh_item(self, item: tuple[str, str | None, str]) -> int:
        envelopes = self._build_rrc_to_mesh_envelopes(item)
        if not envelopes:
            return 0
        sent_parts = 0
        for idx, (packet_id, part, env_pb) in enumerate(envelopes):
            if not self.rrc_to_mesh_rate_limiter.allow():
                with self._lock:
                    self.rate_limited_dropped += 1
                LOG.warning("RRC->Mesh rate limit reached; dropped part")
                continue
            # Pre-register before publishing to prevent any MQTT echo loop
            self.dedup.mark(self.bridge_node_num, packet_id)
            LOG.info("Forwarding RRC->Mesh %s: %s", self.tx_channel, part.replace("\n", " | "))
            if self.dry_run:
                print(f"[TX {self.tx_topic}] {part}", flush=True)
                sent_parts += 1
            else:
                if not self.mqtt.connected:
                    wait_deadline = time.monotonic() + 10.0
                    while not self.mqtt.connected and not self._stop_event.is_set() and time.monotonic() < wait_deadline:
                        self._stop_event.wait(0.25)
                if self.mqtt.publish(self.tx_topic, env_pb):
                    sent_parts += 1
                else:
                    LOG.warning("Failed publishing RRC->Mesh part packet_id=%d", packet_id)
            if idx + 1 < len(envelopes) and not self._stop_event.is_set() and not self.dry_run:
                self._stop_event.wait(self.tx_part_delay_s)

        if sent_parts:
            with self._lock:
                self.rrc_to_mesh_forwarded += sent_parts
                self.last_message_at = datetime.now(timezone.utc).isoformat()
            self._write_status()
        return sent_parts

    def _rrc_to_mesh_consumer_loop(self) -> None:
        while not self._stop_event.is_set():
            entry = self.rrc_to_mesh_queue.get(timeout=1.0)
            if entry is None:
                continue
            _ts_ms, item = entry
            try:
                self._dispatch_rrc_to_mesh_item(item)
            except Exception as exc:
                LOG.exception("RRC->Mesh consumer error: %s", exc)

    def _publish_bridge_nodeinfo(self) -> bool:
        packet_id = random.getrandbits(32) or 1
        user_pb = encode_meshtastic_user(self.bridge_node_num, self.bridge_long_name, self.bridge_short_name)
        data_pb = encode_meshtastic_data(PORTNUM_NODEINFO_APP, user_pb, ok_to_mqtt=True)
        env_pb = encode_service_envelope(
            from_node=self.bridge_node_num,
            to_node=BROADCAST_NODE_NUM,
            channel_hash=self.tx_channel_hash,
            channel_id=self.tx_channel,
            gateway_id=self.bridge_node_id_str,
            packet_id=packet_id,
            data_bytes=data_pb,
            psk=self.tx_psk,
            hop_limit=self.tx_hop_limit,
            via_mqtt=True,
        )
        self.dedup.mark(self.bridge_node_num, packet_id)
        ok = self.mqtt.publish(self.tx_topic, env_pb)
        if ok:
            self._last_nodeinfo_tx = time.monotonic()
            LOG.info("Published bridge NODEINFO (%s / %s) as %s on %s", self.bridge_long_name, self.bridge_short_name, self.bridge_node_id_str, self.tx_topic)
        return ok

    # Test / manual drain helpers
    def process_mesh_to_rrc_once(self) -> int:
        entry = self.mesh_to_rrc_queue.get_nowait()
        if entry is None:
            return 0
        return self._dispatch_mesh_to_rrc_item(entry[1])

    def process_rrc_to_mesh_once(self) -> int:
        entry = self.rrc_to_mesh_queue.get_nowait()
        if entry is None:
            return 0
        return self._dispatch_rrc_to_mesh_item(entry[1])

    def run(self) -> None:
        self._write_status()
        w1 = threading.Thread(target=self._mesh_to_rrc_consumer_loop, name="mesh-to-rrc-consumer", daemon=True)
        w1.start()
        self._workers.append(w1)
        if self.bidirectional and self.tx_enabled:
            w2 = threading.Thread(target=self._rrc_to_mesh_consumer_loop, name="rrc-to-mesh-consumer", daemon=True)
            w2.start()
            self._workers.append(w2)
        if self.rrc_client is not None:
            self.rrc_client.start()
        self.mqtt.start()
        while not self._stop_event.wait(5.0):
            if (
                self.bidirectional
                and self.tx_enabled
                and not self.dry_run
                and self.mqtt.connected
                and self.announce_nodeinfo_interval_s > 0
                and (time.monotonic() - self._last_nodeinfo_tx) >= self.announce_nodeinfo_interval_s
            ):
                self._publish_bridge_nodeinfo()
            self._write_status()

    def stop(self) -> None:
        self._stop_event.set()
        self.mesh_to_rrc_queue.wake()
        self.rrc_to_mesh_queue.wake()
        self.mqtt.stop()
        if self.rrc_client is not None:
            self.rrc_client.stop()
        for w in self._workers:
            w.join(timeout=2.0)
        self._write_status()


def configure_logging(log_file: Path, foreground: bool = False) -> None:
    log_file.parent.mkdir(parents=True, exist_ok=True)
    root = logging.getLogger()
    root.setLevel(logging.INFO)
    fmt = logging.Formatter("%(asctime)s %(levelname)s %(name)s[%(threadName)s]: %(message)s")
    fh = RotatingFileHandler(str(log_file), maxBytes=2 * 1024 * 1024, backupCount=3, encoding="utf-8")
    fh.setFormatter(fmt)
    root.addHandler(fh)
    if foreground:
        sh = logging.StreamHandler(sys.stdout)
        sh.setFormatter(fmt)
        root.addHandler(sh)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Bidirectional Meshtastic (MQTT) <-> Reticulum RRC Bridge")
    parser.add_argument("--config", type=Path, required=True, help="Path to JSON config file")
    parser.add_argument("--data-dir", type=Path, default=None, help="Directory for identity, nodes.json, status.json")
    parser.add_argument("--log-file", type=Path, default=None, help="Optional log file path (default: <data-dir>/bridge.log)")
    parser.add_argument("--foreground", action="store_true", help="Also log to stdout")
    parser.add_argument("--dry-run", action="store_true", help="Print formatted messages instead of sending")
    args = parser.parse_args(argv)

    data_dir = args.data_dir or default_data_dir()
    log_file = args.log_file or (data_dir / "bridge.log")
    configure_logging(log_file, foreground=args.foreground)

    config = json.loads(args.config.read_text(encoding="utf-8"))
    service = BridgeService(config, data_dir=data_dir, dry_run=args.dry_run)

    def handle_signal(signum: int, _frame: Any) -> None:
        LOG.info("Received signal %s; shutting down", signum)
        service.stop()

    signal.signal(signal.SIGINT, handle_signal)
    signal.signal(signal.SIGTERM, handle_signal)

    LOG.info(
        "Starting Meshtastic <-> RRC bridge (room=#%s, bidirectional=%s, node=%s, dry_run=%s)",
        service.room,
        service.bidirectional and service.tx_enabled,
        service.bridge_node_id_str,
        args.dry_run,
    )
    try:
        service.run()
    finally:
        service.stop()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
