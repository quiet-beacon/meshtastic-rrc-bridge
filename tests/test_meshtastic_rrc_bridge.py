"""Unit tests for scripts/meshtastic_rrc_bridge.py (stdlib unittest)."""

from __future__ import annotations

import base64
import io
import os
from pathlib import Path
import struct
import sys
import tempfile
import unittest
from unittest.mock import patch

from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

try:
    from rrcd.codec import decode as rrc_decode, encode as rrc_encode
    from rrcd.constants import K_BODY, K_NICK, K_ROOM, T_MSG
    from rrcd.envelope import validate_envelope
    HAS_RRCD = True
except ImportError:
    HAS_RRCD = False
    K_ROOM = 5
    K_BODY = 6
    K_NICK = 7
    T_MSG = 20

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

import meshtastic_rrc_bridge as br  # noqa: E402


OPENCOMM_IL_PSK_B64 = base64.b64encode(bytes(range(32))).decode("ascii")
DEFAULT_PSK_B64 = "AQ=="


def _enc_varint(value: int) -> bytes:
    out = bytearray()
    while True:
        b = value & 0x7F
        value >>= 7
        if value:
            out.append(b | 0x80)
        else:
            out.append(b)
            break
    return bytes(out)


def _pb_varint(field_num: int, value: int) -> bytes:
    return _enc_varint((field_num << 3) | 0) + _enc_varint(value)


def _pb_bytes(field_num: int, data: bytes) -> bytes:
    return _enc_varint((field_num << 3) | 2) + _enc_varint(len(data)) + data


def _pb_fixed32(field_num: int, value: int) -> bytes:
    return _enc_varint((field_num << 3) | 5) + struct.pack("<I", value & 0xFFFFFFFF)


def _encrypt_ctr(plaintext: bytes, packet_id: int, from_node: int, key: bytes) -> bytes:
    nonce = struct.pack("<QII", packet_id & 0xFFFFFFFF, from_node & 0xFFFFFFFF, 0)
    cipher = Cipher(algorithms.AES(key), modes.CTR(nonce))
    enc = cipher.encryptor()
    return enc.update(plaintext) + enc.finalize()


def _build_envelope(
    *,
    from_node: int,
    to_node: int,
    packet_id: int,
    data_bytes: bytes,
    psk: bytes | None = None,
    channel_id: str = "OpenComm",
    gateway_id: str = "!deadbeef",
) -> bytes:
    pkt = _pb_fixed32(1, from_node) + _pb_fixed32(2, to_node) + _pb_fixed32(6, packet_id)
    if psk is not None:
        pkt += _pb_bytes(5, _encrypt_ctr(data_bytes, packet_id, from_node, psk))
    else:
        pkt += _pb_bytes(4, data_bytes)
    return (
        _pb_bytes(1, pkt)
        + _pb_bytes(2, channel_id.encode("utf-8"))
        + _pb_bytes(3, gateway_id.encode("utf-8"))
    )


class TestMqttFraming(unittest.TestCase):
    def test_remaining_length_roundtrip(self) -> None:
        for n in (0, 1, 127, 128, 300, 16383, 16384, 20000, 2097152):
            enc = br.mqtt_encode_remaining_length(n)
            stream = io.BytesIO(enc)
            dec = br.mqtt_read_remaining_length(stream.read)
            self.assertEqual(dec, n)

    def test_connect_and_subscribe_packets(self) -> None:
        conn = br.mqtt_build_connect("test-client", "meshdev", "large4cats", keepalive_s=60)
        self.assertEqual(conn[0], 0x10)
        stream = io.BytesIO(conn[1:])
        rem_len = br.mqtt_read_remaining_length(stream.read)
        body = stream.read(rem_len)
        self.assertEqual(body[:6], b"\x00\x04MQTT")
        self.assertEqual(body[6], 4)  # MQTT 3.1.1
        self.assertEqual(body[7], 0xC2)  # clean session + user + pass

        sub = br.mqtt_build_subscribe(7, ["msh/US/IL972/2/e/OpenComm/#"], qos=0)
        self.assertEqual(sub[0], 0x82)
        sub_stream = io.BytesIO(sub[1:])
        sub_rem = br.mqtt_read_remaining_length(sub_stream.read)
        sub_body = sub_stream.read(sub_rem)
        self.assertEqual(struct.unpack("!H", sub_body[:2])[0], 7)
        self.assertIn(b"msh/US/IL972/2/e/OpenComm/#", sub_body)

    def test_parse_publish_qos0_and_qos1(self) -> None:
        topic = b"msh/US/IL972/2/e/OpenComm/!1234"
        body0 = struct.pack("!H", len(topic)) + topic + b"payload0"
        t, p, q, pid = br.mqtt_parse_publish(0x30, body0)
        self.assertEqual((t, p, q, pid), (topic.decode(), b"payload0", 0, None))

        body1 = struct.pack("!H", len(topic)) + topic + struct.pack("!H", 42) + b"payload1"
        t, p, q, pid = br.mqtt_parse_publish(0x32, body1)
        self.assertEqual((t, p, q, pid), (topic.decode(), b"payload1", 1, 42))

    def test_mqtt_build_and_parse_publish_roundtrip(self) -> None:
        topic = "msh/US/IL972/2/e/OpenComm/!524e5301"
        payload = b"\x01\x02\x03hello" * 20
        frame = br.mqtt_build_publish(topic, payload, qos=0)
        self.assertEqual(frame[0], 0x30)
        stream = io.BytesIO(frame[1:])
        rem_len = br.mqtt_read_remaining_length(stream.read)
        body = stream.read(rem_len)
        parsed_topic, parsed_payload, qos, pid = br.mqtt_parse_publish(frame[0], body)
        self.assertEqual((parsed_topic, parsed_payload, qos, pid), (topic, payload, 0, None))


class TestProtobufAndCrypto(unittest.TestCase):
    def test_expand_psk(self) -> None:
        default_key = br.expand_psk(DEFAULT_PSK_B64)
        self.assertEqual(default_key, bytes.fromhex("d4f1bb3a20290759f0bcffabcf4e6901"))
        il_key = br.expand_psk(OPENCOMM_IL_PSK_B64)
        self.assertIsNotNone(il_key)
        self.assertEqual(len(il_key), 32)
        self.assertEqual(il_key, base64.b64decode(OPENCOMM_IL_PSK_B64))
        self.assertIsNone(br.expand_psk("AA=="))

    def test_aes256_opencomm_hebrew_and_english_roundtrip(self) -> None:
        il_key = br.expand_psk(OPENCOMM_IL_PSK_B64)
        assert il_key is not None
        for msg in ("Hello OpenComm Israel!", "שלום מעל רשת משטסטיק ישראל 📡"):
            data_pb = _pb_varint(1, 1) + _pb_bytes(2, msg.encode("utf-8"))
            raw_env = _build_envelope(
                from_node=0x1234ABCD,
                to_node=br.BROADCAST_NODE_NUM,
                packet_id=0xCAFE0001,
                data_bytes=data_pb,
                psk=il_key,
            )
            env = br.decode_service_envelope(raw_env)
            self.assertEqual(env.channel_id, "OpenComm")
            pkt = br.decode_mesh_packet(env.packet)
            decoded = br.extract_meshtastic_data(pkt, [il_key])
            self.assertIsNotNone(decoded)
            assert decoded is not None
            self.assertEqual(decoded.portnum, br.PORTNUM_TEXT_MESSAGE_APP)
            self.assertEqual(decoded.payload.decode("utf-8"), msg)

    def test_aes128_default_key_roundtrip(self) -> None:
        default_key = br.expand_psk(DEFAULT_PSK_B64)
        assert default_key is not None
        data_pb = _pb_varint(1, 1) + _pb_bytes(2, b"Default LongFast test")
        raw_env = _build_envelope(
            from_node=0xAABBCCDD,
            to_node=br.BROADCAST_NODE_NUM,
            packet_id=777,
            data_bytes=data_pb,
            psk=default_key,
        )
        env = br.decode_service_envelope(raw_env)
        pkt = br.decode_mesh_packet(env.packet)
        decoded = br.extract_meshtastic_data(pkt, [br.expand_psk(OPENCOMM_IL_PSK_B64), default_key])
        self.assertIsNotNone(decoded)
        assert decoded is not None
        self.assertEqual(decoded.payload.decode("utf-8"), "Default LongFast test")

    def test_nodeinfo_decode(self) -> None:
        il_key = br.expand_psk(OPENCOMM_IL_PSK_B64)
        assert il_key is not None
        user_pb = (
            _pb_bytes(1, b"!1234abcd")
            + _pb_bytes(2, "Tel Aviv Relay".encode("utf-8"))
            + _pb_bytes(3, b"TLVR")
        )
        data_pb = _pb_varint(1, 4) + _pb_bytes(2, user_pb)
        raw_env = _build_envelope(
            from_node=0x1234ABCD,
            to_node=br.BROADCAST_NODE_NUM,
            packet_id=9001,
            data_bytes=data_pb,
            psk=il_key,
        )
        pkt = br.decode_mesh_packet(br.decode_service_envelope(raw_env).packet)
        decoded = br.extract_meshtastic_data(pkt, [il_key])
        self.assertIsNotNone(decoded)
        assert decoded is not None
        user = br.decode_user_payload(decoded.payload)
        self.assertEqual(user.short_name, "TLVR")
        self.assertEqual(user.long_name, "Tel Aviv Relay")

    def test_wrong_key_rejected(self) -> None:
        il_key = br.expand_psk(OPENCOMM_IL_PSK_B64)
        wrong_key = b"\x42" * 32
        assert il_key is not None
        data_pb = _pb_varint(1, 1) + _pb_bytes(2, b"Secret message")
        raw_env = _build_envelope(
            from_node=0x11223344,
            to_node=br.BROADCAST_NODE_NUM,
            packet_id=55,
            data_bytes=data_pb,
            psk=il_key,
        )
        pkt = br.decode_mesh_packet(br.decode_service_envelope(raw_env).packet)
        self.assertIsNone(br.extract_meshtastic_data(pkt, [wrong_key]))

    def test_unencrypted_opencomm_plaintext_in_encrypted_field(self) -> None:
        il_key = br.expand_psk(OPENCOMM_IL_PSK_B64)
        msg = "שלום בדיקת אופן קום"
        data_pb = _pb_varint(1, 1) + _pb_bytes(2, msg.encode("utf-8"))
        # MeshPacket field 5 holds raw unencrypted Data protobuf when PSK is empty
        pkt_pb = (
            _pb_fixed32(1, 0xE0A76739)
            + _pb_fixed32(2, br.BROADCAST_NODE_NUM)
            + _pb_varint(3, 24)
            + _pb_bytes(5, data_pb)
            + _pb_fixed32(6, 123456)
        )
        pkt = br.decode_mesh_packet(pkt_pb)
        decoded = br.extract_meshtastic_data(pkt, [None, il_key])
        self.assertIsNotNone(decoded)
        assert decoded is not None
        self.assertEqual(decoded.portnum, br.PORTNUM_TEXT_MESSAGE_APP)
        self.assertEqual(decoded.payload.decode("utf-8"), msg)

        # Real captured OpenComm packet hex from live MQTT diagnostics
        captured_pkt = br.MeshPacketData(
            from_node=0xE0A76739,
            to_node=br.BROADCAST_NODE_NUM,
            channel=24,
            encrypted=bytes.fromhex("0801120254334801"),
            packet_id=1,
        )
        cap_decoded = br.extract_meshtastic_data(captured_pkt, [None, il_key])
        self.assertIsNotNone(cap_decoded)
        assert cap_decoded is not None
        self.assertEqual(cap_decoded.portnum, 1)
        self.assertEqual(cap_decoded.payload, b"T3")

    def test_data_with_unknown_field_10_accepted(self) -> None:
        data_pb = _pb_varint(1, 1) + _pb_bytes(2, b"Signed pkt") + _pb_bytes(10, os.urandom(64))
        decoded = br.decode_data_payload(data_pb)
        self.assertEqual(decoded.portnum, br.PORTNUM_TEXT_MESSAGE_APP)
        self.assertEqual(decoded.payload, b"Signed pkt")


class TestBridgeLogic(unittest.TestCase):
    def test_dedup_across_gateways_and_allow_distinct_ids(self) -> None:
        dedup = br.PacketDeduplicator(ttl_seconds=600, max_entries=100)
        self.assertFalse(dedup.seen_or_add(0x1111, 100, now=1.0))
        self.assertTrue(dedup.seen_or_add(0x1111, 100, now=2.0))
        self.assertFalse(dedup.seen_or_add(0x1111, 101, now=3.0))
        self.assertFalse(dedup.seen_or_add(0x2222, 100, now=4.0))
        self.assertFalse(dedup.seen_or_add(0x1111, 100, now=700.0))

    def test_broadcast_only_filter(self) -> None:
        il_key = br.expand_psk(OPENCOMM_IL_PSK_B64)
        assert il_key is not None
        with tempfile.TemporaryDirectory() as td:
            cfg = {
                "mqtt": {
                    "host": "127.0.0.1",
                    "port": 1883,
                    "topics": ["msh/US/IL972/2/e/OpenComm/#"],
                    "channel_label": "OpenComm",
                    "psks_b64": [OPENCOMM_IL_PSK_B64],
                    "broadcast_only": True,
                },
                "rrc": {"room": "general", "nick": "OpenComm-Bridge"},
                "bridge": {"max_msg_body_bytes": 340},
            }
            svc = br.BridgeService(cfg, data_dir=Path(td), dry_run=True)
            dm_data = _pb_varint(1, 1) + _pb_bytes(2, b"Private DM")
            dm_env = _build_envelope(
                from_node=0x1111,
                to_node=0x2222,
                packet_id=10,
                data_bytes=dm_data,
                psk=il_key,
            )
            svc._on_mqtt_message("msh/US/IL972/2/e/OpenComm/!1", dm_env)
            self.assertEqual(svc.messages_forwarded, 0)

    def test_broadcast_plaintext_forwarded(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            cfg = {
                "mqtt": {
                    "host": "127.0.0.1",
                    "port": 1883,
                    "topics": ["msh/US/IL972/2/e/OpenComm/#"],
                    "channel_label": "OpenComm",
                    "psks_b64": ["AA=="],
                    "broadcast_only": True,
                },
                "rrc": {"room": "general", "nick": "OpenComm-Bridge"},
                "bridge": {"max_msg_body_bytes": 340},
            }
            svc = br.BridgeService(cfg, data_dir=Path(td), dry_run=True)
            data_pb = _pb_varint(1, 1) + _pb_bytes(2, "בדיקה פתוחה".encode("utf-8"))
            pkt_pb = (
                _pb_fixed32(1, 0xE0A76739)
                + _pb_fixed32(2, br.BROADCAST_NODE_NUM)
                + _pb_varint(3, 24)
                + _pb_bytes(5, data_pb)
                + _pb_fixed32(6, 777777)
            )
            env_pb = (
                _pb_bytes(1, pkt_pb)
                + _pb_bytes(2, b"OpenComm")
                + _pb_bytes(3, b"!e0a76739")
            )
            svc._on_mqtt_message("msh/US/IL972/2/e/OpenComm/!e0a76739", env_pb)
            svc.process_mesh_to_rrc_once()
            self.assertEqual(svc.messages_forwarded, 1)

    def test_map_report_learns_name(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            cfg = {
                "mqtt": {
                    "host": "127.0.0.1",
                    "port": 1883,
                    "topics": ["msh/US/IL972/#"],
                    "forward_channels": ["OpenComm"],
                    "channel_label": "OpenComm",
                    "psks_b64": ["AA==", OPENCOMM_IL_PSK_B64, "AQ=="],
                    "broadcast_only": True,
                },
                "rrc": {"room": "general", "nick": "OpenComm-Bridge"},
                "bridge": {"max_msg_body_bytes": 340},
            }
            svc = br.BridgeService(cfg, data_dir=Path(td), dry_run=True)
            map_pb = _pb_bytes(1, b"Haifa Node") + _pb_bytes(2, b"HFA1")
            data_pb = _pb_varint(1, 73) + _pb_bytes(2, map_pb)
            env_pb = _build_envelope(
                from_node=0xABCD1234,
                to_node=br.BROADCAST_NODE_NUM,
                packet_id=0,
                data_bytes=data_pb,
                psk=None,
                channel_id="LongFast",
                gateway_id="!abcd1234",
            )
            svc._on_mqtt_message("msh/US/IL972/2/map/", env_pb)
            self.assertEqual(svc.node_cache.label_for(0xABCD1234), "Haifa Node (HFA1)")
            self.assertEqual(svc.messages_forwarded, 0)

    def test_nodeinfo_from_longfast_learned_and_used(self) -> None:
        aq_key = br.expand_psk(DEFAULT_PSK_B64)
        assert aq_key is not None
        with tempfile.TemporaryDirectory() as td:
            cfg = {
                "mqtt": {
                    "host": "127.0.0.1",
                    "port": 1883,
                    "topics": ["msh/US/IL972/#"],
                    "forward_channels": ["OpenComm"],
                    "channel_label": "OpenComm",
                    "psks_b64": ["AA==", OPENCOMM_IL_PSK_B64, "AQ=="],
                    "broadcast_only": True,
                },
                "rrc": {"room": "general", "nick": "OpenComm-Bridge"},
                "bridge": {"max_msg_body_bytes": 340},
            }
            svc = br.BridgeService(cfg, data_dir=Path(td), dry_run=True)
            # Learn name from AQ-encrypted LongFast NODEINFO
            user_pb = (
                _pb_bytes(1, b"!e0a76739")
                + _pb_bytes(2, b"Jerusalem Node")
                + _pb_bytes(3, b"SHRT")
            )
            ni_data = _pb_varint(1, 4) + _pb_bytes(2, user_pb)
            ni_env = _build_envelope(
                from_node=0xE0A76739,
                to_node=br.BROADCAST_NODE_NUM,
                packet_id=101,
                data_bytes=ni_data,
                psk=aq_key,
                channel_id="LongFast",
                gateway_id="!e0a76739",
            )
            svc._on_mqtt_message("msh/US/IL972/2/e/LongFast/!e0a76739", ni_env)
            self.assertEqual(svc.messages_forwarded, 0)

            # Now receive plaintext OpenComm text from the same node
            txt_data = _pb_varint(1, 1) + _pb_bytes(2, b"Hello from JLM")
            txt_pkt = (
                _pb_fixed32(1, 0xE0A76739)
                + _pb_fixed32(2, br.BROADCAST_NODE_NUM)
                + _pb_varint(3, 24)
                + _pb_bytes(5, txt_data)
                + _pb_fixed32(6, 102)
            )
            txt_env = _pb_bytes(1, txt_pkt) + _pb_bytes(2, b"OpenComm") + _pb_bytes(3, b"!e0a76739")
            with patch("builtins.print") as mock_print:
                svc._on_mqtt_message("msh/US/IL972/2/e/OpenComm/!e0a76739", txt_env)
                svc.process_mesh_to_rrc_once()
            self.assertEqual(svc.messages_forwarded, 1)
            printed = mock_print.call_args[0][0]
            self.assertIn("(SHRT)", printed)
            self.assertIn("Jerusalem Node", printed)

    def test_text_on_non_forward_channel_ignored(self) -> None:
        aq_key = br.expand_psk(DEFAULT_PSK_B64)
        assert aq_key is not None
        with tempfile.TemporaryDirectory() as td:
            cfg = {
                "mqtt": {
                    "host": "127.0.0.1",
                    "port": 1883,
                    "topics": ["msh/US/IL972/#"],
                    "forward_channels": ["OpenComm"],
                    "channel_label": "OpenComm",
                    "psks_b64": ["AA==", OPENCOMM_IL_PSK_B64, "AQ=="],
                    "broadcast_only": True,
                },
                "rrc": {"room": "general", "nick": "OpenComm-Bridge"},
                "bridge": {"max_msg_body_bytes": 340},
            }
            svc = br.BridgeService(cfg, data_dir=Path(td), dry_run=True)
            txt_data = _pb_varint(1, 1) + _pb_bytes(2, b"Should not forward")
            env_pb = _build_envelope(
                from_node=0x11223344,
                to_node=br.BROADCAST_NODE_NUM,
                packet_id=202,
                data_bytes=txt_data,
                psk=aq_key,
                channel_id="LongFast",
                gateway_id="!11223344",
            )
            svc._on_mqtt_message("msh/US/IL972/2/e/LongFast/!11223344", env_pb)
            self.assertEqual(svc.messages_forwarded, 0)

    def test_json_nodeinfo_learns_name_and_ignores_json_text(self) -> None:
        import json as _json

        with tempfile.TemporaryDirectory() as td:
            cfg = {
                "mqtt": {
                    "host": "127.0.0.1",
                    "port": 1883,
                    "topics": ["msh/US/IL972/#"],
                    "forward_channels": ["OpenComm"],
                    "channel_label": "OpenComm",
                    "psks_b64": ["AA==", OPENCOMM_IL_PSK_B64, "AQ=="],
                    "broadcast_only": True,
                },
                "rrc": {"room": "general", "nick": "OpenComm-Bridge"},
                "bridge": {"max_msg_body_bytes": 340},
            }
            svc = br.BridgeService(cfg, data_dir=Path(td), dry_run=True)
            ni_payload = _json.dumps(
                {
                    "type": "nodeinfo",
                    "from": 0x12345678,
                    "payload": {"shortname": "TLV2", "longname": "Tel Aviv JSON"},
                }
            ).encode("utf-8")
            svc._on_mqtt_message("msh/US/IL972/2/json/OpenComm/!12345678", ni_payload)
            self.assertEqual(svc.node_cache.label_for(0x12345678), "Tel Aviv JSON (TLV2)")
            txt_payload = _json.dumps(
                {"type": "text", "from": 0x12345678, "payload": {"text": "Duplicate JSON text"}}
            ).encode("utf-8")
            svc._on_mqtt_message("msh/US/IL972/2/json/OpenComm/!12345678", txt_payload)
            svc.process_mesh_to_rrc_once()
            self.assertEqual(svc.messages_forwarded, 0)

    def test_timestamp_queue_orders_by_timestamp_and_bounds(self) -> None:
        q = br.TimestampMessageQueue(max_size=3)
        q.put(3000, "third")
        q.put(1000, "first")
        q.put(2000, "second")
        self.assertEqual(q.size(), 3)
        # Adding 4th drops oldest timestamp (1000)
        q.put(4000, "fourth")
        self.assertEqual(q.size(), 3)
        self.assertEqual(q.dropped_overflow, 1)
        out = [q.get_nowait()[1] for _ in range(3)]
        self.assertEqual(out, ["second", "third", "fourth"])

    def test_sanitize_for_meshtastic_hebrew_vs_ascii_only(self) -> None:
        raw = "Hello 👋 שלום עולם! ❤️ 🇮🇱 👨‍💻\nשורה 2 \x07  🚀"
        unicode_clean = br.sanitize_for_meshtastic(raw, ascii_only=False)
        self.assertEqual(unicode_clean, "Hello 👋 שלום עולם! ❤️ 🇮🇱 👨‍💻 שורה 2 🚀")
        self.assertNotIn("\x07", unicode_clean)
        ascii_clean = br.sanitize_for_meshtastic(raw, ascii_only=True)
        self.assertEqual(ascii_clean, "Hello ! 2")

    def test_compound_emoji_and_unicode_accepted_mesh_to_rrc(self) -> None:
        msg = "שלום ❤️ 🇮🇱 👨‍💻 café"
        with tempfile.TemporaryDirectory() as td:
            cfg = {
                "mqtt": {
                    "host": "127.0.0.1",
                    "port": 1883,
                    "topics": ["msh/US/IL972/#"],
                    "forward_channels": ["OpenComm"],
                    "channel_label": "OpenComm",
                    "psks_b64": ["AA=="],
                    "broadcast_only": True,
                },
                "rrc": {"room": "meshtastic-opencomm", "nick": "OpenComm-Bridge"},
                "bridge": {"mesh_to_rrc_part_bytes": 300, "max_msg_body_bytes": 340},
            }
            svc = br.BridgeService(cfg, data_dir=Path(td), dry_run=True)
            data_pb = br.encode_meshtastic_data(br.PORTNUM_TEXT_MESSAGE_APP, msg.encode("utf-8"))
            env_pb = br.encode_service_envelope(
                from_node=0xAABB1122,
                to_node=br.BROADCAST_NODE_NUM,
                channel_hash=24,
                channel_id="OpenComm",
                gateway_id="!aabb1122",
                packet_id=445566,
                data_bytes=data_pb,
                psk=None,
            )
            with patch("builtins.print") as mock_print:
                svc._on_mqtt_message("msh/US/IL972/2/e/OpenComm/!aabb1122", env_pb)
                svc.process_mesh_to_rrc_once()
            self.assertEqual(svc.messages_forwarded, 1)
            printed = mock_print.call_args[0][0]
            self.assertIn("❤️", printed)
            self.assertIn("🇮🇱", printed)
            self.assertIn("👨‍💻", printed)
            self.assertIn("café", printed)

    def test_split_utf8_parts_200_and_300_bytes_hebrew(self) -> None:
        long_he = "בדיקת הודעה ארוכה מאוד בעברית לבדיקת פיצול תקין לפי בתים " * 8
        parts_200 = br.split_utf8_parts("Avi (495a33)", long_he, max_bytes=200, max_parts=5, sep="\n")
        self.assertGreater(len(parts_200), 1)
        self.assertLessEqual(len(parts_200), 5)
        for p in parts_200:
            self.assertLessEqual(len(p.encode("utf-8")), 200)
            self.assertEqual(p.encode("utf-8").decode("utf-8"), p)

        parts_300 = br.split_utf8_parts("[OpenComm | 2NET]", long_he, max_bytes=300, max_parts=10, sep=" ")
        self.assertGreater(len(parts_300), 1)
        for p in parts_300:
            self.assertLessEqual(len(p.encode("utf-8")), 300)
            self.assertEqual(p.encode("utf-8").decode("utf-8"), p)

    def test_encode_decode_service_envelope_roundtrip(self) -> None:
        for psk in (None, br.expand_psk(OPENCOMM_IL_PSK_B64)):
            data_pb = br.encode_meshtastic_data(br.PORTNUM_TEXT_MESSAGE_APP, "שלום OpenComm".encode("utf-8"), ok_to_mqtt=True)
            wire = br.encode_service_envelope(
                from_node=0x524E5301,
                to_node=br.BROADCAST_NODE_NUM,
                channel_hash=24,
                channel_id="OpenComm",
                gateway_id="!524e5301",
                packet_id=987654,
                data_bytes=data_pb,
                psk=psk,
                hop_limit=3,
                via_mqtt=True,
            )
            env = br.decode_service_envelope(wire)
            self.assertEqual(env.channel_id, "OpenComm")
            self.assertEqual(env.gateway_id, "!524e5301")
            pkt = br.decode_mesh_packet(env.packet)
            self.assertEqual(pkt.from_node, 0x524E5301)
            self.assertEqual(pkt.to_node, br.BROADCAST_NODE_NUM)
            self.assertEqual(pkt.channel, 24)
            decoded = br.extract_meshtastic_data(pkt, [psk])
            self.assertIsNotNone(decoded)
            assert decoded is not None
            self.assertEqual(decoded.payload.decode("utf-8"), "שלום OpenComm")
            # Confirm bitfield=1 present when unencrypted
            if psk is None:
                fields = br.parse_protobuf_fields(pkt.encrypted)
                self.assertIn((9, 0, 1), fields)

    def test_bidirectional_rrc_to_mesh_queue_and_loop_prevention(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            cfg = {
                "mqtt": {
                    "host": "127.0.0.1",
                    "port": 1883,
                    "topics": ["msh/US/IL972/#"],
                    "forward_channels": ["OpenComm"],
                    "channel_label": "OpenComm",
                    "psks_b64": ["AA==", OPENCOMM_IL_PSK_B64, "AQ=="],
                    "broadcast_only": True,
                    "tx_enabled": True,
                    "tx_topic_prefix": "msh/US/IL972/2/e",
                    "tx_channel": "OpenComm",
                    "tx_channel_hash": 24,
                    "tx_psk_b64": "AA==",
                    "tx_hop_limit": 3,
                    "bridge_node_id": "!524e5301",
                },
                "rrc": {"room": "general", "nick": "OpenComm-Bridge"},
                "bridge": {
                    "bidirectional": True,
                    "queue_max_size": 50,
                    "mesh_to_rrc_part_bytes": 300,
                    "rrc_to_mesh_part_bytes": 200,
                    "meshtastic_tx_ascii_only": False,
                    "max_tx_parts": 5,
                    "tx_part_delay_s": 0.0,
                    "max_msg_body_bytes": 340,
                },
            }
            svc = br.BridgeService(cfg, data_dir=Path(td), dry_run=True)

            # Loop prevention checks: nick match, [OpenComm | prefix, slash command
            svc._on_rrc_message(1000, bytes.fromhex("11" * 16), "OpenComm-Bridge", "echo self nick")
            svc._on_rrc_message(1001, bytes.fromhex("22" * 16), "UserA", "[OpenComm | 2NET] echoed msg")
            svc._on_rrc_message(1002, bytes.fromhex("33" * 16), "UserB", "/who")
            self.assertEqual(svc.rrc_to_mesh_queue.size(), 0)

            # Echoed MQTT packet from bridge_node_num must also be dropped
            echo_data = br.encode_meshtastic_data(br.PORTNUM_TEXT_MESSAGE_APP, b"Echoed from bridge")
            echo_env = br.encode_service_envelope(
                from_node=0x524E5301,
                to_node=br.BROADCAST_NODE_NUM,
                channel_hash=24,
                channel_id="OpenComm",
                gateway_id="!524e5301",
                packet_id=12345,
                data_bytes=echo_data,
                psk=None,
            )
            svc._on_mqtt_message("msh/US/IL972/2/e/OpenComm/!524e5301", echo_env)
            self.assertEqual(svc.mesh_to_rrc_queue.size(), 0)

            # Real RRC message with Hebrew + emoji must be queued, sanitized, split <= 200B, and valid ServiceEnvelope
            long_msg = "שלום מרטיקולום 👋 " + ("זוהי הודעה לבדיקת פיצול דו כיווני בעברית " * 6)
            svc._on_rrc_message(2000, bytes.fromhex("a1b2c3d4e5f60718293a4b5c6d7e8f90"), "Alice", long_msg)
            self.assertEqual(svc.rrc_to_mesh_queue.size(), 1)
            envelopes = svc._build_rrc_to_mesh_envelopes(svc.rrc_to_mesh_queue.get_nowait()[1])
            self.assertGreater(len(envelopes), 1)
            for _pid, part_text, env_bytes in envelopes:
                self.assertIn("Alice (a1b2c3)", part_text)
                self.assertLessEqual(len(part_text.encode("utf-8")), 200)
                self.assertEqual(part_text.encode("utf-8").decode("utf-8"), part_text)
                parsed_env = br.decode_service_envelope(env_bytes)
                self.assertEqual(parsed_env.channel_id, "OpenComm")
                parsed_pkt = br.decode_mesh_packet(parsed_env.packet)
                self.assertEqual(parsed_pkt.channel, 24)
                self.assertEqual(parsed_pkt.from_node, 0x524E5301)
            self.assertIn("👋", envelopes[0][1])

    def test_utf8_safe_hebrew_truncation(self) -> None:
        long_he = "בדיקת הודעה ארוכה מאוד בעברית " * 20
        formatted = br.format_rrc_message("OpenComm", "TLV1", long_he, max_bytes=340)
        encoded = formatted.encode("utf-8")
        self.assertLessEqual(len(encoded), 340)
        self.assertTrue(formatted.endswith("…"))
        self.assertEqual(encoded.decode("utf-8"), formatted)

    @unittest.skipUnless(HAS_RRCD, "rrcd not installed in test environment")
    def test_rrc_envelope_validation(self) -> None:
        env = br.make_rrc_envelope(
            T_MSG,
            src=os.urandom(16),
            room="general",
            body="[OpenComm | TLV1] שלום",
            nick="OpenComm-Bridge",
        )
        wire = rrc_encode(env)
        decoded = rrc_decode(wire)
        validate_envelope(decoded)
        self.assertEqual(decoded[K_ROOM], "general")
        self.assertEqual(decoded[K_NICK], "OpenComm-Bridge")
        self.assertEqual(decoded[K_BODY], "[OpenComm | TLV1] שלום")


if __name__ == "__main__":
    unittest.main()
