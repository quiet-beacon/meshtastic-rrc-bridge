# Meshtastic ↔ Reticulum RRC Bridge

A lightweight, **bidirectional Producer-Consumer bridge** connecting **Meshtastic (MQTT)** channels and **Reticulum Relay Chat (`rrcd` / RRC)** rooms — with **no chat history database**, **zero external MQTT/protobuf dependencies**, full **UTF-8 / Unicode** support (Hebrew, English, emojis, ZWJ sequences, BiDi marks), and optional **fail-closed Tor SOCKS5** transport.

## Architecture

```text
  Meshtastic MQTT (2/e/)                       Reticulum RRC Hub (rrcd)
  ======================                       ========================
            |                                             ^
            | (Producer 1: decode / decrypt / dedup)      | (Consumer 1: <=300B UTF-8 parts)
            v                                             |
      [ mesh_to_rrc_queue ] (bounded heapq, sorted by timestamp)

            ^                                             |
            | (Consumer 2: <=200B UTF-8 parts, paced)     | (Producer 2: filter echoes / cmds)
            |                                             v
      [ rrc_to_mesh_queue ] (bounded heapq, sorted by timestamp)
```

- **No database of chats:** strictly bounded in-memory priority queues sorted by `(timestamp_ms, seq)`. Only a tiny passive `nodes.json` file caches `node_num -> long_name / short_name` learned directly from live `NODEINFO` (port 4), `MapReport` (port 73), and `/json/` `nodeinfo` packets on the MQTT stream — **no third-party lookup APIs**.
- **Pure Python stdlib MQTT 3.1.1 + Protobuf wire codec:** requires only `rns`, `cbor2`, and `cryptography`.
- **Handles retained `PUBLISH` packets arriving before `SUBACK`** cleanly without reconnect loops.
- **Full UTF-8 / Unicode both ways** (with an optional `"meshtastic_tx_ascii_only": true` flag for ASCII-only LoRa OLED screens).
- **4-layer loop prevention:**
  - RRC side ignores own `identity.hash`, own `nick`, messages starting with `[<channel_label> |`, and slash commands (`/`).
  - MQTT side ignores own `bridge_node_id` (`from_node` and `gateway_id`) and pre-registers `(bridge_node_num, packet_id)` in the deduplicator before publishing.
- **Rate limiting & LoRa pacing:** configurable `rrc_to_mesh_rate_limit_per_minute`, `tx_part_delay_s`, and `max_tx_parts` so bursts never flood LoRa airtime or trip hub limits.
- **Optional fail-closed Tor SOCKS5 (`ATYP=0x03`):** set `"use_socks5": true` to route all MQTT traffic exclusively through a local Tor SOCKS5 proxy (e.g., `127.0.0.1:9050`) with zero direct fallback or local DNS leaks.

## Requirements

- Python 3.10+
- An active Reticulum instance (local `rnsd`, NomadNet, MeshChatX, or standalone config directory)
- Access to an RRC hub (`rrc.hub` destination hash)
- Access to a Meshtastic MQTT broker (public `mqtt.meshtastic.org:1883` or your own broker)

## Quick Start

### Linux / Raspberry Pi / macOS

```bash
git clone https://github.com/quiet-beacon/meshtastic-rrc-bridge.git
cd meshtastic-rrc-bridge
# Or download the release ZIP directly (no git needed):
# curl -LO https://github.com/quiet-beacon/meshtastic-rrc-bridge/archive/refs/tags/v1.0.0.zip
# unzip v1.0.0.zip && cd meshtastic-rrc-bridge-1.0.0
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt

cp config.example.json config.json
# Edit config.json and set rrc.hub_dest_hash, mqtt.topics, channel, and PSKs

python3 meshtastic_rrc_bridge.py --config config.json --foreground
```

### Windows (PowerShell)

```powershell
git clone https://github.com/quiet-beacon/meshtastic-rrc-bridge.git
cd meshtastic-rrc-bridge
# Or download the release ZIP directly (no git needed):
# Invoke-WebRequest -Uri "https://github.com/quiet-beacon/meshtastic-rrc-bridge/archive/refs/tags/v1.0.0.zip" -OutFile "meshtastic-rrc-bridge.zip"
# Expand-Archive -Path "meshtastic-rrc-bridge.zip" -DestinationPath "." -Force
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements.txt

Copy-Item config.example.json config.json
# Edit config.json and set rrc.hub_dest_hash, mqtt.topics, channel, and PSKs

.\.venv\Scripts\python.exe meshtastic_rrc_bridge.py --config config.json --foreground
```

### Dry-Run Mode (no network TX)

```bash
python3 meshtastic_rrc_bridge.py --config config.json --foreground --dry-run
```

### Optional `systemd` Service (Linux / Raspberry Pi)

Copy `examples/meshtastic-rrc-bridge.service` to `/etc/systemd/system/`, adjust paths if needed, and run:

```bash
sudo systemctl daemon-reload
sudo systemctl enable --now meshtastic-rrc-bridge
sudo journalctl -u meshtastic-rrc-bridge -f
```

## Example: RNS-IL OpenComm Israel

A ready-to-use community template is included at [`examples/config.israel-opencomm.json`](examples/config.israel-opencomm.json):
- Connects to the public `RNS-IL` RRC hub (`12722c66709be4fc4b983375627de1f9`), room `meshtastic-opencomm`.
- Learns sender names across `msh/US/IL972/#` while forwarding text exclusively for `OpenComm` (`channel_hash: 24`, unencrypted `AA==`).
- Set `"use_socks5": true` if you run Tor locally on `127.0.0.1:9050`.
- Pick a unique `"bridge_node_id"` (e.g., `!524e53xx`) if running multiple bridges on the same channel to avoid collisions!

## Key Configuration Options

| Section | Key | Description |
|---|---|---|
| `mqtt` | `topics` | MQTT topic filters to subscribe to (e.g., `["msh/US/2/e/LongFast/#"]` or `["msh/US/IL972/#"]`). |
| `mqtt` | `forward_channels` | Channel IDs whose text messages are forwarded to RRC (other topics are used strictly for `NODEINFO`/`MapReport` name learning). |
| `mqtt` | `psks_b64` | Ordered list of Base64 PSKs to try when reading field 5 (`"AA=="` = unencrypted plaintext, `"AQ=="` = default Meshtastic key, or 16/32-byte AES key). |
| `mqtt` | `use_socks5` | When `true`, connects exclusively via RFC 1928 SOCKS5 (`socks5_host:socks5_port`, `ATYP=0x03`, fail-closed). |
| `mqtt` | `tx_enabled` | Enables publishing RRC messages back to MQTT (`tx_topic_prefix/tx_channel/bridge_node_id`). |
| `mqtt` | `tx_channel_hash` | 8-bit Meshtastic channel hash (`xorHash(name) ^ xorHash(psk)`). e.g., `8` for default `LongFast`, `24` for unencrypted `OpenComm`. |
| `mqtt` | `tx_psk_b64` | `"AA=="` for unencrypted channels, `"AQ=="` for default AES-128, or Base64 AES-128/256 key. |
| `mqtt` | `bridge_node_id` | Virtual `!xxxxxxxx` node ID used by the bridge when publishing to MQTT. |
| `rrc` | `hub_dest_hash` | **Required.** 32-hex destination hash of the target `rrc.hub`. |
| `rrc` | `room` | RRC room name to join and bridge (e.g., `meshtastic` or `meshtastic-opencomm`). |
| `rrc` | `rns_config_dir` | Optional path to Reticulum config dir (auto-detects `~/.reticulum` on Linux/macOS or NomadNet-Windows on Windows). |
| `bridge` | `bidirectional` | `true` for RRC ↔ Meshtastic, `false` for receive-only Meshtastic → RRC. |
| `bridge` | `mesh_to_rrc_part_bytes` | Max UTF-8 byte length per message part sent to RRC (default `300`, capped by hub limit). |
| `bridge` | `rrc_to_mesh_part_bytes` | Max UTF-8 byte length per message part sent to Meshtastic (default `200`). |
| `bridge` | `meshtastic_tx_ascii_only` | `false` (default) allows full UTF-8/Unicode (Hebrew, emojis, etc.); `true` strips all non-ASCII characters. |
| `bridge` | `max_tx_parts` | Maximum parts per split RRC → Meshtastic message (default `5`). |
| `bridge` | `tx_part_delay_s` | Delay in seconds between multi-part MQTT transmissions (default `2.0`). |

## Running Unit Tests

```bash
python3 -m unittest discover -s tests -v
```

## Security Notes

- **Never commit** `config.json`, `bridge_identity` (your private Reticulum identity key), `nodes.json`, `status.json`, or logs. They are already listed in `.gitignore`.
- Change `mqtt.bridge_node_id` to a unique hex ID if deploying another bridge on the same Meshtastic region/channel.
- Note that Meshtastic MQTT **Downlink** must be enabled on at least one nearby gateway node for RRC → Meshtastic messages to be transmitted back onto LoRa RF.

## License

MIT License — see [`LICENSE`](LICENSE).
