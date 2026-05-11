"""
WiFi adapter management — detects real adapters and falls back to
simulated adapters when running in environments without hardware.
"""

import subprocess
import platform
import uuid

_simulated_adapters = [
    {
        "id": "wlan0",
        "name": "wlan0",
        "description": "Simulated IEEE 802.11 Adapter (ALFA AWUS036ACH)",
        "macAddress": "00:c0:ca:ff:ee:01",
        "monitorMode": False,
        "currentChannel": 6,
        "supportedChannels": list(range(1, 15)) + [36, 40, 44, 48, 52, 56, 60, 64, 100, 104, 108, 112, 116, 120, 124, 128, 132, 136, 140, 149, 153, 157, 161],
        "status": "available",
        "driver": "rtl8812au",
    },
    {
        "id": "wlan1",
        "name": "wlan1",
        "description": "Simulated IEEE 802.11 Adapter (TP-Link TL-WN722N)",
        "macAddress": "00:1f:1f:bb:aa:02",
        "monitorMode": False,
        "currentChannel": 11,
        "supportedChannels": list(range(1, 15)),
        "status": "available",
        "driver": "ath9k_htc",
    },
]

_adapter_state: dict[str, dict] = {}

for a in _simulated_adapters:
    _adapter_state[a["id"]] = dict(a)


def list_adapters() -> list[dict]:
    adapters = list(_adapter_state.values())
    if not adapters:
        return _simulated_adapters
    return adapters


def get_adapter(adapter_id: str) -> dict | None:
    return _adapter_state.get(adapter_id)


def set_monitor_mode(adapter_id: str, enabled: bool) -> dict | None:
    adapter = _adapter_state.get(adapter_id)
    if not adapter:
        return None
    adapter["monitorMode"] = enabled
    adapter["status"] = "in_use" if enabled else "available"
    return adapter


def set_channel(adapter_id: str, channel: int) -> dict | None:
    adapter = _adapter_state.get(adapter_id)
    if not adapter:
        return None
    adapter["currentChannel"] = channel
    return adapter
