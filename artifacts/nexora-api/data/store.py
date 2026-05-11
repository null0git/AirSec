"""
In-memory data store for Nexora. Holds live state for all discovered
wireless entities, events, alerts, packets, sessions, reports and attack state.
No pre-seeded data — all data comes from real captures.
"""

import threading
import time

_lock = threading.Lock()

# ── Scan state ────────────────────────────────────────────────────────────────
scan_running = False
scan_adapter_id: str | None = None
scan_started_at: float | None = None
scan_pin_channel: int | None = None
capture_mode: str = "none"  # "real" | "none"

# ── Core wireless data ────────────────────────────────────────────────────────
networks: dict[str, dict] = {}        # bssid → Network
clients: dict[str, dict] = {}         # mac   → Client
packets: list[dict] = []              # ordered list, newest first (capped)
events: list[dict] = []               # ordered list, newest first (capped)
alerts: dict[str, dict] = {}          # id → Alert

# ── Attack state ──────────────────────────────────────────────────────────────
active_attacks: dict[str, dict] = {}  # attackId → AttackResult

# ── Sessions / reports ────────────────────────────────────────────────────────
sessions: dict[str, dict] = {}
reports: dict[str, dict] = {}

# ── Counters ──────────────────────────────────────────────────────────────────
packet_counts: dict[str, int] = {
    "total": 0,
    "beacon": 0,
    "probe_req": 0,
    "probe_resp": 0,
    "auth": 0,
    "assoc_req": 0,
    "data": 0,
    "management": 0,
    "eapol": 0,
    "deauth": 0,
}
packets_per_second = 0.0
_last_pps_count = 0
_last_pps_time = time.time()

MAX_PACKETS = 5000
MAX_EVENTS = 2000


def lock():
    return _lock


def clear():
    """Reset all wireless data (called at scan start)."""
    global packets_per_second, _last_pps_count, _last_pps_time
    with _lock:
        networks.clear()
        clients.clear()
        packets.clear()
        events.clear()
        alerts.clear()
        active_attacks.clear()
        for k in packet_counts:
            packet_counts[k] = 0
        packets_per_second = 0.0
        _last_pps_count = 0
        _last_pps_time = time.time()


def add_network(network: dict) -> bool:
    with _lock:
        bssid = network["bssid"]
        is_new = bssid not in networks
        networks[bssid] = network
        return is_new


def update_client(client: dict) -> bool:
    with _lock:
        mac = client["mac"]
        is_new = mac not in clients
        clients[mac] = client
        return is_new


def add_packet(packet: dict):
    global _last_pps_count, _last_pps_time, packets_per_second
    with _lock:
        packets.insert(0, packet)
        if len(packets) > MAX_PACKETS:
            packets.pop()
        ptype = packet.get("type", "management")
        packet_counts["total"] += 1
        if ptype in packet_counts:
            packet_counts[ptype] += 1
        else:
            packet_counts["management"] += 1

        now = time.time()
        elapsed = now - _last_pps_time
        if elapsed >= 1.0:
            new_count = packet_counts["total"]
            packets_per_second = (new_count - _last_pps_count) / elapsed
            _last_pps_count = new_count
            _last_pps_time = now


def add_event(event: dict):
    with _lock:
        events.insert(0, event)
        if len(events) > MAX_EVENTS:
            events.pop()


def add_alert(alert: dict):
    with _lock:
        alerts[alert["id"]] = alert


def get_scan_status() -> dict:
    with _lock:
        elapsed = 0
        if scan_running and scan_started_at:
            elapsed = int(time.time() - scan_started_at)
        return {
            "running": scan_running,
            "adapterId": scan_adapter_id,
            "startedAt": scan_started_at,
            "channel": scan_pin_channel,
            "channelHopping": scan_pin_channel is None and scan_running,
            "networksFound": len(networks),
            "clientsFound": len(clients),
            "packetsCapture": packet_counts["total"],
            "packetsPerSecond": round(packets_per_second, 1),
            "elapsedSeconds": elapsed,
        }
