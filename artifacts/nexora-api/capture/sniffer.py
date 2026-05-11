"""
Real-time 802.11 packet capture engine using Scapy AsyncSniffer.
Requires: root/sudo privileges + monitor-mode capable WiFi adapter.
"""

import threading
import datetime
import uuid
from typing import Callable

try:
    from scapy.all import (
        AsyncSniffer, Dot11, Dot11Beacon, Dot11ProbeReq, Dot11ProbeResp,
        Dot11Auth, Dot11AssoReq, Dot11AssoResp, Dot11Deauth, Dot11Disas,
        Dot11Elt, RadioTap, EAPOL, conf as scapy_conf
    )
    scapy_conf.verb = 0
    SCAPY_AVAILABLE = True
except ImportError:
    SCAPY_AVAILABLE = False

import data.store as store
from capture import parser
from capture.oui import lookup as vendor_lookup


def _now_iso():
    return datetime.datetime.utcnow().isoformat() + "Z"


_sniffer: "AsyncSniffer | None" = None
_running = False
_socketio = None
_deauth_counter: dict[str, int] = {}
_deauth_window_start = datetime.datetime.utcnow()

_BROADCAST = "ff:ff:ff:ff:ff:ff"


def _handle_packet(pkt):
    """Called for every captured packet — parse and update state."""
    if not store.scan_running:
        return

    try:
        _dispatch_packet(pkt)
    except Exception:
        pass


def _dispatch_packet(pkt):
    global _deauth_window_start, _deauth_counter

    if not SCAPY_AVAILABLE or not pkt.haslayer(Dot11):
        return

    dot11 = pkt[Dot11]
    frame_type = dot11.type
    frame_subtype = dot11.subtype

    # ── Beacon (Management / subtype 8) ───────────────────────────────────────
    if pkt.haslayer(Dot11Beacon):
        network = parser.parse_beacon(pkt)
        if network:
            bssid = network["bssid"]
            with store.lock():
                existing = store.networks.get(bssid)
                if existing:
                    existing["rssi"] = network["rssi"]
                    existing["beaconCount"] += 1
                    existing["lastSeen"] = _now_iso()
                    # Update channel if we got a clearer read
                    if network["channel"] > 0:
                        existing["channel"] = network["channel"]
                    record = parser.to_packet_record(pkt, "beacon", "beacon")
                    store.add_packet(record)
                else:
                    store.add_network(network)
                    record = parser.to_packet_record(pkt, "beacon", "beacon")
                    store.add_packet(record)
                    ev = {
                        "id": str(uuid.uuid4()),
                        "type": "ap_detected",
                        "severity": "info",
                        "message": f"New AP detected: {network['ssid'] or '<hidden>'} ({bssid})",
                        "details": {"ssid": network["ssid"], "encryption": network["encryption"]},
                        "bssid": bssid,
                        "mac": None,
                        "timestamp": _now_iso(),
                    }
                    store.add_event(ev)
                    if _socketio:
                        _socketio.emit("network_new", network)
                        _socketio.emit("event", ev)

                    # Alert on open/weak networks
                    if network["encryption"] == "OPEN":
                        _raise_alert(
                            "open_network", "critical",
                            f"Open Network: {network['ssid'] or bssid}",
                            "This network transmits all data in cleartext. Any passive observer can read all traffic.",
                            bssid=bssid
                        )
                    elif network["encryption"] == "WEP":
                        _raise_alert(
                            "weak_encryption", "critical",
                            f"WEP Encryption Detected: {network['ssid'] or bssid}",
                            "WEP can be cracked in minutes. Immediate upgrade required.",
                            bssid=bssid
                        )
                    if network["wpsEnabled"]:
                        _raise_alert(
                            "wps_enabled", "high",
                            f"WPS Enabled: {network['ssid'] or bssid}",
                            "WPS PIN is vulnerable to brute-force (Pixie Dust, Reaver).",
                            bssid=bssid
                        )

            if _socketio:
                _socketio.emit("packet", record)

    # ── Probe Request (Management / subtype 4) ────────────────────────────────
    elif pkt.haslayer(Dot11ProbeReq):
        probe = parser.parse_probe_req(pkt)
        if probe:
            mac = probe["mac"]
            ssid = probe["probedSsid"]
            with store.lock():
                if mac not in store.clients:
                    client = {
                        "mac": mac,
                        "vendor": vendor_lookup(mac),
                        "associatedBssid": None,
                        "associatedSsid": None,
                        "rssi": probe["rssi"],
                        "firstSeen": _now_iso(),
                        "lastSeen": _now_iso(),
                        "probeRequests": [ssid] if ssid else [],
                        "packetCount": 1,
                        "dataRate": 0.0,
                        "status": "probing",
                    }
                    store.update_client(client)
                    ev = {
                        "id": str(uuid.uuid4()),
                        "type": "new_client",
                        "severity": "info",
                        "message": f"New device probing: {vendor_lookup(mac)} ({mac})",
                        "details": {"vendor": vendor_lookup(mac)},
                        "bssid": None,
                        "mac": mac,
                        "timestamp": _now_iso(),
                    }
                    store.add_event(ev)
                    if _socketio:
                        _socketio.emit("client_update", client)
                        _socketio.emit("event", ev)
                else:
                    c = store.clients[mac]
                    c["lastSeen"] = _now_iso()
                    c["rssi"] = probe["rssi"]
                    c["packetCount"] = c.get("packetCount", 0) + 1
                    if ssid and ssid not in c.get("probeRequests", []):
                        c.setdefault("probeRequests", []).append(ssid)
                    if _socketio:
                        _socketio.emit("client_update", c)

        record = parser.to_packet_record(pkt, "probe_req", "probe_req")
        store.add_packet(record)
        if _socketio:
            _socketio.emit("packet", record)

    # ── Probe Response (Management / subtype 5) ───────────────────────────────
    elif pkt.haslayer(Dot11ProbeResp):
        record = parser.to_packet_record(pkt, "probe_resp", "probe_resp")
        store.add_packet(record)
        if _socketio:
            _socketio.emit("packet", record)

    # ── Authentication (Management / subtype 11) ──────────────────────────────
    elif pkt.haslayer(Dot11Auth):
        record = parser.to_packet_record(pkt, "auth", "auth")
        store.add_packet(record)
        if _socketio:
            _socketio.emit("packet", record)

    # ── Association Request (Management / subtype 0) ──────────────────────────
    elif pkt.haslayer(Dot11AssoReq):
        dot11 = pkt[Dot11]
        client_mac = (dot11.addr2 or "").lower()
        bssid = (dot11.addr1 or "").lower()
        rssi = parser._get_rssi(pkt)

        if client_mac and client_mac != _BROADCAST:
            with store.lock():
                assoc_ssid = store.networks.get(bssid, {}).get("ssid", "")
                if client_mac not in store.clients:
                    client = {
                        "mac": client_mac,
                        "vendor": vendor_lookup(client_mac),
                        "associatedBssid": bssid,
                        "associatedSsid": assoc_ssid,
                        "rssi": rssi,
                        "firstSeen": _now_iso(),
                        "lastSeen": _now_iso(),
                        "probeRequests": [],
                        "packetCount": 1,
                        "dataRate": 0.0,
                        "status": "associated",
                    }
                    store.update_client(client)
                    if bssid in store.networks:
                        store.networks[bssid]["clientCount"] = sum(
                            1 for c in store.clients.values() if c.get("associatedBssid") == bssid
                        )
                    if _socketio:
                        _socketio.emit("client_update", client)
                else:
                    c = store.clients[client_mac]
                    c["associatedBssid"] = bssid
                    c["associatedSsid"] = assoc_ssid
                    c["status"] = "associated"
                    c["lastSeen"] = _now_iso()
                    if bssid in store.networks:
                        store.networks[bssid]["clientCount"] = sum(
                            1 for c2 in store.clients.values() if c2.get("associatedBssid") == bssid
                        )
                    if _socketio:
                        _socketio.emit("client_update", c)

        record = parser.to_packet_record(pkt, "assoc_req", "assoc_req")
        store.add_packet(record)
        if _socketio:
            _socketio.emit("packet", record)

    # ── Deauthentication (Management / subtype 12) ────────────────────────────
    elif pkt.haslayer(Dot11Deauth):
        deauth = parser.parse_deauth(pkt)
        if deauth:
            src = deauth["src"]
            bssid = deauth["bssid"]
            now = datetime.datetime.utcnow()
            # Track deauth flood detection per source
            _deauth_counter[src] = _deauth_counter.get(src, 0) + 1
            elapsed = (now - _deauth_window_start).total_seconds()
            if elapsed > 5.0:
                _deauth_counter.clear()
                _deauth_window_start = now
            if _deauth_counter.get(src, 0) >= 5:
                _raise_alert(
                    "deauth_flood", "critical",
                    "Deauthentication Flood Detected",
                    f"Source {src} sent {_deauth_counter[src]} deauth frames in {elapsed:.1f}s. Possible DoS or attack tool active.",
                    bssid=bssid, mac=src
                )
                ev = {
                    "id": str(uuid.uuid4()),
                    "type": "deauth_detected",
                    "severity": "critical",
                    "message": f"Deauth flood from {src} targeting {bssid or 'broadcast'}",
                    "details": {"count": _deauth_counter[src], "reason": deauth["reason"]},
                    "bssid": bssid or None,
                    "mac": src,
                    "timestamp": _now_iso(),
                }
                store.add_event(ev)
                if _socketio:
                    _socketio.emit("event", ev)

        record = parser.to_packet_record(pkt, "deauth", "deauth")
        store.add_packet(record)
        if _socketio:
            _socketio.emit("packet", record)

    # ── Disassociation (Management / subtype 10) ──────────────────────────────
    elif frame_type == 0 and frame_subtype == 10:
        record = parser.to_packet_record(pkt, "disassoc", "disassoc")
        store.add_packet(record)
        if _socketio:
            _socketio.emit("packet", record)

    # ── EAPOL (WPA handshake frames) ──────────────────────────────────────────
    elif pkt.haslayer(EAPOL):
        record = parser.to_packet_record(pkt, "eapol", "eapol")
        store.add_packet(record)
        ev = {
            "id": str(uuid.uuid4()),
            "type": "handshake_captured",
            "severity": "info",
            "message": "EAPOL handshake frame captured",
            "details": {},
            "bssid": record["bssid"],
            "mac": record["srcMac"],
            "timestamp": _now_iso(),
        }
        store.add_event(ev)
        if _socketio:
            _socketio.emit("packet", record)
            _socketio.emit("event", ev)

    # ── Generic Data frames ────────────────────────────────────────────────────
    elif frame_type == 2:
        data_info = parser.parse_data_frame(pkt)
        if data_info:
            src_mac = data_info["srcMac"]
            bssid = data_info["bssid"]
            if src_mac and src_mac != _BROADCAST and bssid:
                with store.lock():
                    if src_mac in store.clients:
                        c = store.clients[src_mac]
                        c["packetCount"] = c.get("packetCount", 0) + 1
                        c["lastSeen"] = _now_iso()
                        c["rssi"] = data_info["rssi"]
                        if not c.get("associatedBssid") and bssid != _BROADCAST:
                            c["associatedBssid"] = bssid
                            c["associatedSsid"] = store.networks.get(bssid, {}).get("ssid", "")
                            c["status"] = "associated"

        record = parser.to_packet_record(pkt, "data", "data")
        store.add_packet(record)
        if _socketio:
            _socketio.emit("packet", record)

    # ── Other management frames ────────────────────────────────────────────────
    elif frame_type == 0:
        record = parser.to_packet_record(pkt, "management", "management")
        store.add_packet(record)
        if _socketio:
            _socketio.emit("packet", record)

    # ── Emit scan status update ────────────────────────────────────────────────
    if _socketio:
        _socketio.emit("scan_status", store.get_scan_status())


def _raise_alert(alert_type: str, severity: str, title: str, description: str,
                 bssid: str | None = None, mac: str | None = None):
    """Add an alert only if we haven't already raised the same type for this BSSID."""
    with store.lock():
        for existing in store.alerts.values():
            if existing["type"] == alert_type and existing["bssid"] == bssid and not existing["dismissed"]:
                return  # Already alerted for this

    alert = {
        "id": str(uuid.uuid4()),
        "type": alert_type,
        "severity": severity,
        "title": title,
        "description": description,
        "bssid": bssid,
        "mac": mac,
        "dismissed": False,
        "timestamp": _now_iso(),
    }
    store.add_alert(alert)
    if _socketio:
        _socketio.emit("alert", alert)


def start(interface: str, socketio) -> bool:
    """Start the real packet capture. Returns True if started successfully."""
    global _sniffer, _running, _socketio

    if not SCAPY_AVAILABLE:
        return False

    if _running:
        stop()

    _socketio = socketio
    _running = True

    try:
        _sniffer = AsyncSniffer(
            iface=interface,
            prn=_handle_packet,
            store=False,
            monitor=True,
        )
        _sniffer.start()
        return True
    except Exception as e:
        _running = False
        print(f"[Nexora] Capture failed on {interface}: {e}")
        return False


def stop():
    """Stop the packet capture."""
    global _sniffer, _running
    _running = False
    if _sniffer:
        try:
            _sniffer.stop()
        except Exception:
            pass
        _sniffer = None
