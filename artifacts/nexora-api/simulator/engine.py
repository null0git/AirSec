"""
Wireless simulator engine — generates realistic mock wireless data when
no real adapter is available. Runs in a background thread, feeding the
in-memory store and broadcasting SocketIO events.
"""

import threading
import time
import random
import uuid
import datetime

from data import store

_thread: threading.Thread | None = None
_running = False

VENDOR_MAP = {
    "00:1a:2b": "Cisco Systems",
    "b8:27:eb": "Raspberry Pi Foundation",
    "ac:de:48": "Apple Inc.",
    "dc:a4:ca": "Ubiquiti Networks",
    "00:50:56": "VMware Inc.",
    "74:d4:35": "Netgear",
    "10:02:b5": "TP-Link Technologies",
    "e8:94:f6": "ASUS",
    "c4:ad:34": "Belkin International",
    "80:2a:a8": "D-Link Corporation",
    "00:c0:ca": "ALFA Network Inc.",
    "9c:b6:d0": "Google LLC",
    "f4:f5:db": "Samsung Electronics",
}

SSID_POOL = [
    "HomeNetwork-5G", "Corp-WiFi", "Guest_Network", "ATT-2.4G-3AB1",
    "xfinitywifi", "DIRECT-Roku", "Starbucks_WiFi", "MyHome",
    "NetDuma", "NETGEAR_EXT", "HP-Print-A3", "AndroidAP",
    "iPhone_Hotspot", "TP-LINK_2E8A", "Linksys00234", "hidden",
    "FreePublicWiFi", "FBI_Surveillance_Van", "Pretty_Fly_For_A_WiFi",
    "WirelessNetwork", "Office_5GHz",
]

ENCRYPTION_POOL = ["WPA2", "WPA2", "WPA2", "WPA3", "WPA2_WPA3", "WPA", "OPEN", "WEP"]
BAND_POOL = ["2.4GHz", "2.4GHz", "5GHz", "5GHz", "5GHz"]

CLIENT_VENDOR_POOL = [
    "Apple Inc.", "Samsung Electronics", "Huawei Technologies",
    "Dell Technologies", "Lenovo Group", "ASUSTek Computer",
    "Intel Corporate", "Xiaomi Communications", "Microsoft Corporation",
]

ATTACK_CATEGORIES = [
    "Authentication & Association", "Rogue Access Point",
    "Management Frame Abuse", "Reconnaissance",
    "Traffic Interference", "Encryption Weakness",
    "Client Exploitation", "Man-in-the-Middle", "Captive Portal Abuse",
]

EVENT_TYPES = [
    ("ap_detected", "info", "New access point detected"),
    ("ap_lost", "warning", "Access point signal lost"),
    ("client_associated", "info", "Client device associated"),
    ("client_disassociated", "info", "Client device disassociated"),
    ("signal_drop", "warning", "Signal strength drop detected"),
    ("channel_change", "info", "Channel switch observed"),
    ("deauth_detected", "critical", "Deauthentication frame detected"),
    ("probe_burst", "warning", "High-rate probe burst from device"),
    ("encryption_weak", "critical", "Open or weak encryption network found"),
    ("wps_active", "warning", "WPS enabled network detected"),
    ("new_client", "info", "New device appeared in environment"),
    ("handshake_captured", "info", "EAPOL handshake sequence captured"),
]

PACKET_TYPES = [
    "beacon", "beacon", "beacon", "beacon",
    "probe_req", "probe_req", "probe_resp",
    "auth", "assoc_req", "assoc_resp",
    "data", "data", "data", "data", "data",
    "management", "eapol", "deauth", "disassoc",
]


def _rand_mac(prefix: str | None = None) -> str:
    if prefix:
        rest = [random.randint(0, 255) for _ in range(3)]
        return prefix + ":" + ":".join(f"{b:02x}" for b in rest)
    return ":".join(f"{random.randint(0, 255):02x}" for _ in range(6))


def _rand_vendor():
    prefix = random.choice(list(VENDOR_MAP.keys()))
    return VENDOR_MAP[prefix], prefix


def _now_iso():
    return datetime.datetime.utcnow().isoformat() + "Z"


def _seed_initial_data():
    """Seed realistic initial dataset before simulation starts."""
    # Seed 12 networks
    channels = [1, 1, 2, 3, 6, 6, 6, 9, 11, 11, 36, 40, 44, 149, 153]
    for i in range(12):
        vendor_name, prefix = _rand_vendor()
        bssid = _rand_mac(prefix)
        enc = random.choice(ENCRYPTION_POOL)
        channel = random.choice(channels)
        band = "5GHz" if channel > 14 else "2.4GHz"
        ssid = random.choice(SSID_POOL)
        is_hidden = ssid == "hidden"
        rssi = random.randint(-85, -30)
        wps = random.random() < 0.25

        sec_score = 100
        if enc == "OPEN":
            sec_score -= 80
        elif enc == "WEP":
            sec_score -= 60
        elif enc in ("WPA", "WPA2"):
            sec_score -= 20
        if wps:
            sec_score -= 15
        if is_hidden:
            sec_score -= 5
        sec_score = max(0, sec_score)

        network = {
            "bssid": bssid,
            "ssid": ssid if not is_hidden else "",
            "channel": channel,
            "frequency": 2412.0 + (channel - 1) * 5 if channel <= 14 else 5180.0 + (channel - 36) * 5,
            "rssi": rssi,
            "encryption": enc,
            "hidden": is_hidden,
            "vendor": vendor_name,
            "clientCount": 0,
            "firstSeen": _now_iso(),
            "lastSeen": _now_iso(),
            "beaconCount": random.randint(10, 500),
            "wpsEnabled": wps,
            "band": band,
            "securityScore": sec_score,
        }
        store.add_network(network)

    # Seed 8 clients
    bssids = list(store.networks.keys())
    for i in range(8):
        vendor_name, prefix = _rand_vendor()
        mac = _rand_mac(prefix)
        assoc_bssid = random.choice(bssids) if bssids and random.random() > 0.2 else None
        assoc_ssid = store.networks[assoc_bssid]["ssid"] if assoc_bssid else None
        status = "associated" if assoc_bssid else random.choice(["probing", "idle", "unknown"])

        client = {
            "mac": mac,
            "vendor": vendor_name,
            "associatedBssid": assoc_bssid,
            "associatedSsid": assoc_ssid,
            "rssi": random.randint(-80, -35),
            "firstSeen": _now_iso(),
            "lastSeen": _now_iso(),
            "probeRequests": random.sample(SSID_POOL, random.randint(0, 4)),
            "packetCount": random.randint(0, 2000),
            "dataRate": round(random.uniform(1.0, 150.0), 1),
            "status": status,
        }
        store.update_client(client)

    # Update client counts on networks
    for client in store.clients.values():
        bssid = client.get("associatedBssid")
        if bssid and bssid in store.networks:
            store.networks[bssid]["clientCount"] += 1

    # Seed 20 events
    for _ in range(20):
        etype, severity, msg = random.choice(EVENT_TYPES)
        event = {
            "id": str(uuid.uuid4()),
            "type": etype,
            "severity": severity,
            "message": msg,
            "details": {},
            "bssid": random.choice(bssids) if bssids else None,
            "mac": None,
            "timestamp": _now_iso(),
        }
        store.add_event(event)

    # Seed some alerts
    alert_templates = [
        ("open_network", "critical", "Open Network Detected", "An unencrypted WiFi network is broadcasting nearby. All traffic is visible."),
        ("wps_enabled", "high", "WPS Enabled Network", "WPS is active on this AP, making it susceptible to brute-force PIN attacks."),
        ("deauth_flood", "critical", "Deauthentication Flood Detected", "Excessive deauthentication frames detected — possible DoS attack."),
        ("weak_encryption", "high", "Weak Encryption (WEP)", "WEP encryption is in use. This can be cracked in minutes."),
    ]
    for tmpl in alert_templates[:3]:
        atype, severity, title, desc = tmpl
        alert = {
            "id": str(uuid.uuid4()),
            "type": atype,
            "severity": severity,
            "title": title,
            "description": desc,
            "bssid": random.choice(bssids) if bssids else None,
            "mac": None,
            "dismissed": False,
            "timestamp": _now_iso(),
        }
        store.add_alert(alert)


def _simulate_tick(socketio):
    """Single simulation tick — adds packets, occasional events, updates."""
    bssids = list(store.networks.keys())
    macs = list(store.clients.keys())

    # Add 3-12 packets per tick
    for _ in range(random.randint(3, 12)):
        ptype = random.choice(PACKET_TYPES)
        src = random.choice(macs) if macs else _rand_mac()
        dst = random.choice(bssids) if bssids else _rand_mac()
        bssid = random.choice(bssids) if bssids else _rand_mac()
        channel = random.choice([1, 6, 11, 36, 44])

        packet = {
            "id": str(uuid.uuid4()),
            "type": ptype,
            "subtype": ptype,
            "srcMac": src,
            "dstMac": dst,
            "bssid": bssid,
            "ssid": store.networks.get(bssid, {}).get("ssid") if ptype == "beacon" else None,
            "channel": channel,
            "rssi": random.randint(-90, -20),
            "size": random.randint(24, 1500),
            "timestamp": _now_iso(),
            "flags": random.sample(["retry", "protected", "order", "more_data"], k=random.randint(0, 2)),
            "encrypted": random.random() > 0.3,
        }
        store.add_packet(packet)

        # Broadcast via SocketIO
        socketio.emit("packet", packet)

    # 20% chance: emit a wireless event
    if random.random() < 0.20:
        etype, severity, msg = random.choice(EVENT_TYPES)
        event = {
            "id": str(uuid.uuid4()),
            "type": etype,
            "severity": severity,
            "message": msg,
            "details": {},
            "bssid": random.choice(bssids) if bssids else None,
            "mac": random.choice(macs) if macs else None,
            "timestamp": _now_iso(),
        }
        store.add_event(event)
        socketio.emit("event", event)

        if severity == "critical":
            alert = {
                "id": str(uuid.uuid4()),
                "type": etype,
                "severity": "critical",
                "title": msg,
                "description": f"Detected: {msg} — review immediately.",
                "bssid": event["bssid"],
                "mac": event["mac"],
                "dismissed": False,
                "timestamp": _now_iso(),
            }
            store.add_alert(alert)
            socketio.emit("alert", alert)

    # 10% chance: new AP appears
    if random.random() < 0.10:
        vendor_name, prefix = _rand_vendor()
        bssid = _rand_mac(prefix)
        enc = random.choice(ENCRYPTION_POOL)
        channel = random.choice([1, 6, 11, 36, 44, 149])
        band = "5GHz" if channel > 14 else "2.4GHz"
        ssid = random.choice(SSID_POOL)
        network = {
            "bssid": bssid,
            "ssid": ssid,
            "channel": channel,
            "frequency": 2412.0 + (channel - 1) * 5 if channel <= 14 else 5500.0,
            "rssi": random.randint(-80, -40),
            "encryption": enc,
            "hidden": False,
            "vendor": vendor_name,
            "clientCount": 0,
            "firstSeen": _now_iso(),
            "lastSeen": _now_iso(),
            "beaconCount": 1,
            "wpsEnabled": random.random() < 0.2,
            "band": band,
            "securityScore": 80 if enc in ("WPA2", "WPA3") else 20,
        }
        is_new = store.add_network(network)
        if is_new:
            socketio.emit("network_new", network)

    # Update existing network RSSI (signal drift)
    if bssids:
        bssid = random.choice(bssids)
        with store.lock():
            n = store.networks.get(bssid)
            if n:
                n["rssi"] = max(-100, min(-20, n["rssi"] + random.randint(-3, 3)))
                n["beaconCount"] += random.randint(1, 5)
                n["lastSeen"] = _now_iso()
        socketio.emit("network_update", store.networks.get(bssid, {}))

    # Update client activity
    if macs:
        mac = random.choice(macs)
        with store.lock():
            c = store.clients.get(mac)
            if c:
                c["rssi"] = max(-100, min(-20, c["rssi"] + random.randint(-5, 5)))
                c["packetCount"] += random.randint(0, 20)
                c["lastSeen"] = _now_iso()
        socketio.emit("client_update", store.clients.get(mac, {}))

    # Emit scan status
    socketio.emit("scan_status", store.get_scan_status())


def _run_loop(socketio):
    global _running
    while _running and store.scan_running:
        _simulate_tick(socketio)
        time.sleep(0.8)


def start(socketio):
    global _thread, _running
    if _running:
        return
    _seed_initial_data()
    _running = True
    _thread = threading.Thread(target=_run_loop, args=(socketio,), daemon=True)
    _thread.start()


def stop():
    global _running
    _running = False
