"""
Network discovery routes.
Includes per-network pentest launch endpoint.
"""

from flask import Blueprint, request, jsonify, current_app
import data.store as store
import modules.cracking as cracking_mod

networks_bp = Blueprint("networks", __name__)


@networks_bp.route("/api/networks", methods=["GET"])
def list_networks():
    with store.lock():
        nets = list(store.networks.values())
    return jsonify(nets)


@networks_bp.route("/api/networks/summary", methods=["GET"])
def networks_summary():
    with store.lock():
        nets = list(store.networks.values())

    total = len(nets)
    open_n = sum(1 for n in nets if n.get("encryption") == "OPEN")
    wpa2 = sum(1 for n in nets if n.get("encryption") == "WPA2")
    wpa3 = sum(1 for n in nets if n.get("encryption") in ("WPA3", "WPA2_WPA3"))
    hidden = sum(1 for n in nets if n.get("hidden"))
    wps = sum(1 for n in nets if n.get("wpsEnabled"))
    band24 = sum(1 for n in nets if n.get("band") == "2.4GHz")
    band5 = sum(1 for n in nets if n.get("band") == "5GHz")
    avg_rssi = int(sum(n.get("rssi", -70) for n in nets) / total) if total else 0
    risk = min(100, open_n * 30 + sum(1 for n in nets if n.get("encryption") in ("WEP", "WPA")) * 20 + wps * 15)

    return jsonify({
        "total": total,
        "open": open_n,
        "wpa2": wpa2,
        "wpa3": wpa3,
        "hidden": hidden,
        "wpsEnabled": wps,
        "band24": band24,
        "band5": band5,
        "avgRssi": avg_rssi,
        "riskScore": risk,
    })


@networks_bp.route("/api/networks/channel-utilization", methods=["GET"])
def channel_utilization():
    with store.lock():
        nets = list(store.networks.values())

    channel_map: dict[int, dict] = {}
    for n in nets:
        ch = n.get("channel", 0)
        band = n.get("band", "2.4GHz")
        if ch not in channel_map:
            channel_map[ch] = {"channel": ch, "networkCount": 0, "band": band}
        channel_map[ch]["networkCount"] += 1

    result = []
    for ch, info in sorted(channel_map.items()):
        info["utilization"] = min(100, info["networkCount"] * 25)
        result.append(info)

    return jsonify(result)


@networks_bp.route("/api/networks/<bssid>", methods=["GET"])
def get_network(bssid):
    with store.lock():
        net = store.networks.get(bssid.lower())
    if not net:
        return jsonify({"error": "Network not found"}), 404
    return jsonify(net)


@networks_bp.route("/api/networks/<bssid>/pentest", methods=["POST"])
def pentest_network(bssid):
    """
    Launch an automated pentest against a specific network.
    Selects the best attack method based on the network's encryption and WPS status.
    """
    body = request.get_json(force=True) or {}
    method = body.get("method", "auto")       # auto|pmkid|handshake|wep|wps
    channel = body.get("channel")              # None = use network's channel or hop
    wordlist = body.get("wordlist")

    with store.lock():
        net = store.networks.get(bssid.lower())

    if not net:
        return jsonify({"error": f"Network {bssid} not found in scan data. Make sure a scan is running."}), 404

    ssid = net.get("ssid", "")
    encryption = net.get("encryption", "WPA2")
    wps_enabled = net.get("wpsEnabled", False)

    # Auto-determine method if not specified
    if method == "auto":
        enc = encryption.upper()
        if enc == "WEP":
            method = "wep"
        elif wps_enabled:
            method = "wps"
        elif enc in ("WPA", "WPA2", "WPA2_WPA3"):
            method = "auto"  # will try PMKID first then handshake
        else:
            method = "handshake"

    # Use the network's channel if not explicitly specified
    if channel is None and net.get("channel"):
        channel = net["channel"]

    socketio = current_app.extensions.get("socketio")
    job = cracking_mod.start_crack_job(bssid.lower(), ssid, method, channel, wordlist, socketio)
    return jsonify(job)
