"""
Report generation module — creates structured wireless environment reports.
"""

import uuid
import datetime
import json
from data import store
from modules import security as sec_module


def _now_iso():
    return datetime.datetime.utcnow().isoformat() + "Z"


def generate_report(title: str, report_type: str, fmt: str) -> dict:
    report_id = str(uuid.uuid4())

    with store.lock():
        networks = list(store.networks.values())
        clients = list(store.clients.values())
        events = list(store.events[:50])

    if report_type == "summary":
        content = {
            "title": title,
            "generated_at": _now_iso(),
            "networks_discovered": len(networks),
            "clients_tracked": len(clients),
            "total_packets": store.packet_counts["total"],
            "open_networks": sum(1 for n in networks if n.get("encryption") == "OPEN"),
            "wpa3_networks": sum(1 for n in networks if n.get("encryption") in ("WPA3", "WPA2_WPA3")),
            "wps_enabled": sum(1 for n in networks if n.get("wpsEnabled")),
        }
    elif report_type == "rf_analysis":
        channel_usage: dict[int, int] = {}
        for n in networks:
            ch = n.get("channel", 0)
            channel_usage[ch] = channel_usage.get(ch, 0) + 1
        content = {
            "title": title,
            "generated_at": _now_iso(),
            "channel_distribution": channel_usage,
            "band_24ghz": sum(1 for n in networks if n.get("band") == "2.4GHz"),
            "band_5ghz": sum(1 for n in networks if n.get("band") == "5GHz"),
            "avg_rssi": int(sum(n.get("rssi", -70) for n in networks) / len(networks)) if networks else 0,
        }
    elif report_type == "device_inventory":
        content = {
            "title": title,
            "generated_at": _now_iso(),
            "devices": [{"mac": c["mac"], "vendor": c["vendor"], "status": c["status"], "associated_ssid": c.get("associatedSsid")} for c in clients],
        }
    elif report_type == "channel_utilization":
        channel_util: dict[int, dict] = {}
        for n in networks:
            ch = n.get("channel", 0)
            if ch not in channel_util:
                channel_util[ch] = {"network_count": 0, "utilization": 0}
            channel_util[ch]["network_count"] += 1
            channel_util[ch]["utilization"] = min(100, channel_util[ch]["network_count"] * 20)
        content = {
            "title": title,
            "generated_at": _now_iso(),
            "channels": channel_util,
        }
    elif report_type == "security_assessment":
        posture = sec_module.compute_posture()
        content = {
            "title": title,
            "generated_at": _now_iso(),
            "posture": posture,
        }
    else:
        content = {"title": title, "generated_at": _now_iso(), "type": report_type}

    report = {
        "id": report_id,
        "title": title,
        "type": report_type,
        "format": fmt,
        "createdAt": _now_iso(),
        "size": len(json.dumps(content)),
        "status": "ready",
        "downloadUrl": f"/api/reports/{report_id}/download",
        "_content": content,
    }
    store.reports[report_id] = report
    return report
