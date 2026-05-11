from flask import Blueprint, request, jsonify
import data.store as store

packets_bp = Blueprint("packets", __name__)


@packets_bp.route("/api/packets", methods=["GET"])
def list_packets():
    ptype = request.args.get("type")
    limit = int(request.args.get("limit", 200))
    bssid = request.args.get("bssid")

    with store.lock():
        pkts = list(store.packets)

    if ptype:
        pkts = [p for p in pkts if p.get("type") == ptype]
    if bssid:
        pkts = [p for p in pkts if p.get("bssid") == bssid]

    return jsonify(pkts[:limit])


@packets_bp.route("/api/packets/stats", methods=["GET"])
def packet_stats():
    with store.lock():
        counts = dict(store.packet_counts)
        pps = store.packets_per_second

    return jsonify({
        "total": counts.get("total", 0),
        "beacon": counts.get("beacon", 0),
        "probe_req": counts.get("probe_req", 0),
        "probe_resp": counts.get("probe_resp", 0),
        "auth": counts.get("auth", 0),
        "assoc_req": counts.get("assoc_req", 0),
        "data": counts.get("data", 0),
        "management": counts.get("management", 0),
        "eapol": counts.get("eapol", 0),
        "deauth": counts.get("deauth", 0),
        "perSecond": round(pps, 2),
    })
