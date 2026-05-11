"""
Scan control routes — start/stop real packet capture on a wireless adapter.
No simulation data is used; all data comes from live 802.11 frames.
"""

from flask import Blueprint, request, jsonify, current_app
import datetime
import uuid
import data.store as store
import data.adapters as adapters_mod
import capture.sniffer as sniffer_mod
import capture.channel_hopper as hopper_mod

scan_bp = Blueprint("scan", __name__)

_active_session: dict | None = None


def _now_iso():
    return datetime.datetime.utcnow().isoformat() + "Z"


@scan_bp.route("/api/scan/start", methods=["POST"])
def start_scan():
    global _active_session
    body = request.get_json(force=True) or {}
    adapter_id = body.get("adapterId", "")

    if not adapter_id:
        adapters = adapters_mod.list_adapters()
        if not adapters:
            return jsonify({"error": "No wireless adapters detected. Plug in a monitor-mode capable USB adapter."}), 400
        adapter_id = adapters[0]["id"]

    adapter = adapters_mod.get_adapter(adapter_id)
    if not adapter:
        return jsonify({"error": f"Adapter '{adapter_id}' not found."}), 404

    socketio = current_app.extensions.get("socketio")

    # Clear previous scan data
    store.clear()

    # Update state
    store.scan_running = True
    store.scan_adapter_id = adapter_id
    store.scan_started_at = datetime.datetime.utcnow().timestamp()

    # Start real packet capture
    capture_ok = sniffer_mod.start(adapter_id, socketio)

    if capture_ok:
        store.capture_mode = "real"
        # Start channel hopping
        hopper_mod.start(adapter_id)
    else:
        store.capture_mode = "none"
        # Record a warning event
        ev = {
            "id": str(uuid.uuid4()),
            "type": "capture_warning",
            "severity": "warning",
            "message": f"Could not start packet capture on {adapter_id}. Check: monitor mode enabled, root privileges, and adapter compatibility.",
            "details": {},
            "bssid": None,
            "mac": None,
            "timestamp": _now_iso(),
        }
        store.add_event(ev)

    # Save session
    session_id = str(uuid.uuid4())
    session = {
        "id": session_id,
        "name": f"Scan {datetime.datetime.utcnow().strftime('%Y-%m-%d %H:%M')}",
        "adapterId": adapter_id,
        "startedAt": _now_iso(),
        "stoppedAt": None,
        "duration": 0,
        "packetCount": 0,
        "networkCount": 0,
        "clientCount": 0,
        "status": "active",
    }
    store.sessions[session_id] = session
    _active_session = session

    return jsonify(store.get_scan_status())


@scan_bp.route("/api/scan/stop", methods=["POST"])
def stop_scan():
    global _active_session
    store.scan_running = False

    # Stop capture and hopper
    sniffer_mod.stop()
    hopper_mod.stop()
    store.capture_mode = "none"

    # Close session
    if _active_session:
        _active_session["stoppedAt"] = _now_iso()
        if store.scan_started_at:
            import time
            _active_session["duration"] = int(time.time() - store.scan_started_at)
        _active_session["packetCount"] = store.packet_counts.get("total", 0)
        _active_session["networkCount"] = len(store.networks)
        _active_session["clientCount"] = len(store.clients)
        _active_session["status"] = "completed"

    return jsonify(store.get_scan_status())


@scan_bp.route("/api/scan/status", methods=["GET"])
def scan_status():
    return jsonify(store.get_scan_status())
