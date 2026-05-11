"""
Scan control routes — start/stop real packet capture on a wireless adapter.
Supports channel pinning (stop hopper) or continuous channel hopping.
"""

from flask import Blueprint, request, jsonify, current_app
import datetime
import time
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
    # Optional: pin to a specific channel (disables hopping)
    pin_channel = body.get("channel")
    if pin_channel is not None:
        try:
            pin_channel = int(pin_channel)
        except (TypeError, ValueError):
            pin_channel = None

    if not adapter_id:
        adapters = adapters_mod.list_adapters()
        if not adapters:
            return jsonify({
                "error": "No wireless adapters detected. Plug in a monitor-mode capable USB adapter."
            }), 400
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
    store.scan_started_at = time.time()
    store.scan_pin_channel = pin_channel

    # Start real packet capture
    capture_ok = sniffer_mod.start(adapter_id, socketio)

    if capture_ok:
        store.capture_mode = "real"
        if pin_channel:
            # Pin to a specific channel — stop any existing hopper
            hopper_mod.stop()
            from data.adapters import set_channel
            set_channel(adapter_id, pin_channel)
            ev = {
                "id": str(uuid.uuid4()),
                "type": "scan_started",
                "severity": "info",
                "message": f"Scan started on {adapter_id} — pinned to channel {pin_channel}",
                "details": {"channel": pin_channel},
                "bssid": None, "mac": None, "timestamp": _now_iso(),
            }
        else:
            # Continuous channel hopping
            hopper_mod.start(adapter_id)
            ev = {
                "id": str(uuid.uuid4()),
                "type": "scan_started",
                "severity": "info",
                "message": f"Scan started on {adapter_id} — channel hopping active",
                "details": {"channelHopping": True},
                "bssid": None, "mac": None, "timestamp": _now_iso(),
            }
        store.add_event(ev)
    else:
        store.capture_mode = "none"
        ev = {
            "id": str(uuid.uuid4()),
            "type": "capture_warning",
            "severity": "warning",
            "message": (
                f"Could not start packet capture on {adapter_id}. "
                "Check: monitor mode enabled, root privileges, adapter compatibility."
            ),
            "details": {},
            "bssid": None, "mac": None, "timestamp": _now_iso(),
        }
        store.add_event(ev)

    # Save session
    session_id = str(uuid.uuid4())
    session = {
        "id": session_id,
        "name": f"Scan {datetime.datetime.utcnow().strftime('%Y-%m-%d %H:%M')}",
        "adapterId": adapter_id,
        "channel": pin_channel,
        "channelHopping": pin_channel is None,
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
            _active_session["duration"] = int(time.time() - store.scan_started_at)
        _active_session["packetCount"] = store.packet_counts.get("total", 0)
        _active_session["networkCount"] = len(store.networks)
        _active_session["clientCount"] = len(store.clients)
        _active_session["status"] = "completed"

    return jsonify(store.get_scan_status())


@scan_bp.route("/api/scan/status", methods=["GET"])
def scan_status():
    return jsonify(store.get_scan_status())


@scan_bp.route("/api/scan/channel", methods=["POST"])
def set_scan_channel():
    """Pin the scan to a specific channel (or resume hopping if channel=null)."""
    body = request.get_json(force=True) or {}
    channel = body.get("channel")

    if not store.scan_running:
        return jsonify({"error": "No scan running"}), 400

    iface = store.scan_adapter_id
    if not iface:
        return jsonify({"error": "No adapter active"}), 400

    if channel is None:
        # Resume hopping
        hopper_mod.start(iface)
        store.scan_pin_channel = None
        return jsonify({"channelHopping": True, "channel": None})
    else:
        channel = int(channel)
        hopper_mod.stop()
        from data.adapters import set_channel
        set_channel(iface, channel)
        store.scan_pin_channel = channel
        return jsonify({"channelHopping": False, "channel": channel})
