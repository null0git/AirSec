from flask import Blueprint, request, jsonify
import datetime
import data.store as store
import data.adapters as adapters_mod
import simulator.engine as engine

scan_bp = Blueprint("scan", __name__)


def _now_iso():
    return datetime.datetime.utcnow().isoformat() + "Z"


@scan_bp.route("/api/scan/start", methods=["POST"])
def start_scan():
    body = request.get_json(force=True) or {}
    adapter_id = body.get("adapterId", "wlan0")
    adapter = adapters_mod.get_adapter(adapter_id)
    if not adapter:
        return jsonify({"error": "Adapter not found"}), 404

    from flask import current_app
    socketio = current_app.extensions.get("socketio")

    store.scan_running = True
    store.scan_adapter_id = adapter_id
    store.scan_started_at = datetime.datetime.utcnow().timestamp()

    engine.start(socketio)

    return jsonify(store.get_scan_status())


@scan_bp.route("/api/scan/stop", methods=["POST"])
def stop_scan():
    store.scan_running = False
    engine.stop()
    return jsonify(store.get_scan_status())


@scan_bp.route("/api/scan/status", methods=["GET"])
def scan_status():
    return jsonify(store.get_scan_status())
