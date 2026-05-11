from flask import Blueprint, request, jsonify
import data.adapters as adapters_mod

adapters_bp = Blueprint("adapters", __name__)


@adapters_bp.route("/api/adapters", methods=["GET"])
def list_adapters():
    return jsonify(adapters_mod.list_adapters())


@adapters_bp.route("/api/adapters/<adapter_id>/monitor", methods=["POST"])
def set_monitor_mode(adapter_id):
    body = request.get_json(force=True) or {}
    enabled = body.get("enabled", False)
    adapter = adapters_mod.set_monitor_mode(adapter_id, enabled)
    if not adapter:
        return jsonify({"error": "Adapter not found"}), 404
    return jsonify(adapter)


@adapters_bp.route("/api/adapters/<adapter_id>/channel", methods=["POST"])
def set_channel(adapter_id):
    body = request.get_json(force=True) or {}
    channel = body.get("channel", 6)
    adapter = adapters_mod.set_channel(adapter_id, int(channel))
    if not adapter:
        return jsonify({"error": "Adapter not found"}), 404
    return jsonify(adapter)
