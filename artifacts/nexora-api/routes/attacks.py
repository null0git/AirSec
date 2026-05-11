from flask import Blueprint, request, jsonify, current_app
import modules.attacks as attacks_mod

attacks_bp = Blueprint("attacks", __name__)


@attacks_bp.route("/api/attacks", methods=["GET"])
def list_attacks():
    return jsonify(attacks_mod.get_all_attacks())


@attacks_bp.route("/api/attacks/active", methods=["GET"])
def get_active_attacks():
    return jsonify(attacks_mod.get_active_attacks())


@attacks_bp.route("/api/attacks/<attack_id>/launch", methods=["POST"])
def launch_attack(attack_id):
    body = request.get_json(force=True) or {}
    target_bssid = body.get("targetBssid")
    target_mac = body.get("targetMac")
    parameters = body.get("parameters", {})

    socketio = current_app.extensions.get("socketio")
    result = attacks_mod.launch_attack(attack_id, target_bssid, target_mac, parameters, socketio)
    if not result:
        return jsonify({"error": "Attack not found"}), 404
    return jsonify(result)


@attacks_bp.route("/api/attacks/<attack_id>/stop", methods=["POST"])
def stop_attack(attack_id):
    result = attacks_mod.stop_attack(attack_id)
    if not result:
        return jsonify({"error": "Attack not found or not running"}), 404
    return jsonify(result)
