"""
Password cracking job management routes.
Supports PMKID, handshake capture, WEP IV cracking, and WPS attacks,
all orchestrated via modules/cracking.py.
"""

from flask import Blueprint, request, jsonify, current_app
import modules.cracking as cracking_mod

crack_bp = Blueprint("crack", __name__)


@crack_bp.route("/api/crack/jobs", methods=["GET"])
def list_jobs():
    return jsonify(cracking_mod.list_crack_jobs())


@crack_bp.route("/api/crack/jobs/<job_id>", methods=["GET"])
def get_job(job_id):
    job = cracking_mod.get_crack_job(job_id)
    if not job:
        return jsonify({"error": "Job not found"}), 404
    return jsonify(job)


@crack_bp.route("/api/crack/start", methods=["POST"])
def start_job():
    body = request.get_json(force=True) or {}
    bssid = body.get("bssid", "")
    ssid = body.get("ssid", "")
    method = body.get("method", "auto")
    channel = body.get("channel")
    wordlist = body.get("wordlist")

    if not bssid:
        return jsonify({"error": "bssid is required"}), 400

    if channel is not None:
        try:
            channel = int(channel)
        except (TypeError, ValueError):
            channel = None

    socketio = current_app.extensions.get("socketio")
    job = cracking_mod.start_crack_job(bssid, ssid, method, channel, wordlist, socketio)
    return jsonify(job)


@crack_bp.route("/api/crack/jobs/<job_id>/stop", methods=["POST"])
def stop_job(job_id):
    job = cracking_mod.stop_crack_job(job_id)
    if not job:
        return jsonify({"error": "Job not found"}), 404
    return jsonify(job)


@crack_bp.route("/api/crack/wordlists", methods=["GET"])
def list_wordlists():
    """Return discovered wordlist paths on this system."""
    import os
    found = []
    for wl in cracking_mod.DEFAULT_WORDLISTS:
        found.append({
            "path": wl,
            "exists": os.path.exists(wl),
            "sizeMb": round(os.path.getsize(wl) / 1048576, 1) if os.path.exists(wl) else 0,
        })
    return jsonify(found)


@crack_bp.route("/api/crack/tools", methods=["GET"])
def check_tools():
    """Check which cracking tools are available on this system."""
    tools = ["aircrack-ng", "hashcat", "hcxdumptool", "hcxpcapngtool", "reaver", "bully"]
    return jsonify({
        tool: cracking_mod._tool_exists(tool)
        for tool in tools
    })
