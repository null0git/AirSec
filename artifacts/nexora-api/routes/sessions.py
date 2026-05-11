from flask import Blueprint, jsonify
import data.store as store

sessions_bp = Blueprint("sessions", __name__)


@sessions_bp.route("/api/sessions", methods=["GET"])
def list_sessions():
    return jsonify(list(store.sessions.values()))


@sessions_bp.route("/api/sessions/<session_id>", methods=["GET"])
def get_session(session_id):
    session = store.sessions.get(session_id)
    if not session:
        return jsonify({"error": "Session not found"}), 404
    return jsonify(session)
