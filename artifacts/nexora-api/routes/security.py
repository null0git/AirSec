from flask import Blueprint, jsonify
import modules.security as security_mod

security_bp = Blueprint("security", __name__)


@security_bp.route("/api/security/posture", methods=["GET"])
def get_posture():
    return jsonify(security_mod.compute_posture())
