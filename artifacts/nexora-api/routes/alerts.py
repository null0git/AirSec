from flask import Blueprint, jsonify
import data.store as store

alerts_bp = Blueprint("alerts", __name__)


@alerts_bp.route("/api/alerts", methods=["GET"])
def list_alerts():
    with store.lock():
        alts = list(store.alerts.values())
    return jsonify(alts)


@alerts_bp.route("/api/alerts/<alert_id>/dismiss", methods=["POST"])
def dismiss_alert(alert_id):
    with store.lock():
        alert = store.alerts.get(alert_id)
        if not alert:
            return jsonify({"error": "Alert not found"}), 404
        alert["dismissed"] = True
    return jsonify(alert)
