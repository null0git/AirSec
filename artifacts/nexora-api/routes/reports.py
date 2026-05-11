from flask import Blueprint, request, jsonify
import data.store as store
import modules.reports as reports_mod

reports_bp = Blueprint("reports", __name__)


@reports_bp.route("/api/reports", methods=["GET"])
def list_reports():
    rpts = [{k: v for k, v in r.items() if k != "_content"} for r in store.reports.values()]
    return jsonify(rpts)


@reports_bp.route("/api/reports", methods=["POST"])
def generate_report():
    body = request.get_json(force=True) or {}
    title = body.get("title", "Untitled Report")
    report_type = body.get("type", "summary")
    fmt = body.get("format", "json")
    report = reports_mod.generate_report(title, report_type, fmt)
    return jsonify({k: v for k, v in report.items() if k != "_content"}), 201


@reports_bp.route("/api/reports/<report_id>", methods=["GET"])
def get_report(report_id):
    report = store.reports.get(report_id)
    if not report:
        return jsonify({"error": "Report not found"}), 404
    return jsonify({k: v for k, v in report.items() if k != "_content"})


@reports_bp.route("/api/reports/<report_id>/download", methods=["GET"])
def download_report(report_id):
    import json
    report = store.reports.get(report_id)
    if not report:
        return jsonify({"error": "Report not found"}), 404
    return jsonify(report.get("_content", {}))
