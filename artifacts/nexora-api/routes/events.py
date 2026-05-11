from flask import Blueprint, request, jsonify
import data.store as store

events_bp = Blueprint("events", __name__)


@events_bp.route("/api/events", methods=["GET"])
def list_events():
    limit = int(request.args.get("limit", 100))
    etype = request.args.get("type")

    with store.lock():
        evts = list(store.events)

    if etype:
        evts = [e for e in evts if e.get("type") == etype]

    return jsonify(evts[:limit])
