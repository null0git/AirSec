from flask import Blueprint, jsonify
import data.store as store

clients_bp = Blueprint("clients", __name__)


@clients_bp.route("/api/clients", methods=["GET"])
def list_clients():
    with store.lock():
        cls = list(store.clients.values())
    return jsonify(cls)


@clients_bp.route("/api/clients/<mac>", methods=["GET"])
def get_client(mac):
    with store.lock():
        client = store.clients.get(mac)
    if not client:
        return jsonify({"error": "Client not found"}), 404
    return jsonify(client)
