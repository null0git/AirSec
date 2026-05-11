"""
Nexora API Server — Flask + Flask-SocketIO backend for the WiFi security platform.
Serves all REST endpoints under /api and broadcasts real-time events via WebSocket.
"""

import os
import sys

# Ensure the app root is on the path
sys.path.insert(0, os.path.dirname(__file__))

from flask import Flask, jsonify
from flask_socketio import SocketIO
from flask_cors import CORS

from routes.scan import scan_bp
from routes.adapters import adapters_bp
from routes.networks import networks_bp
from routes.clients import clients_bp
from routes.packets import packets_bp
from routes.events import events_bp
from routes.alerts import alerts_bp
from routes.attacks import attacks_bp
from routes.security import security_bp
from routes.sessions import sessions_bp
from routes.reports import reports_bp
from routes.system import system_bp
from routes.crack import crack_bp


def create_app():
    app = Flask(__name__)
    app.config["SECRET_KEY"] = os.environ.get("SESSION_SECRET", "nexora-dev-secret")

    CORS(app, resources={r"/api/*": {"origins": "*"}})

    socketio = SocketIO(
        app,
        cors_allowed_origins="*",
        async_mode="eventlet",
        logger=False,
        engineio_logger=False,
        path="/api/socket.io",
    )

    # Store socketio on app extensions so routes can access it
    app.extensions["socketio"] = socketio

    # Register all blueprints
    for bp in [
        scan_bp, adapters_bp, networks_bp, clients_bp, packets_bp,
        events_bp, alerts_bp, attacks_bp, security_bp, sessions_bp,
        reports_bp, system_bp, crack_bp,
    ]:
        app.register_blueprint(bp)

    # Health check
    @app.route("/api/healthz")
    def healthz():
        return jsonify({"status": "ok"})

    # SocketIO event handlers
    @socketio.on("connect")
    def on_connect():
        import data.store as store
        socketio.emit("scan_status", store.get_scan_status())

    @socketio.on("disconnect")
    def on_disconnect():
        pass

    return app, socketio


app, socketio = create_app()

if __name__ == "__main__":
    port = int(os.environ.get("PORT", 5001))
    print(f"[Nexora API] Starting on port {port}")
    socketio.run(app, host="0.0.0.0", port=port, debug=False)
