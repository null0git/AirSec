from flask import Blueprint, jsonify
import psutil
import data.store as store
import data.adapters as adapters_mod

system_bp = Blueprint("system", __name__)


@system_bp.route("/api/system/health", methods=["GET"])
def system_health():
    cpu = psutil.cpu_percent(interval=0.1)
    mem = psutil.virtual_memory()
    adapters = adapters_mod.list_adapters()
    active = sum(1 for a in adapters if a.get("monitorMode"))

    import time
    uptime = int(time.time() - store.scan_started_at) if store.scan_started_at else 0

    return jsonify({
        "cpuPercent": cpu,
        "memoryPercent": mem.percent,
        "memoryUsedMb": round(mem.used / 1024 / 1024, 1),
        "captureStable": store.scan_running,
        "packetsPerSecond": round(store.packets_per_second, 2),
        "droppedPackets": 0,
        "uptime": uptime,
        "adapterCount": len(adapters),
        "activeAdapters": active,
    })
