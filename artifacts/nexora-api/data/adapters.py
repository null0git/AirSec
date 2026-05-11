"""
WiFi adapter management — detects real wireless interfaces from the
system and exposes monitor mode / channel control via iw/iwconfig.
"""

import os
import subprocess
import re
from capture.oui import lookup as vendor_lookup

# Runtime state: adapterId → dict
_adapter_state: dict[str, dict] = {}


def _get_mac(iface: str) -> str:
    try:
        path = f"/sys/class/net/{iface}/address"
        if os.path.exists(path):
            with open(path) as f:
                return f.read().strip()
    except Exception:
        pass
    return "00:00:00:00:00:00"


def _get_driver(iface: str) -> str:
    try:
        driver_path = f"/sys/class/net/{iface}/device/driver"
        if os.path.exists(driver_path):
            return os.path.basename(os.readlink(driver_path))
    except Exception:
        pass
    return "generic"


def _get_current_channel(iface: str) -> int:
    try:
        result = subprocess.run(
            ["iw", "dev", iface, "info"],
            capture_output=True, text=True, timeout=3
        )
        m = re.search(r"channel\s+(\d+)", result.stdout)
        if m:
            return int(m.group(1))
    except Exception:
        pass
    try:
        result = subprocess.run(
            ["iwconfig", iface],
            capture_output=True, text=True, timeout=3
        )
        m = re.search(r"Channel[=:](\d+)", result.stdout)
        if m:
            return int(m.group(1))
    except Exception:
        pass
    return 1


def _is_monitor_mode(iface: str) -> bool:
    try:
        result = subprocess.run(
            ["iw", "dev", iface, "info"],
            capture_output=True, text=True, timeout=3
        )
        return "type monitor" in result.stdout.lower()
    except Exception:
        pass
    try:
        result = subprocess.run(
            ["iwconfig", iface],
            capture_output=True, text=True, timeout=3
        )
        return "mode:monitor" in result.stdout.lower()
    except Exception:
        pass
    return False


def _get_supported_channels(iface: str) -> list[int]:
    try:
        # Get phy name for this interface
        phy_path = f"/sys/class/net/{iface}/phy80211/name"
        if not os.path.exists(phy_path):
            phy_path = f"/sys/class/net/{iface}/device/../phy80211/name"
        phy = None
        if os.path.exists(phy_path):
            with open(phy_path) as f:
                phy = f.read().strip()

        if phy:
            result = subprocess.run(
                ["iw", "phy", phy, "info"],
                capture_output=True, text=True, timeout=5
            )
            channels = re.findall(r"\* (\d+) MHz \[(\d+)\]", result.stdout)
            if channels:
                return sorted([int(ch) for _, ch in channels])
    except Exception:
        pass
    # Fallback: standard channels
    return list(range(1, 14)) + [36, 40, 44, 48, 52, 56, 60, 64, 100, 104, 108, 112, 116, 120, 124, 128, 132, 136, 140, 149, 153, 157, 161]


def _detect_wireless_interfaces() -> list[str]:
    """Find wireless interfaces via /sys/class/net."""
    wireless_ifaces = []
    try:
        net_dir = "/sys/class/net"
        if not os.path.exists(net_dir):
            return []
        for iface in os.listdir(net_dir):
            # A wireless interface will have a 'wireless' or 'phy80211' directory
            if (os.path.exists(f"{net_dir}/{iface}/wireless") or
                    os.path.exists(f"{net_dir}/{iface}/phy80211")):
                wireless_ifaces.append(iface)
    except Exception:
        pass

    # Also try iw dev for any we might have missed
    try:
        result = subprocess.run(["iw", "dev"], capture_output=True, text=True, timeout=5)
        for line in result.stdout.splitlines():
            m = re.match(r"\s+Interface\s+(\S+)", line)
            if m and m.group(1) not in wireless_ifaces:
                wireless_ifaces.append(m.group(1))
    except Exception:
        pass

    return wireless_ifaces


def _refresh_adapters():
    """Re-scan the system for wireless adapters and update state."""
    ifaces = _detect_wireless_interfaces()
    seen = set()
    for iface in ifaces:
        seen.add(iface)
        mac = _get_mac(iface)
        monitor = _is_monitor_mode(iface)
        channel = _get_current_channel(iface)
        driver = _get_driver(iface)
        channels = _get_supported_channels(iface)
        status = "in_use" if monitor else "available"

        existing = _adapter_state.get(iface)
        if existing:
            existing["monitorMode"] = monitor
            existing["currentChannel"] = channel
            existing["status"] = status
        else:
            _adapter_state[iface] = {
                "id": iface,
                "name": iface,
                "description": f"{vendor_lookup(mac)} Wireless Adapter",
                "macAddress": mac,
                "monitorMode": monitor,
                "currentChannel": channel,
                "supportedChannels": channels,
                "status": status,
                "driver": driver,
            }

    # Remove stale adapters
    for iface in list(_adapter_state.keys()):
        if iface not in seen:
            del _adapter_state[iface]


def list_adapters() -> list[dict]:
    _refresh_adapters()
    return list(_adapter_state.values())


def get_adapter(adapter_id: str) -> dict | None:
    _refresh_adapters()
    return _adapter_state.get(adapter_id)


def set_monitor_mode(adapter_id: str, enabled: bool) -> dict | None:
    adapter = _adapter_state.get(adapter_id)
    if not adapter:
        _refresh_adapters()
        adapter = _adapter_state.get(adapter_id)
    if not adapter:
        return None

    errors = []
    success = False

    # Method 1: iw
    try:
        subprocess.run(["ip", "link", "set", adapter_id, "down"],
                       capture_output=True, timeout=5)
        mode = "monitor" if enabled else "managed"
        result = subprocess.run(
            ["iw", "dev", adapter_id, "set", "type", mode],
            capture_output=True, text=True, timeout=5
        )
        subprocess.run(["ip", "link", "set", adapter_id, "up"],
                       capture_output=True, timeout=5)
        if result.returncode == 0:
            success = True
    except Exception as e:
        errors.append(str(e))

    if not success:
        # Method 2: iwconfig
        try:
            subprocess.run(["ifconfig", adapter_id, "down"],
                           capture_output=True, timeout=5)
            mode = "monitor" if enabled else "managed"
            result = subprocess.run(
                ["iwconfig", adapter_id, "mode", mode],
                capture_output=True, text=True, timeout=5
            )
            subprocess.run(["ifconfig", adapter_id, "up"],
                           capture_output=True, timeout=5)
            if result.returncode == 0:
                success = True
        except Exception as e:
            errors.append(str(e))

    adapter["monitorMode"] = enabled if success else _is_monitor_mode(adapter_id)
    adapter["status"] = "in_use" if adapter["monitorMode"] else "available"
    return adapter


def set_channel(adapter_id: str, channel: int) -> dict | None:
    adapter = _adapter_state.get(adapter_id)
    if not adapter:
        return None

    try:
        subprocess.run(
            ["iw", "dev", adapter_id, "set", "channel", str(channel)],
            capture_output=True, timeout=5
        )
    except Exception:
        try:
            subprocess.run(
                ["iwconfig", adapter_id, "channel", str(channel)],
                capture_output=True, timeout=5
            )
        except Exception:
            pass

    adapter["currentChannel"] = channel
    return adapter
