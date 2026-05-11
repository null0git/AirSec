"""
Channel hopper — cycles through 2.4GHz and 5GHz channels on a wireless
interface to maximize AP discovery coverage during scanning.
"""

import threading
import time
import subprocess

CHANNELS_24GHZ = [1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13]
CHANNELS_5GHZ = [36, 40, 44, 48, 52, 56, 60, 64, 100, 104, 108, 112, 116, 120, 124, 128, 132, 136, 140, 149, 153, 157, 161]
DEFAULT_CHANNELS = CHANNELS_24GHZ + CHANNELS_5GHZ

_hopper_thread: threading.Thread | None = None
_hopper_running = False
_current_channel = 1


def set_channel(interface: str, channel: int) -> bool:
    """Set the interface to a specific channel using system tools."""
    global _current_channel
    try:
        # Try iw first (preferred on modern Linux)
        result = subprocess.run(
            ["iw", "dev", interface, "set", "channel", str(channel)],
            capture_output=True, text=True, timeout=3
        )
        if result.returncode == 0:
            _current_channel = channel
            return True
    except (FileNotFoundError, subprocess.TimeoutExpired):
        pass

    try:
        # Fallback to iwconfig
        result = subprocess.run(
            ["iwconfig", interface, "channel", str(channel)],
            capture_output=True, text=True, timeout=3
        )
        if result.returncode == 0:
            _current_channel = channel
            return True
    except (FileNotFoundError, subprocess.TimeoutExpired):
        pass

    return False


def _hop_loop(interface: str, channels: list[int], dwell_ms: int):
    global _hopper_running, _current_channel
    idx = 0
    while _hopper_running:
        ch = channels[idx % len(channels)]
        set_channel(interface, ch)
        time.sleep(dwell_ms / 1000.0)
        idx += 1


def start(interface: str, channels: list[int] | None = None, dwell_ms: int = 150):
    global _hopper_thread, _hopper_running
    if _hopper_running:
        return
    _hopper_running = True
    ch_list = channels or DEFAULT_CHANNELS
    _hopper_thread = threading.Thread(
        target=_hop_loop,
        args=(interface, ch_list, dwell_ms),
        daemon=True,
    )
    _hopper_thread.start()


def stop():
    global _hopper_running
    _hopper_running = False


def get_current_channel() -> int:
    return _current_channel
