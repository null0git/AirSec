"""
802.11 frame parser — converts raw Scapy packets into structured dicts
that match the Nexora API schema.
"""

import uuid
import datetime
from capture.oui import lookup as vendor_lookup

try:
    from scapy.all import (
        Dot11, Dot11Beacon, Dot11ProbeReq, Dot11ProbeResp,
        Dot11Auth, Dot11AssoReq, Dot11AssoResp, Dot11Deauth,
        Dot11Disas, Dot11Elt, RadioTap, EAPOL
    )
    SCAPY_AVAILABLE = True
except ImportError:
    SCAPY_AVAILABLE = False


def _now_iso():
    return datetime.datetime.utcnow().isoformat() + "Z"


def _get_rssi(pkt) -> int:
    """Extract RSSI from RadioTap header."""
    try:
        if pkt.haslayer(RadioTap):
            return int(pkt[RadioTap].dBm_AntSignal or -100)
    except Exception:
        pass
    return -100


def _get_channel(pkt) -> int:
    """Extract channel from RadioTap or Dot11Elt DS Parameter Set."""
    try:
        if SCAPY_AVAILABLE and pkt.haslayer(Dot11Elt):
            elt = pkt[Dot11Elt]
            while elt:
                if elt.ID == 3 and elt.len == 1:
                    return int(ord(elt.info) if isinstance(elt.info, str) else elt.info[0])
                elt = elt.payload if hasattr(elt.payload, 'ID') else None
    except Exception:
        pass
    try:
        if pkt.haslayer(RadioTap):
            freq = getattr(pkt[RadioTap], 'ChannelFrequency', None)
            if freq:
                if 2412 <= freq <= 2484:
                    return (freq - 2412) // 5 + 1
                elif 5170 <= freq <= 5825:
                    return (freq - 5000) // 5
    except Exception:
        pass
    return 0


def _get_ssid(pkt) -> str:
    """Extract SSID from beacon or probe frames."""
    try:
        if SCAPY_AVAILABLE and pkt.haslayer(Dot11Elt):
            elt = pkt[Dot11Elt]
            while elt:
                if elt.ID == 0:
                    ssid = elt.info
                    if isinstance(ssid, bytes):
                        ssid = ssid.decode('utf-8', errors='replace')
                    return ssid
                elt = elt.payload if hasattr(elt.payload, 'ID') else None
    except Exception:
        pass
    return ""


def _get_encryption(pkt) -> tuple[str, bool]:
    """Extract encryption type and WPS status from beacon RSN/WPA IEs."""
    has_wpa3 = False
    has_wpa2 = False
    has_wpa = False
    has_wps = False

    try:
        if not SCAPY_AVAILABLE:
            return "UNKNOWN", False

        cap = None
        if pkt.haslayer(Dot11Beacon):
            cap = pkt[Dot11Beacon].cap
        
        # Check capability for privacy bit
        has_privacy = bool(cap and cap & 0x10) if cap else False

        elt = pkt[Dot11Elt] if pkt.haslayer(Dot11Elt) else None
        while elt:
            # RSN IE (WPA2/WPA3)
            if elt.ID == 48:
                rsn_data = elt.info
                # Check AKM suite for SAE (WPA3)
                if len(rsn_data) >= 8:
                    akm_count_offset = 8 + (int(rsn_data[6]) if len(rsn_data) > 6 else 0) * 4
                    if akm_count_offset + 2 <= len(rsn_data):
                        akm_count = int(rsn_data[akm_count_offset]) + (int(rsn_data[akm_count_offset+1]) << 8)
                        for i in range(akm_count):
                            base = akm_count_offset + 2 + i * 4
                            if base + 4 <= len(rsn_data):
                                suite_type = rsn_data[base + 3] if isinstance(rsn_data[base+3], int) else ord(rsn_data[base+3])
                                if suite_type == 8:  # SAE (WPA3)
                                    has_wpa3 = True
                                elif suite_type in (1, 2):
                                    has_wpa2 = True
                has_wpa2 = True

            # Vendor Specific IE
            elif elt.ID == 221:
                info = elt.info
                if len(info) >= 4:
                    oui = info[:3]
                    oui_type = info[3] if isinstance(info[3], int) else ord(info[3])
                    # WPA OUI: 00:50:f2, type 1
                    if oui in (b'\x00\x50\xf2', b'\x00P\xf2') and oui_type == 1:
                        has_wpa = True
                    # WPS OUI: 00:50:f2, type 4
                    if oui in (b'\x00\x50\xf2', b'\x00P\xf2') and oui_type == 4:
                        has_wps = True

            elt = elt.payload if hasattr(elt, 'payload') and hasattr(elt.payload, 'ID') else None

        if has_wpa3 and has_wpa2:
            return "WPA2_WPA3", has_wps
        if has_wpa3:
            return "WPA3", has_wps
        if has_wpa2:
            return "WPA2", has_wps
        if has_wpa:
            return "WPA", has_wps
        if has_privacy:
            return "WEP", has_wps

        return "OPEN", has_wps

    except Exception:
        return "UNKNOWN", False


def parse_beacon(pkt) -> dict | None:
    """Parse Dot11Beacon → Network dict."""
    if not SCAPY_AVAILABLE:
        return None
    try:
        if not pkt.haslayer(Dot11Beacon):
            return None

        dot11 = pkt[Dot11]
        bssid = dot11.addr3 or dot11.addr2 or "00:00:00:00:00:00"
        if not bssid or bssid in ("ff:ff:ff:ff:ff:ff", "00:00:00:00:00:00"):
            return None

        ssid = _get_ssid(pkt)
        channel = _get_channel(pkt)
        rssi = _get_rssi(pkt)
        encryption, wps_enabled = _get_encryption(pkt)
        band = "5GHz" if channel > 14 else "2.4GHz" if channel > 0 else "Unknown"

        freq = 0
        if 1 <= channel <= 14:
            freq = 2412.0 + (channel - 1) * 5
        elif channel >= 36:
            freq = 5000.0 + channel * 5

        sec_score = 100
        if encryption == "OPEN":
            sec_score -= 80
        elif encryption == "WEP":
            sec_score -= 60
        elif encryption == "WPA":
            sec_score -= 20
        elif encryption == "WPA2":
            sec_score -= 10
        if wps_enabled:
            sec_score -= 15
        if not ssid:
            sec_score -= 5
        sec_score = max(0, sec_score)

        return {
            "bssid": bssid.lower(),
            "ssid": ssid,
            "channel": channel,
            "frequency": freq,
            "rssi": rssi,
            "encryption": encryption,
            "hidden": len(ssid) == 0,
            "vendor": vendor_lookup(bssid),
            "clientCount": 0,
            "firstSeen": _now_iso(),
            "lastSeen": _now_iso(),
            "beaconCount": 1,
            "wpsEnabled": wps_enabled,
            "band": band,
            "securityScore": sec_score,
        }
    except Exception:
        return None


def parse_probe_req(pkt) -> dict | None:
    """Parse Dot11ProbeReq → partial Client dict."""
    if not SCAPY_AVAILABLE:
        return None
    try:
        if not pkt.haslayer(Dot11ProbeReq):
            return None

        dot11 = pkt[Dot11]
        src_mac = dot11.addr2 or ""
        if not src_mac or src_mac in ("ff:ff:ff:ff:ff:ff",):
            return None

        ssid = _get_ssid(pkt)
        rssi = _get_rssi(pkt)

        return {
            "mac": src_mac.lower(),
            "probedSsid": ssid,
            "rssi": rssi,
            "timestamp": _now_iso(),
        }
    except Exception:
        return None


def parse_data_frame(pkt) -> dict | None:
    """Parse data frames to track client → AP associations."""
    if not SCAPY_AVAILABLE:
        return None
    try:
        if not pkt.haslayer(Dot11):
            return None

        dot11 = pkt[Dot11]
        fc_type = dot11.type
        fc_subtype = dot11.subtype

        # Only data frames (type=2)
        if fc_type != 2:
            return None

        src = dot11.addr2 or ""
        dst = dot11.addr1 or ""
        bssid_addr = dot11.addr3 or dot11.addr2 or ""

        if not src or src in ("ff:ff:ff:ff:ff:ff",):
            return None

        return {
            "srcMac": src.lower(),
            "dstMac": dst.lower(),
            "bssid": bssid_addr.lower(),
            "rssi": _get_rssi(pkt),
        }
    except Exception:
        return None


def parse_deauth(pkt) -> dict | None:
    """Parse Dot11Deauth frames."""
    if not SCAPY_AVAILABLE or not pkt.haslayer(Dot11Deauth):
        return None
    try:
        dot11 = pkt[Dot11]
        reason = pkt[Dot11Deauth].reason if hasattr(pkt[Dot11Deauth], 'reason') else 0
        return {
            "src": (dot11.addr2 or "").lower(),
            "dst": (dot11.addr1 or "").lower(),
            "bssid": (dot11.addr3 or "").lower(),
            "reason": reason,
            "rssi": _get_rssi(pkt),
            "timestamp": _now_iso(),
        }
    except Exception:
        return None


def to_packet_record(pkt, ptype: str, subtype: str) -> dict:
    """Convert any Scapy packet to a generic Packet API record."""
    try:
        dot11 = pkt[Dot11] if SCAPY_AVAILABLE and pkt.haslayer(Dot11) else None
        src = (dot11.addr2 or "ff:ff:ff:ff:ff:ff").lower() if dot11 else "ff:ff:ff:ff:ff:ff"
        dst = (dot11.addr1 or "ff:ff:ff:ff:ff:ff").lower() if dot11 else "ff:ff:ff:ff:ff:ff"
        bssid = (dot11.addr3 or dot11.addr2 or "ff:ff:ff:ff:ff:ff").lower() if dot11 else "ff:ff:ff:ff:ff:ff"

        ssid = None
        if ptype == "beacon":
            ssid = _get_ssid(pkt)

        return {
            "id": str(uuid.uuid4()),
            "type": ptype,
            "subtype": subtype,
            "srcMac": src,
            "dstMac": dst,
            "bssid": bssid,
            "ssid": ssid,
            "channel": _get_channel(pkt),
            "rssi": _get_rssi(pkt),
            "size": len(pkt),
            "timestamp": _now_iso(),
            "flags": [],
            "encrypted": bool(dot11 and dot11.FCfield & 0x40) if dot11 else False,
        }
    except Exception:
        return {
            "id": str(uuid.uuid4()),
            "type": ptype,
            "subtype": subtype,
            "srcMac": "ff:ff:ff:ff:ff:ff",
            "dstMac": "ff:ff:ff:ff:ff:ff",
            "bssid": "ff:ff:ff:ff:ff:ff",
            "ssid": None,
            "channel": 0,
            "rssi": -100,
            "size": len(pkt) if pkt else 0,
            "timestamp": _now_iso(),
            "flags": [],
            "encrypted": False,
        }
