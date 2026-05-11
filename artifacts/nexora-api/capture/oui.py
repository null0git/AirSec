"""
OUI vendor lookup — resolves MAC address prefixes to vendor names.
Uses Scapy's built-in OUI database when available.
"""

_FALLBACK = {
    "00:50:f2": "Microsoft Corporation",
    "00:0c:e7": "Cisco Systems",
    "ac:de:48": "Apple Inc.",
    "b8:27:eb": "Raspberry Pi Foundation",
    "dc:a4:ca": "Ubiquiti Networks",
    "00:50:56": "VMware Inc.",
    "74:d4:35": "Netgear",
    "10:02:b5": "TP-Link Technologies",
    "e8:94:f6": "ASUS",
    "c4:ad:34": "Belkin International",
    "80:2a:a8": "D-Link Corporation",
    "00:c0:ca": "ALFA Network Inc.",
    "9c:b6:d0": "Google LLC",
    "f4:f5:db": "Samsung Electronics",
    "00:23:14": "Intel Corporate",
    "3c:5a:b4": "Google LLC",
    "f8:1a:67": "Huawei Technologies",
    "44:65:0d": "Amazon Technologies",
    "00:1a:11": "Google Inc.",
    "60:f4:45": "Xiaomi Communications",
    "d4:61:da": "Apple Inc.",
    "a4:c3:f0": "Apple Inc.",
    "00:17:f2": "Apple Inc.",
    "b4:b6:76": "Apple Inc.",
}

_scapy_oui = None


def _load_scapy_oui():
    global _scapy_oui
    if _scapy_oui is not None:
        return
    try:
        from scapy.data import MANUFDB
        _scapy_oui = MANUFDB
    except Exception:
        _scapy_oui = {}


def lookup(mac: str) -> str:
    if not mac:
        return "Unknown"
    try:
        _load_scapy_oui()
        prefix3 = mac[:8].lower()
        prefix2 = mac[:5].lower()

        if _scapy_oui:
            result = _scapy_oui.get(mac.upper()[:8], None)
            if result:
                return result

        if prefix3 in _FALLBACK:
            return _FALLBACK[prefix3]
        if prefix2 in _FALLBACK:
            return _FALLBACK[prefix2]

        return "Unknown Vendor"
    except Exception:
        return "Unknown Vendor"
