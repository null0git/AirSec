"""
Wireless security posture analyzer — evaluates discovered networks for
vulnerabilities and computes an overall risk score.
"""

import uuid
from data import store


def compute_posture() -> dict:
    with store.lock():
        networks = list(store.networks.values())

    open_networks = []
    weak_encryption = []
    wps_enabled = []
    hidden_ssids = []
    risk_items = []

    for n in networks:
        bssid = n["bssid"]
        enc = n.get("encryption", "UNKNOWN")

        if enc == "OPEN":
            open_networks.append(bssid)
        elif enc in ("WEP", "WPA"):
            weak_encryption.append(bssid)

        if n.get("wpsEnabled"):
            wps_enabled.append(bssid)

        if n.get("hidden"):
            hidden_ssids.append(bssid)

    # Build risk items
    if open_networks:
        risk_items.append({
            "id": str(uuid.uuid4()),
            "severity": "critical",
            "title": f"{len(open_networks)} Open Network(s) Detected",
            "description": "Open networks transmit all data in cleartext. Any passive observer can capture and read all traffic.",
            "affectedBssids": open_networks,
            "recommendation": "Enable WPA3 or at minimum WPA2-AES encryption immediately.",
        })

    if weak_encryption:
        risk_items.append({
            "id": str(uuid.uuid4()),
            "severity": "critical" if any(store.networks.get(b, {}).get("encryption") == "WEP" for b in weak_encryption) else "high",
            "title": f"Weak Encryption Protocol Detected",
            "description": "WEP can be cracked in minutes. WPA has known vulnerabilities (TKIP MIC attacks). Both should be replaced.",
            "affectedBssids": weak_encryption,
            "recommendation": "Upgrade all networks to WPA3-SAE or WPA2-AES immediately.",
        })

    if wps_enabled:
        risk_items.append({
            "id": str(uuid.uuid4()),
            "severity": "high",
            "title": f"WPS Enabled on {len(wps_enabled)} Network(s)",
            "description": "WPS PIN method is vulnerable to brute-force attacks (Reaver/Pixie Dust). The 8-digit PIN can be broken in hours.",
            "affectedBssids": wps_enabled,
            "recommendation": "Disable WPS on all access points. Use WPA3-SAE for keyless setup instead.",
        })

    if hidden_ssids:
        risk_items.append({
            "id": str(uuid.uuid4()),
            "severity": "low",
            "title": f"Hidden SSID(s) Detected",
            "description": "Hidden SSIDs provide no real security — they're trivially revealed by analyzing probe requests. They create false confidence.",
            "affectedBssids": hidden_ssids,
            "recommendation": "Security through obscurity is not security. Use proper encryption instead of hiding the SSID.",
        })

    # Check for any WPA2 networks (medium risk — good but not WPA3)
    wpa2_only = [n["bssid"] for n in networks if n.get("encryption") == "WPA2" and not n.get("wpsEnabled")]
    if wpa2_only:
        risk_items.append({
            "id": str(uuid.uuid4()),
            "severity": "medium",
            "title": f"{len(wpa2_only)} Network(s) Using WPA2 (Not WPA3)",
            "description": "WPA2 is still considered secure when using AES-CCMP, but WPA3 provides significantly better key derivation (SAE) and forward secrecy.",
            "affectedBssids": wpa2_only[:5],
            "recommendation": "Upgrade to WPA3-SAE where hardware supports it. Ensure AES is used, not TKIP.",
        })

    # Compute score
    deductions = (
        len(open_networks) * 30 +
        len(weak_encryption) * 20 +
        len(wps_enabled) * 15 +
        len(hidden_ssids) * 5
    )
    score = max(0, 100 - deductions)

    if score >= 90:
        grade = "A"
    elif score >= 80:
        grade = "B"
    elif score >= 70:
        grade = "C"
    elif score >= 50:
        grade = "D"
    else:
        grade = "F"

    return {
        "overallScore": score,
        "grade": grade,
        "openNetworks": open_networks,
        "weakEncryption": weak_encryption,
        "wpsEnabled": wps_enabled,
        "hiddenSsids": hidden_ssids,
        "riskItems": risk_items,
    }
