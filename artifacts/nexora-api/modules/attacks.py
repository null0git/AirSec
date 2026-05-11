"""
Attack module registry — defines all available security testing attack modules
and manages their execution state.
"""

import uuid
import threading
import time
import random
import datetime

from data import store

_attack_states: dict[str, dict] = {}
_attack_threads: dict[str, threading.Thread] = {}
_socketio = None


def _now_iso():
    return datetime.datetime.utcnow().isoformat() + "Z"


ATTACK_REGISTRY = [
    {
        "id": "deauth_flood",
        "name": "Deauthentication Flood",
        "category": "Management Frame Abuse",
        "description": "Sends deauthentication frames to disconnect clients from a target AP. Tests 802.11 management frame vulnerability (pre-802.11w).",
        "riskLevel": "critical",
        "requiresMonitorMode": True,
        "parameters": [
            {"name": "count", "label": "Frame Count", "type": "integer", "required": False, "default": "100", "options": []},
            {"name": "interval", "label": "Interval (ms)", "type": "integer", "required": False, "default": "100", "options": []},
        ],
        "status": "idle",
    },
    {
        "id": "evil_twin",
        "name": "Evil Twin AP",
        "category": "Rogue Access Point",
        "description": "Creates a rogue AP mimicking a target SSID/BSSID to intercept client associations and test SSID impersonation susceptibility.",
        "riskLevel": "critical",
        "requiresMonitorMode": True,
        "parameters": [
            {"name": "ssid", "label": "Target SSID", "type": "string", "required": True, "default": None, "options": []},
            {"name": "channel", "label": "Channel", "type": "integer", "required": False, "default": "6", "options": []},
        ],
        "status": "idle",
    },
    {
        "id": "beacon_flood",
        "name": "Beacon Flood",
        "category": "Management Frame Abuse",
        "description": "Floods the wireless medium with fake beacon frames from random SSIDs. Tests AP density handling and client behavior under congestion.",
        "riskLevel": "high",
        "requiresMonitorMode": True,
        "parameters": [
            {"name": "count", "label": "Beacon Count", "type": "integer", "required": False, "default": "200", "options": []},
            {"name": "random_ssid", "label": "Randomize SSIDs", "type": "boolean", "required": False, "default": "true", "options": []},
        ],
        "status": "idle",
    },
    {
        "id": "probe_harvester",
        "name": "Probe Request Harvester",
        "category": "Wireless Reconnaissance",
        "description": "Passively captures and catalogs probe requests from nearby devices, revealing device history of previously connected networks.",
        "riskLevel": "medium",
        "requiresMonitorMode": True,
        "parameters": [
            {"name": "duration", "label": "Duration (seconds)", "type": "integer", "required": False, "default": "30", "options": []},
        ],
        "status": "idle",
    },
    {
        "id": "handshake_capture",
        "name": "WPA Handshake Capture",
        "category": "Encryption Weakness",
        "description": "Captures WPA/WPA2 4-way EAPOL handshakes by monitoring EAPOL frames during authentication. Assesses offline brute-force susceptibility.",
        "riskLevel": "critical",
        "requiresMonitorMode": True,
        "parameters": [
            {"name": "timeout", "label": "Capture Timeout (s)", "type": "integer", "required": False, "default": "60", "options": []},
        ],
        "status": "idle",
    },
    {
        "id": "wps_audit",
        "name": "WPS Configuration Audit",
        "category": "Encryption Weakness",
        "description": "Checks WPS pin vulnerability exposure. Identifies if WPS is misconfigured and susceptible to PIN enumeration attacks (CVE-2011-5053).",
        "riskLevel": "high",
        "requiresMonitorMode": False,
        "parameters": [
            {"name": "verbose", "label": "Verbose Output", "type": "boolean", "required": False, "default": "false", "options": []},
        ],
        "status": "idle",
    },
    {
        "id": "channel_interference",
        "name": "RF Channel Interference Simulation",
        "category": "Traffic Interference",
        "description": "Simulates RF congestion by transmitting on target channels to measure airtime availability and interference resilience.",
        "riskLevel": "high",
        "requiresMonitorMode": True,
        "parameters": [
            {"name": "channel", "label": "Target Channel", "type": "select", "required": True, "default": "6", "options": ["1", "6", "11", "36", "44", "149"]},
            {"name": "duration", "label": "Duration (s)", "type": "integer", "required": False, "default": "10", "options": []},
        ],
        "status": "idle",
    },
    {
        "id": "rogue_dhcp",
        "name": "Rogue DHCP / Gateway Positioning",
        "category": "Man-in-the-Middle",
        "description": "Deploys a rogue DHCP server to poison client gateway assignments. Tests network-level MITM exposure in open or misconfigured networks.",
        "riskLevel": "critical",
        "requiresMonitorMode": False,
        "parameters": [
            {"name": "interface", "label": "Network Interface", "type": "string", "required": False, "default": "wlan0", "options": []},
        ],
        "status": "idle",
    },
    {
        "id": "captive_portal_phishing",
        "name": "Captive Portal Credential Harvester",
        "category": "Captive Portal Abuse",
        "description": "Deploys a fake captive portal page mimicking a real login flow to test user susceptibility to credential harvesting via fake WiFi portals.",
        "riskLevel": "critical",
        "requiresMonitorMode": False,
        "parameters": [
            {"name": "template", "label": "Portal Template", "type": "select", "required": True, "default": "generic", "options": ["generic", "hotel", "coffee_shop", "airport", "corporate"]},
        ],
        "status": "idle",
    },
    {
        "id": "ssid_probe_replay",
        "name": "SSID Probe Response Spoofing",
        "category": "Client Exploitation",
        "description": "Responds to all probe requests with crafted probe responses, luring devices into connecting to a controlled AP to test auto-join vulnerabilities.",
        "riskLevel": "critical",
        "requiresMonitorMode": True,
        "parameters": [
            {"name": "duration", "label": "Duration (s)", "type": "integer", "required": False, "default": "20", "options": []},
        ],
        "status": "idle",
    },
    {
        "id": "pmkid_attack",
        "name": "PMKID Hash Extraction",
        "category": "Encryption Weakness",
        "description": "Extracts PMKID from RSN IE in association requests without requiring a complete handshake. Tests WPA2-Personal key exposure.",
        "riskLevel": "critical",
        "requiresMonitorMode": True,
        "parameters": [
            {"name": "timeout", "label": "Timeout (s)", "type": "integer", "required": False, "default": "30", "options": []},
        ],
        "status": "idle",
    },
    {
        "id": "channel_switch_injection",
        "name": "Channel Switch Announcement Injection",
        "category": "Management Frame Abuse",
        "description": "Injects forged Channel Switch Announcement (CSA) management frames to force clients onto a controlled channel, enabling traffic monitoring.",
        "riskLevel": "high",
        "requiresMonitorMode": True,
        "parameters": [
            {"name": "target_channel", "label": "Redirect to Channel", "type": "select", "required": True, "default": "1", "options": ["1", "6", "11"]},
        ],
        "status": "idle",
    },
    {
        "id": "downgrade_attack",
        "name": "Protocol Downgrade Attack",
        "category": "Authentication & Association",
        "description": "Attempts to force clients to downgrade from WPA3 to WPA2 or from WPA2 to WPA by manipulating RSN IE fields in probe responses.",
        "riskLevel": "critical",
        "requiresMonitorMode": True,
        "parameters": [
            {"name": "target_protocol", "label": "Downgrade Target", "type": "select", "required": True, "default": "WPA2", "options": ["WPA2", "WPA", "OPEN"]},
        ],
        "status": "idle",
    },
    {
        "id": "arp_poison",
        "name": "ARP Cache Poisoning",
        "category": "Man-in-the-Middle",
        "description": "Sends forged ARP responses to poison the ARP cache of target devices, redirecting traffic through the attacker for MITM interception.",
        "riskLevel": "critical",
        "requiresMonitorMode": False,
        "parameters": [
            {"name": "gateway", "label": "Gateway IP", "type": "string", "required": True, "default": "192.168.1.1", "options": []},
            {"name": "target", "label": "Target IP", "type": "string", "required": True, "default": "192.168.1.100", "options": []},
        ],
        "status": "idle",
    },
    {
        "id": "hidden_ssid_reveal",
        "name": "Hidden SSID Reveal",
        "category": "Wireless Reconnaissance",
        "description": "Sends directed probe requests and analyzes probe responses to reveal the SSIDs of hidden access points in the area.",
        "riskLevel": "low",
        "requiresMonitorMode": True,
        "parameters": [
            {"name": "duration", "label": "Duration (s)", "type": "integer", "required": False, "default": "15", "options": []},
        ],
        "status": "idle",
    },
    {
        "id": "dns_spoof",
        "name": "DNS Redirection Attack",
        "category": "Man-in-the-Middle",
        "description": "Intercepts DNS queries and returns forged responses to redirect victim traffic to attacker-controlled servers. Tests DNS security on open networks.",
        "riskLevel": "critical",
        "requiresMonitorMode": False,
        "parameters": [
            {"name": "domain", "label": "Target Domain", "type": "string", "required": True, "default": "example.com", "options": []},
            {"name": "redirect_ip", "label": "Redirect IP", "type": "string", "required": True, "default": "192.168.1.1", "options": []},
        ],
        "status": "idle",
    },
    {
        "id": "mass_deauth",
        "name": "Mass Deauthentication Attack",
        "category": "Management Frame Abuse",
        "description": "Broadcasts deauth frames to all clients on a target AP simultaneously. Tests network resilience and 802.11w management frame protection (MFP).",
        "riskLevel": "critical",
        "requiresMonitorMode": True,
        "parameters": [
            {"name": "count", "label": "Frame Count", "type": "integer", "required": False, "default": "500", "options": []},
        ],
        "status": "idle",
    },
    {
        "id": "auth_bypass_test",
        "name": "Authentication Bypass Probe",
        "category": "Authentication & Association",
        "description": "Tests for authentication bypass vulnerabilities by sending crafted authentication frames with manipulated sequence numbers and algorithm fields.",
        "riskLevel": "high",
        "requiresMonitorMode": True,
        "parameters": [
            {"name": "attempts", "label": "Attempt Count", "type": "integer", "required": False, "default": "10", "options": []},
        ],
        "status": "idle",
    },
]


def get_all_attacks() -> list[dict]:
    result = []
    for a in ATTACK_REGISTRY:
        a_copy = dict(a)
        state = _attack_states.get(a["id"])
        if state:
            a_copy["status"] = state["status"]
        result.append(a_copy)
    return result


def get_active_attacks() -> list[dict]:
    return [r for r in _attack_states.values() if r["status"] == "running"]


def _simulate_attack(attack_id: str, attack_def: dict, target_bssid: str | None, target_mac: str | None, parameters: dict, socketio):
    result = _attack_states[attack_id]

    output_lines = [
        f"[*] Initializing {attack_def['name']}...",
        f"[*] Category: {attack_def['category']}",
        f"[*] Risk Level: {attack_def['riskLevel'].upper()}",
        f"[*] Target BSSID: {target_bssid or 'broadcast'}",
    ]

    if parameters:
        for k, v in parameters.items():
            output_lines.append(f"[*] Param {k}: {v}")

    # Simulate per-attack output
    attack_specific = {
        "deauth_flood": [
            "[*] Setting adapter to monitor mode...",
            "[*] Injecting deauthentication frames (reason code: 7)...",
            "[!] Sending 802.11 deauth frame → broadcast",
            "[!] Clients disconnecting from target AP",
            "[+] Deauth flood complete. Frames sent: " + str(parameters.get("count", 100)),
        ],
        "evil_twin": [
            "[*] Cloning target AP beacon parameters...",
            "[*] Starting rogue AP on channel " + str(parameters.get("channel", 6)),
            "[*] Broadcasting SSID: " + str(parameters.get("ssid", "TARGET")),
            "[!] Rogue AP active — monitoring for client associations...",
            "[!] 2 client(s) associated to evil twin",
            "[+] Evil twin attack running. Monitor clients panel for associations.",
        ],
        "handshake_capture": [
            "[*] Listening for EAPOL frames on channel...",
            "[*] Triggering client re-authentication via deauth frame...",
            "[!] EAPOL Message 1/4 captured",
            "[!] EAPOL Message 2/4 captured",
            "[!] EAPOL Message 3/4 captured",
            "[!] EAPOL Message 4/4 captured",
            "[+] Complete 4-way handshake captured. Ready for offline analysis.",
        ],
        "wps_audit": [
            "[*] Scanning for WPS-enabled access points...",
            "[*] Checking WPS version and configuration...",
            "[!] WPS 1.0 detected — vulnerable to Pixie Dust attack",
            "[!] WPS PIN locked after 3 attempts: False",
            "[+] WPS audit complete. 2 vulnerable networks found.",
        ],
        "pmkid_attack": [
            "[*] Sending association request to capture PMKID...",
            "[!] RSN IE with PMKID field received",
            "[!] PMKID: a8:4b:c2:9e:1f:3d:7a:12...",
            "[+] PMKID extracted. Hash ready for offline cracking.",
        ],
        "probe_harvester": [
            "[*] Entering passive monitoring mode...",
            "[*] Capturing probe requests from all nearby devices...",
            "[!] Device 00:1a:2b:cc:dd:ee probing for: HomeNetwork, Office_WiFi",
            "[!] Device dc:a4:ca:11:22:33 probing for: Starbucks_WiFi, ATT-2.4G",
            "[+] Probe harvest complete. 12 unique SSIDs captured from 5 devices.",
        ],
    }

    lines = attack_specific.get(attack_id, [
        "[*] Executing attack module...",
        "[*] Analyzing target environment...",
        "[!] Vulnerability conditions met",
        "[+] Attack simulation complete.",
    ])

    all_lines = output_lines + lines

    for i, line in enumerate(all_lines):
        time.sleep(random.uniform(0.3, 1.2))
        result["output"].append(line)
        if socketio:
            socketio.emit("attack_output", {
                "attackId": attack_id,
                "line": line,
                "status": "running",
            })

    result["status"] = "completed"
    result["stoppedAt"] = _now_iso()
    result["result"] = "Attack simulation completed successfully."

    if socketio:
        socketio.emit("attack_complete", {
            "attackId": attack_id,
            "status": "completed",
            "result": result["result"],
        })

    for a in ATTACK_REGISTRY:
        if a["id"] == attack_id:
            a["status"] = "completed"


def launch_attack(attack_id: str, target_bssid: str | None, target_mac: str | None, parameters: dict, socketio) -> dict | None:
    attack_def = next((a for a in ATTACK_REGISTRY if a["id"] == attack_id), None)
    if not attack_def:
        return None

    result = {
        "attackId": attack_id,
        "name": attack_def["name"],
        "status": "running",
        "startedAt": _now_iso(),
        "stoppedAt": None,
        "targetBssid": target_bssid,
        "targetMac": target_mac,
        "output": [],
        "result": None,
    }

    _attack_states[attack_id] = result
    attack_def["status"] = "running"

    t = threading.Thread(
        target=_simulate_attack,
        args=(attack_id, attack_def, target_bssid, target_mac, parameters, socketio),
        daemon=True,
    )
    _attack_threads[attack_id] = t
    t.start()

    return result


def stop_attack(attack_id: str) -> dict | None:
    result = _attack_states.get(attack_id)
    if not result:
        return None
    result["status"] = "completed"
    result["stoppedAt"] = _now_iso()
    result["output"].append("[*] Attack stopped by user.")
    for a in ATTACK_REGISTRY:
        if a["id"] == attack_id:
            a["status"] = "idle"
    return result
