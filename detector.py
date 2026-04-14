# detector.py

from collections import defaultdict
import time

FLOW_TIMEOUT = 10  # seconds

flow_data = defaultdict(lambda: {
    "count": 0,
    "bytes": 0,
    "start_time": time.time(),
    "last_time": time.time(),
    "ports": set(),
    "syn": 0
})


def extract_features(packet):
    from scapy.layers.inet import IP, TCP

    if not packet.haslayer(IP):
        return None

    ip = packet[IP].src
    size = len(packet)

    features = {
        "ip": ip,
        "size": size,
        "time": time.time(),
        "port": 0,
        "syn": 0
    }

    if packet.haslayer(TCP):
        features["port"] = packet[TCP].dport

        # SYN flag detection
        if packet[TCP].flags == "S":
            features["syn"] = 1

    return features


def update_flow(features):
    ip = features["ip"]
    now = features["time"]

    flow = flow_data[ip]

    # 🔥 FLOW RESET LOGIC
    if now - flow["start_time"] > FLOW_TIMEOUT:
        flow_data[ip] = {
            "count": 0,
            "bytes": 0,
            "start_time": now,
            "last_time": now,
            "ports": set(),
            "syn": 0
        }
        flow = flow_data[ip]

    flow["count"] += 1
    flow["bytes"] += features["size"]
    flow["last_time"] = now
    flow["ports"].add(features["port"])
    flow["syn"] += features["syn"]

    return flow


def detect_attack(ip, flow):
    duration = flow["last_time"] - flow["start_time"] + 1

    pps = flow["count"] / duration
    bps = flow["bytes"] / duration
    unique_ports = len(flow["ports"])

    # 🔥 BURST DETECTION
    if flow["count"] > 100 and duration < 5:
        return "Burst Attack"

    # 🔥 REAL DETECTION LOGIC
    if pps > 50:
        return "DoS"

    elif flow["syn"] > 20:
        return "SYN Flood"

    elif unique_ports > 15:
        return "Port Scan"

    elif bps > 50000:
        return "Data Exfiltration"

    else:
        return "Normal"