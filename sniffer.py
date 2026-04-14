# sniffer.py

from scapy.all import sniff
from detector import extract_features, update_flow, detect_attack
import threading
import os
from datetime import datetime
from alert import send_alert

running = False

# 🔥 BLOCK TRACKING
blocked_ips = set()



stats = {
    "status": "Normal",
    "attack": None,
    "ip": None
}

def detect_attack(src_ip, packet_count):
    if packet_count > 100:
        stats["status"] = "Attack"
        stats["attack"] = "DoS"
        stats["ip"] = src_ip

        # 🔥 TRIGGER ALERT
        send_alert("DoS Attack", src_ip)


def block_ip(ip):
    global blocked_ips

    if ip in blocked_ips:
        return

    try:
        os.system(f'netsh advfirewall firewall add rule name="Block_{ip}" dir=in action=block remoteip={ip}')
        blocked_ips.add(ip)
    except:
        pass


def process_packet(packet):
    global stats

    features = extract_features(packet)
    if not features:
        return

    flow = update_flow(features)
    ip = features["ip"]

    attack = detect_attack(ip, flow)

    stats["total"] += 1

    if attack != "Normal":
        stats["attacks"] += 1
        block_ip(ip)

        log = {
            "time": str(datetime.now()),
            "ip": ip,
            "attack": attack,
            "pps": round(flow["count"] / (flow["last_time"] - flow["start_time"] + 1), 2)
        }

    else:
        stats["normal"] += 1

        log = {
            "time": str(datetime.now()),
            "ip": ip,
            "attack": "Normal",
            "pps": 0
        }

    stats["logs"].append(log)

    # 🔥 SAVE TO FILE
    with open("logs/detection_logs.txt", "a") as f:
        f.write(f"{log['time']} | {log['attack']} | {log['ip']}\n")


def start_sniffing():
    global running
    running = True
    sniff(prn=process_packet, store=0)


def run_sniffer():
    thread = threading.Thread(target=start_sniffing)
    thread.daemon = True
    thread.start()