import time
from twilio.rest import Client

ACCOUNT_SID = "AC82aee9c701b69ab5830a6df154a96c5b"
AUTH_TOKEN = "9fd4523214d58f443f75a29956383646"
TWILIO_NUMBER = "+16626425121"
TARGET_NUMBER = "+919959143834"

client = Client(ACCOUNT_SID, AUTH_TOKEN)

last_sent = 0

def send_alert(attack_type, ip):
    global last_sent

    # 🔥 Prevent spam (30 sec cooldown)
    if time.time() - last_sent < 30:
        return

    try:
        message = client.messages.create(
            body=f"🚨 ALERT: {attack_type} detected from IP {ip}",
            from_=TWILIO_NUMBER,
            to=TARGET_NUMBER
        )
        last_sent = time.time()
        print("SMS sent:", message.sid)
    except Exception as e:
        print("SMS failed:", e)