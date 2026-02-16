from scapy.all import sniff
import numpy as np
import joblib
from tensorflow.keras.models import load_model

model = load_model("autoencoder.h5", compile=False)
scaler = joblib.load("scaler.save")

attack_count = 0
total_packets = 0

def detect(packet):
    global attack_count, total_packets

    if packet.haslayer("IP"):
        ip = packet["IP"]

        feature = np.array([[
            ip.proto,
            len(packet),
            ip.ttl,
            1 if packet.haslayer("TCP") else 0,
            1 if packet.haslayer("UDP") else 0
        ]])

        feature_scaled = scaler.transform(feature)
        reconstruction = model.predict(feature_scaled, verbose=0)

        mse = np.mean(np.power(feature_scaled - reconstruction, 2))

        threshold = 0.005   # LOWER threshold

        total_packets += 1

        print(f"\nPacket {total_packets}")
        print(f"Source IP: {ip.src}")
        print(f"MSE Error: {mse}")

        if mse > threshold:
            attack_count += 1
            print("🚨 ATTACK DETECTED")
        else:
            print("✅ Normal Traffic")

print("Starting Live Detection...")
sniff(prn=detect, count=50)
