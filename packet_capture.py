from scapy.all import sniff
import numpy as np
import pandas as pd

features = []

def extract(packet):
    if packet.haslayer("IP"):
        ip = packet["IP"]
        feature = [
            ip.proto,
            len(packet),
            ip.ttl,
            1 if packet.haslayer("TCP") else 0,
            1 if packet.haslayer("UDP") else 0
        ]
        features.append(feature)

print("Capturing 300 normal packets...")
sniff(prn=extract, count=300)

df = pd.DataFrame(features, columns=["proto", "length", "ttl", "tcp", "udp"])
df.to_csv("normal_traffic.csv", index=False)

print("Normal traffic saved.")
