import streamlit as st
from scapy.all import sniff
import numpy as np
import joblib
from tensorflow.keras.models import load_model

st.title("🔐 Real-Time Zero-Day Detection in Cloud")

model = load_model("autoencoder.h5", compile=False)
scaler = joblib.load("scaler.save")

attack_count = 0
normal_count = 0
errors = []

status_box = st.empty()
log_box = st.empty()

def detect(packet):
    global attack_count, normal_count, errors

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
        errors.append(mse)

        if len(errors) > 50:
            threshold = np.mean(errors) + 2*np.std(errors)

            if mse > threshold:
                attack_count += 1
                log_box.write(f"🚨 Attack from {ip.src}")
            else:
                normal_count += 1
                log_box.write(f"Normal traffic from {ip.src}")

        status_box.metric("🚨 Detected Attacks", attack_count)
        st.metric("Normal Traffic", normal_count)

if st.button("Start Monitoring"):
    st.write("Monitoring 300 packets...")
    sniff(prn=detect, count=300)
