import pandas as pd
import numpy as np
from sklearn.preprocessing import MinMaxScaler
from tensorflow.keras.models import Model
from tensorflow.keras.layers import Input, Dense
import joblib

# Load normal traffic
data = pd.read_csv("normal_traffic.csv")

# Scale
scaler = MinMaxScaler()
data_scaled = scaler.fit_transform(data)

joblib.dump(scaler, "scaler.save")

# Autoencoder
input_dim = data_scaled.shape[1]

input_layer = Input(shape=(input_dim,))
encoded = Dense(8, activation="relu")(input_layer)
encoded = Dense(4, activation="relu")(encoded)

decoded = Dense(8, activation="relu")(encoded)
decoded = Dense(input_dim, activation="sigmoid")(decoded)

autoencoder = Model(input_layer, decoded)
autoencoder.compile(optimizer="adam", loss="mse")

autoencoder.fit(data_scaled, data_scaled,
                epochs=30,
                batch_size=32,
                shuffle=True)

autoencoder.save("autoencoder.h5")

print("Model trained and saved.")