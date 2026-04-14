import numpy as np
import pandas as pd
from sklearn.preprocessing import MinMaxScaler
from tensorflow.keras.models import Sequential
from tensorflow.keras.layers import Dense
import joblib
import os

data = []

for i in range(5000):
    duration = np.random.rand() * 10
    bytes_ = np.random.randint(0, 50000)
    packets = np.random.randint(1, 100)

    label = 0 if packets < 50 else 1

    data.append([duration, bytes_, packets, label])

df = pd.DataFrame(data, columns=["duration","bytes","packets","label"])

X = df[["duration","bytes","packets"]]
y = df["label"]

scaler = MinMaxScaler()
X_scaled = scaler.fit_transform(X)

model = Sequential([
    Dense(16, activation="relu", input_shape=(3,)),
    Dense(8, activation="relu"),
    Dense(2, activation="softmax")
])

model.compile(optimizer="adam", loss="sparse_categorical_crossentropy", metrics=["accuracy"])
model.fit(X_scaled, y, epochs=10, batch_size=32)

if not os.path.exists("models"):
    os.makedirs("models")

model.save("models/model.h5")
joblib.dump(scaler, "models/scaler.pkl")

print("MODEL TRAINED SUCCESSFULLY")