import pandas as pd

df = pd.read_csv("data/url_dataset.csv")

print("Shape (rows, cols):", df.shape)
print("\nColumns:", df.columns.tolist())
print("\nMissing values:\n", df.isnull().sum())
print("\nTarget counts:\n", df["type"].value_counts(dropna=False))