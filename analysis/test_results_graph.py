import pandas as pd
import matplotlib.pyplot as plt
from pathlib import Path

project_dir = Path(__file__).resolve().parents[1]

csv_path = project_dir / "results" / "protocol_test_results.csv"
output_path = project_dir / "figures" / "test_results.png"

df = pd.read_csv(csv_path)

counts = df["Status"].value_counts()

plt.figure(figsize=(8, 5))

plt.bar(
    counts.index,
    counts.values,
    width=0.5
)

plt.title("IoT Protocol Testing Results")
plt.xlabel("Test Outcome")
plt.ylabel("Number of Tests")

for i, value in enumerate(counts.values):
    plt.text(i, value + 0.1, str(value), ha="center")

plt.ylim(0, max(counts.values) + 2)
plt.tight_layout()

plt.savefig(output_path, dpi=300)
plt.show()

print("\nTest Summary:")
print(counts)
print("\nTotal Tests:", len(df))
print("Graph saved:", output_path)
