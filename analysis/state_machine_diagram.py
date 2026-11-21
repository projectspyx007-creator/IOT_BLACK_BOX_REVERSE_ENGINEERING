import matplotlib.pyplot as plt
from matplotlib.patches import Circle, FancyArrowPatch
from pathlib import Path

output_dir = Path(__file__).resolve().parents[1] / "figures"
output_dir.mkdir(exist_ok=True)

fig, ax = plt.subplots(figsize=(12, 7))

off = (2, 4)
on = (8, 4)

ax.add_patch(Circle(off, 0.8, fill=False, linewidth=2))
ax.add_patch(Circle(on, 0.8, fill=False, linewidth=2))

ax.text(*off, "POWER OFF", ha="center", va="center", fontsize=12)
ax.text(*on, "POWER ON", ha="center", va="center", fontsize=12)

ax.annotate(
    "SET_POWER(1)",
    xy=(7.15, 4.25),
    xytext=(2.85, 4.25),
    arrowprops=dict(arrowstyle="->", linewidth=2),
    ha="center",
    fontsize=11
)

ax.annotate(
    "SET_POWER(0)",
    xy=(2.85, 3.75),
    xytext=(7.15, 3.75),
    arrowprops=dict(arrowstyle="->", linewidth=2),
    ha="center",
    fontsize=11
)

ax.text(
    5, 6,
    "SET_BRIGHTNESS(0–100)\nUpdates brightness independently",
    ha="center",
    fontsize=11,
    bbox=dict(boxstyle="round", fill=False)
)

ax.text(
    5, 1.8,
    "GET_STATUS: Returns current power and brightness\n"
    "Turning power OFF preserves the brightness value",
    ha="center",
    fontsize=11,
    bbox=dict(boxstyle="round", fill=False)
)

ax.text(2, 2.5, "Brightness: 0–100%", ha="center", fontsize=10)
ax.text(8, 2.5, "Brightness: 0–100%", ha="center", fontsize=10)

ax.set_xlim(0, 10)
ax.set_ylim(1, 7)
ax.set_title("IoT Smart Bulb State Machine", fontsize=15)
ax.axis("off")

plt.savefig(
    output_dir / "state_machine.png",
    dpi=300,
    bbox_inches="tight"
)

plt.show()
