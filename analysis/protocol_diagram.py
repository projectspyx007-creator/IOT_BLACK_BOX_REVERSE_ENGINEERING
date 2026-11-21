import matplotlib.pyplot as plt
from matplotlib.patches import Rectangle

fields = [
    ("Magic Header", "2 Bytes", "AA 55"),
    ("Version", "1 Byte", "01"),
    ("Message Type", "1 Byte", "01 / 02 / 03"),
    ("Sequence", "1 Byte", "00–FF"),
    ("Payload Length", "2 Bytes", "Big Endian"),
    ("Payload", "Variable", "Command Data"),
    ("Checksum", "1 Byte", "XOR"),
]

fig, ax = plt.subplots(figsize=(14, 4))

widths = [2, 1, 1.5, 1, 1.5, 2, 1]
x = 0

for (name, size, example), width in zip(fields, widths):
    ax.add_patch(Rectangle((x, 1), width, 1.2, fill=False, linewidth=2))
    ax.text(x + width / 2, 1.85, name, ha="center", va="center", fontsize=9)
    ax.text(x + width / 2, 1.55, size, ha="center", va="center", fontsize=9)
    ax.text(x + width / 2, 1.2, example, ha="center", va="center", fontsize=8)
    x += width

ax.set_xlim(0, sum(widths))
ax.set_ylim(0.5, 2.7)
ax.axis("off")
ax.set_title("Inferred IoT Communication Protocol Frame Structure", fontsize=14)

plt.savefig(
    "figures/protocol_structure.png",
    dpi=300,
    bbox_inches="tight"
)

plt.show()
