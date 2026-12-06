import csv
import json
from pathlib import Path
from xml.sax.saxutils import escape

data = json.loads(
    Path("results/phase3/offchain_mac.json").read_text()
)

out = Path("results/phase3/figures")
out.mkdir(parents=True, exist_ok=True)

def make_chart(title, subtitle, rows, maximum, note, filename):
    width = 1000
    height = 150 + 58 * len(rows)
    bar_x = 335
    bar_width = 500

    svg = [
        f'<svg xmlns="http://www.w3.org/2000/svg" '
        f'width="{width}" height="{height}" '
        f'viewBox="0 0 {width} {height}">',
        '<rect width="100%" height="100%" fill="white"/>',
        f'<text x="28" y="43" font-family="Arial" '
        f'font-size="24" font-weight="bold" fill="#172b45">'
        f'{escape(title)}</text>',
        f'<text x="28" y="73" font-family="Arial" '
        f'font-size="14" fill="#556578">'
        f'{escape(subtitle)}</text>'
    ]

    for i, (label, value, display) in enumerate(rows):
        y = 100 + 58 * i
        length = bar_width * value / maximum

        svg.extend([
            f'<text x="28" y="{y + 25}" font-family="Arial" '
            f'font-size="14" fill="#233247">'
            f'{escape(str(label)[:38])}</text>',
            f'<rect x="{bar_x}" y="{y}" '
            f'width="{bar_width}" height="36" rx="4" '
            f'fill="#edf2f7"/>',
            f'<rect x="{bar_x}" y="{y}" '
            f'width="{length:.2f}" height="36" rx="4" '
            f'fill="#21658b"/>',
            f'<text x="{bar_x + length + 9:.2f}" '
            f'y="{y + 24}" font-family="Arial" '
            f'font-size="14" fill="#172b45">'
            f'{escape(str(display))}</text>'
        ])

    svg.extend([
        f'<text x="28" y="{height - 24}" '
        f'font-family="Arial" font-size="12" fill="#64748b">'
        f'{escape(note)}</text>',
        '</svg>'
    ])

    path = out / filename
    path.write_text("\n".join(svg))
    print("Created:", path)


attacks = data["attacks"]

attack_bars = []

for item in attacks:
    trials = int(item["trials"])
    detected = item.get("detected")
    false_positives = item.get("falsePositiveBatches")

    if trials <= 0:
        raise ValueError(f"Invalid trial count: {item}")

    if detected is not None:
        flagged = int(detected)
        description = "attacks detected"
    elif false_positives is not None:
        flagged = int(false_positives)
        description = "false positives"
    else:
        raise ValueError(
            f"Missing outcome for scenario: {item['attack']}"
        )

    if not 0 <= flagged <= trials:
        raise ValueError(f"Invalid scenario counts: {item}")

    attack_bars.append((
        str(item["attack"]),
        100 * flagged / trials,
        f"{flagged}/{trials} {description}"
    ))

make_chart(
    "Detection outcomes by scenario",
    "Flagged cases as a percentage of each scenario's trials",
    attack_bars,
    100,
    "Clean controls should remain unflagged; use scenario labels to interpret results.",
    "offchain-detection.svg"
)

with Path("results/phase3/offchain-attacks.csv").open(
    "w", newline=""
) as file:
    writer = csv.DictWriter(
        file,
        fieldnames=[
            "attack", "trials", "detected",
            "localized", "falsePositiveBatches"
        ]
    )
    writer.writeheader()
    writer.writerows(attacks)

collector = data["collectorMsPerBatch"]
verifier = data["verifyMsPerBatch"]

latency_bars = [
    ("Seal + sign: mean", collector["mean"],
     f'{collector["mean"]} ms'),
    ("Seal + sign: p95", collector["p95"],
     f'{collector["p95"]} ms'),
    ("Verify: mean", verifier["mean"],
     f'{verifier["mean"]} ms'),
    ("Verify: p95", verifier["p95"],
     f'{verifier["p95"]} ms')
]

make_chart(
    "Off-chain processing latency",
    "Milliseconds per 1,000-event batch",
    latency_bars,
    max(row[1] for row in latency_bars) * 1.1,
    "Measured locally; excludes Fabric transaction commitment time.",
    "offchain-latency.svg"
)

raw = int(data["rawLogBytes"])
metadata = int(data["onChainBytesFor50Batches"])
reduction = 100 * (1 - metadata / raw)

make_chart(
    "Log payload versus anchor metadata",
    "Bytes for the same 50 batches",
    [
        ("Raw simulated logs", raw, f"{raw:,} bytes"),
        ("Serialized anchor metadata", metadata,
         f"{metadata:,} bytes")
    ],
    raw,
    f"Payload-size reduction: {reduction:.2f}%. "
    "Excludes Fabric ledger overhead.",
    "offchain-storage.svg"
)

print()
print("=== EVALUATION SUMMARY ===")
print("Scenarios:", len(attacks))
for item in attacks:
    detected = item.get("detected")

    if detected is not None:
        outcome = (
            f"{detected}/{item['trials']} attacks detected"
        )
    else:
        outcome = (
            f"{item.get('falsePositiveBatches')}/"
            f"{item['trials']} false positives"
        )

    print(f"{item['attack']}: {outcome}")

print("Events:", data["setup"]["batches"] *
      data["setup"]["eventsPerBatch"])
print("Metadata reduction:", f"{reduction:.2f}%")
print("Attack CSV: results/phase3/offchain-attacks.csv")
print("SUCCESS: Three off-chain figures generated")
