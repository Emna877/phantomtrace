from pathlib import Path
from xml.sax.saxutils import escape
import csv

base = Path("results/phase3/caliper")
figures = Path("results/phase3/figures")
figures.mkdir(parents=True, exist_ok=True)

tests = [
    (1, "write-smoke.log"),
    (2, "write-2tps.log"),
    (5, "write-5tps.log"),
]

rows = []

for target, filename in tests:
    lines = (base / filename).read_text().splitlines()

    for line in lines:
        if not line.strip().startswith("|"):
            continue

        cells = [c.strip() for c in line.split("|")[1:-1]]

        if len(cells) == 8 and cells[0].startswith("Record verification"):
            rows.append({
                "target": target,
                "success": int(cells[1]),
                "failure": int(cells[2]),
                "latency": float(cells[6]),
                "throughput": float(cells[7])
            })
            break
    else:
        raise RuntimeError(f"No result table found in {filename}")

with (base / "benchmark-summary.csv").open("w", newline="") as f:
    writer = csv.DictWriter(f, fieldnames=rows[0].keys())
    writer.writeheader()
    writer.writerows(rows)

def make_chart(title, field, unit, maximum, filename):
    width = 760
    height = 380
    x0 = 225
    bar_width = 405
    parts = [
        f'<svg xmlns="http://www.w3.org/2000/svg" '
        f'width="{width}" height="{height}" viewBox="0 0 {width} {height}">',
        '<rect width="100%" height="100%" fill="#ffffff"/>',
        f'<text x="30" y="46" font-family="Arial" font-size="23" '
        f'font-weight="bold" fill="#172b45">{escape(title)}</text>',
        '<text x="30" y="75" font-family="Arial" font-size="14" '
        'fill="#556578">PhantomTrace | Hyperledger Caliper | 3 experiments</text>'
    ]

    for i, row in enumerate(rows):
        y = 112 + i * 75
        value = row[field]
        length = bar_width * value / maximum
        label = f'Target {row["target"]} TPS ({row["success"]} writes)'

        parts.extend([
            f'<text x="30" y="{y+26}" font-family="Arial" '
            f'font-size="15" fill="#233247">{escape(label)}</text>',
            f'<rect x="{x0}" y="{y}" width="{bar_width}" '
            'height="40" rx="5" fill="#edf2f7"/>',
            f'<rect x="{x0}" y="{y}" width="{length:.1f}" '
            'height="40" rx="5" fill="#21658b"/>',
            f'<text x="{x0+length+10:.1f}" y="{y+26}" '
            'font-family="Arial" font-size="16" font-weight="bold" '
            f'fill="#172b45">{value:g} {unit}</text>'
        ])

    parts.extend([
        '<text x="30" y="355" font-family="Arial" font-size="12" '
        'fill="#64748b">One Caliper worker; local Fabric test network; '
        'small experimental runs.</text>',
        '</svg>'
    ])

    output = figures / filename
    output.write_text("\n".join(parts))
    print("Created:", output)

make_chart(
    "Verification-write throughput",
    "throughput", "TPS", 6,
    "caliper-throughput.svg"
)

make_chart(
    "Average verification-write latency",
    "latency", "s", 1.6,
    "caliper-latency.svg"
)

print()
print("Benchmark summary:")
for row in rows:
    print(
        f'Target {row["target"]} TPS: '
        f'{row["success"]} success, '
        f'{row["failure"]} failure, '
        f'{row["throughput"]} TPS observed, '
        f'{row["latency"]} s average latency'
    )
