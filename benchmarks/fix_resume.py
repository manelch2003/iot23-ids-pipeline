
from pathlib import Path
import ast

path = Path(__file__).with_name(
    "benchmark_pipeline.py"
)

code = path.read_text(encoding="utf-8-sig")

if "Resuming benchmark:" in code:
    print("Resume correction already installed.")
    raise SystemExit(0)

old = "    results = []"

new = """
    raw_path = REPORTS / "benchmark_raw_results.csv"

    if raw_path.exists():

        previous = pd.read_csv(raw_path)

        results = previous.to_dict(
            orient="records"
        )

        print(
            f"Resuming benchmark: "
            f"{len(results)} completed experiments"
        )

    else:

        results = []

    completed = {
        (
            row["system"],
            int(row["volume"]),
            int(row["repetition"])
        )
        for row in results
        if str(row["verified"]).lower() == "true"
    }
""".rstrip()

if code.count(old) != 1:
    raise ValueError(
        "Cannot locate results initialization."
    )

code = code.replace(old, new, 1)

marker = 'f"Benchmarking {name}..."'

lines = code.splitlines(keepends=True)

position = None

for i, line in enumerate(lines):

    if marker in line:

        position = i - 1

        while position >= 0:

            if lines[position].strip() == "print(":
                break

            position -= 1

        break

if position is None or position < 0:
    raise ValueError(
        "Cannot locate benchmark loop."
    )

indent = " " * (
    len(lines[position])
    - len(lines[position].lstrip())
)

resume_code = """
experiment_key = (
    name,
    volume,
    repetition
)

if experiment_key in completed:

    print(f"Skipping {name}: already completed")

    continue

"""

formatted = "".join(
    indent + line + "\n" if line else "\n"
    for line in resume_code.splitlines()
)

lines.insert(position, formatted)

updated_code = "".join(lines)

# Verification avant modification du fichier
ast.parse(updated_code)

path.write_text(
    updated_code,
    encoding="utf-8"
)

print("Benchmark resume correction installed.")
print("Syntax verification: OK")
