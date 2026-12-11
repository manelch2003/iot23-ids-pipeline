
import argparse
import hashlib
import ipaddress
import json
import time
from pathlib import Path
from collections import Counter

import pandas as pd


RAW_DIR = Path(
    r"C:\Users\ADEL\Downloads\iot_23_datasets_small"
)

OUTPUT_CSV = Path("data/cleaned/iot23_full_clean.csv")
REPORT_PATH = Path("reports/quality_iot23.json")

CHUNK_SIZE = 100_000

NUMERIC_COLUMNS = [
    "ts",
    "id.orig_p",
    "id.resp_p",
    "duration",
    "orig_bytes",
    "resp_bytes",
    "missed_bytes",
    "orig_pkts",
    "orig_ip_bytes",
    "resp_pkts",
    "resp_ip_bytes",
]

OUTPUT_COLUMNS = [
    "ts",
    "uid",
    "id.orig_h",
    "id.orig_p",
    "id.resp_h",
    "id.resp_p",
    "proto",
    "service",
    "duration",
    "orig_bytes",
    "resp_bytes",
    "conn_state",
    "local_orig",
    "local_resp",
    "missed_bytes",
    "history",
    "orig_pkts",
    "orig_ip_bytes",
    "resp_pkts",
    "resp_ip_bytes",
    "tunnel_parents",
    "label",
    "detailed_label",
    "source_file",
    "record_id",
]


def normalize_label(value):

    value = str(value).strip().lower()

    if value == "benign":
        return "Benign"

    if value == "malicious":
        return "Malicious"

    return "unknown"


def valid_ip(value):

    try:
        ipaddress.ip_address(str(value).strip())
        return True

    except ValueError:
        return False


def read_zeek_chunks(
    file_path,
    chunksize,
    stats,
    max_rows=None
):

    fields = None
    rows = []
    file_rows = 0

    with file_path.open(
        "r",
        encoding="utf-8",
        errors="replace"
    ) as file:

        for line_number, line in enumerate(
            file,
            start=1
        ):

            if line.startswith("#fields"):

                fields = line.strip().split()[1:]

                continue

            if line.startswith("#") or not line.strip():
                continue

            if max_rows is not None and file_rows >= max_rows:
                break

            stats["raw_rows"] += 1
            file_rows += 1

            if fields is None:

                raise ValueError(
                    f"Zeek header not found: {file_path}"
                )

            values = line.strip().split(
                maxsplit=len(fields) - 1
            )

            if len(values) != len(fields):

                stats["malformed_rows"] += 1
                continue

            record = dict(zip(fields, values))

            record["_source_row"] = line_number

            rows.append(record)

            if len(rows) >= chunksize:

                yield pd.DataFrame(rows)
                rows = []

        if rows:

            yield pd.DataFrame(rows)


def read_csv_chunks(
    file_path,
    chunksize,
    stats,
    max_rows=None
):

    offset = 0

    for chunk in pd.read_csv(
        file_path,
        chunksize=chunksize,
        low_memory=False,
        dtype=str,
        nrows=max_rows
    ):

        stats["raw_rows"] += len(chunk)

        chunk["_source_row"] = range(
            offset + 1,
            offset + len(chunk) + 1
        )

        offset += len(chunk)

        yield chunk


def clean_chunk(chunk, source_file, stats):

    # Normalisation des noms de colonnes
    chunk.columns = [
        str(col).strip().lower().replace(" ", "_")
        for col in chunk.columns
    ]

    chunk = chunk.rename(columns={
        "id_orig_h": "id.orig_h",
        "id_resp_h": "id.resp_h",
        "id_orig_p": "id.orig_p",
        "id_resp_p": "id.resp_p",
        "orig_h": "id.orig_h",
        "resp_h": "id.resp_h",
        "detailed-label": "detailed_label",
    })

    # Verification des colonnes essentielles
    required_columns = [
        "id.orig_h",
        "id.resp_h",
        "label"
    ]

    for col in required_columns:

        if col not in chunk.columns:

            raise ValueError(
                f"Missing column {col} in {source_file}"
            )

    # Gestion des valeurs manquantes
    chunk = chunk.replace(
        ["-", "(empty)", "", "NA", "NaN", "null"],
        pd.NA
    )

    # Conversion des colonnes numeriques
    for col in NUMERIC_COLUMNS:

        if col in chunk.columns:

            chunk[col] = pd.to_numeric(
                chunk[col],
                errors="coerce"
            )

    # Comptage des valeurs manquantes
    for col, count in chunk.isna().sum().items():

        if col != "_source_row":

            stats["null_counts"][col] += int(count)

    # Normalisation des labels
    chunk["label"] = chunk["label"].apply(
        normalize_label
    )

    # Validation des adresses IP
    ip_mask = (
        chunk["id.orig_h"].apply(valid_ip)
        & chunk["id.resp_h"].apply(valid_ip)
    )

    stats["invalid_ip_rows"] += int(
        (~ip_mask).sum()
    )

    chunk = chunk.loc[ip_mask].copy()

    # Suppression des labels inconnus
    label_mask = chunk["label"].isin(
        ["Benign", "Malicious"]
    )

    stats["unknown_label_rows"] += int(
        (~label_mask).sum()
    )

    chunk = chunk.loc[label_mask].copy()

    # Suppression des doublons dans le chunk
    before = len(chunk)

    chunk = chunk.drop_duplicates(
        subset=[
            col for col in chunk.columns
            if col != "_source_row"
        ]
    ).copy()

    stats["dropped_duplicates"] += (
        before - len(chunk)
    )

    # Provenance des donnees
    chunk["source_file"] = source_file

    # Identifiant stable pour MongoDB et Neo4j
    chunk["record_id"] = [

        hashlib.sha256(
            f"{source_file}|{row_number}".encode("utf-8")
        ).hexdigest()

        for row_number in chunk["_source_row"]
    ]

    # Distribution des labels apres nettoyage
    for label, count in (
        chunk["label"].value_counts().items()
    ):

        stats["label_counts"][label] += int(count)

    # Uniformisation du schema
    for col in OUTPUT_COLUMNS:

        if col not in chunk.columns:

            chunk[col] = pd.NA

    chunk = chunk[OUTPUT_COLUMNS]

    stats["clean_rows"] += len(chunk)

    return chunk


def clean_iot23_dataset(
    raw_dir=RAW_DIR,
    output_csv=OUTPUT_CSV,
    report_path=REPORT_PATH,
    chunksize=CHUNK_SIZE,
    max_rows_per_file=None
):

    start = time.perf_counter()

    if not raw_dir.exists():

        raise FileNotFoundError(
            f"Directory not found: {raw_dir}"
        )

    if chunksize <= 0:
        raise ValueError("chunksize must be positive.")

    if max_rows_per_file is not None and max_rows_per_file <= 0:
        raise ValueError("max_rows_per_file must be positive.")

    # Recherche recursive des fichiers IoT-23
    files = sorted(

        file for file in raw_dir.rglob("*")

        if file.is_file()

        and (

            file.name.endswith("conn.log.labeled")

            or file.name.endswith("conn-log.labeled")

            or file.suffix.lower() == ".csv"
        )
    )

    if not files:

        raise FileNotFoundError(
            f"No IoT-23 files found in {raw_dir}"
        )

    if output_csv.resolve() in [
        file.resolve() for file in files
    ]:
        raise ValueError(
            "Output CSV must not be inside the input files."
        )

    print(f"Number of files found: {len(files)}")

    output_csv.parent.mkdir(
        parents=True,
        exist_ok=True
    )

    report_path.parent.mkdir(
        parents=True,
        exist_ok=True
    )

    temporary_csv = output_csv.with_suffix(".tmp")

    stats = {

        "raw_rows": 0,

        "clean_rows": 0,

        "malformed_rows": 0,

        "invalid_ip_rows": 0,

        "unknown_label_rows": 0,

        "dropped_duplicates": 0,

        "null_counts": Counter(),

        "label_counts": Counter(),
    }

    processed_files = []

    file_statistics = []

    first_chunk = True

    try:

        for file_path in files:

            source_file = file_path.relative_to(
                raw_dir
            ).as_posix()

            raw_before = stats["raw_rows"]
            clean_before = stats["clean_rows"]

            print(f"\nProcessing: {source_file}")

            if file_path.suffix.lower() == ".csv":

                reader = read_csv_chunks(
                    file_path,
                    chunksize,
                    stats,
                    max_rows_per_file
                )

            else:

                reader = read_zeek_chunks(
                    file_path,
                    chunksize,
                    stats,
                    max_rows_per_file
                )

            for chunk in reader:

                cleaned = clean_chunk(
                    chunk,
                    source_file,
                    stats
                )

                if cleaned.empty:

                    continue

                cleaned.to_csv(
                    temporary_csv,
                    mode="w" if first_chunk else "a",
                    index=False,
                    header=first_chunk
                )

                first_chunk = False

                print(
                    f"Clean rows: {stats['clean_rows']}"
                )

            processed_files.append(source_file)

            file_statistics.append({

                "source_file": source_file,

                "raw_rows": (
                    stats["raw_rows"] - raw_before
                ),

                "clean_rows": (
                    stats["clean_rows"] - clean_before
                ),
            })

        if first_chunk:

            raise ValueError(
                "No valid flows found. Check the file format."
            )

        temporary_csv.replace(output_csv)

    except Exception:

        temporary_csv.unlink(missing_ok=True)

        raise

    elapsed = time.perf_counter() - start

    raw_rows = stats["raw_rows"]

    clean_rows = stats["clean_rows"]

    report = {

        "dataset": "IoT-23",

        "number_of_files": len(processed_files),

        "processed_files": processed_files,

        "file_statistics": file_statistics,

        "max_rows_per_file": max_rows_per_file,

        "raw_rows": raw_rows,

        "clean_rows": clean_rows,

        "malformed_rows": stats["malformed_rows"],

        "invalid_ip_rows": stats["invalid_ip_rows"],

        "unknown_label_rows": stats["unknown_label_rows"],

        "dropped_duplicates_in_chunks": (
            stats["dropped_duplicates"]
        ),

        "retention_ratio": round(
            clean_rows / raw_rows, 4
        ) if raw_rows else 0,

        "null_counts": dict(
            stats["null_counts"]
        ),

        "label_distribution": dict(
            stats["label_counts"]
        ),

        "execution_time_seconds": round(
            elapsed, 4
        ),

        "rows_per_second": round(
            raw_rows / elapsed, 2
        ) if elapsed else 0,

        "output_file": str(output_csv),
    }

    report_path.write_text(

        json.dumps(
            report,
            indent=4,
            ensure_ascii=False
        ),

        encoding="utf-8"
    )

    print("\n--- Cleaning completed ---")

    print(f"Files processed: {len(processed_files)}")

    print(f"Raw rows: {raw_rows}")

    print(f"Clean rows: {clean_rows}")

    print(
        f"Duplicates removed: "
        f"{stats['dropped_duplicates']}"
    )

    print(
        f"Malformed rows: "
        f"{stats['malformed_rows']}"
    )

    print(
        f"Labels: {dict(stats['label_counts'])}"
    )

    print(
        f"Execution time: {elapsed:.2f} seconds"
    )

    print(f"Clean CSV: {output_csv}")

    print(f"Quality report: {report_path}")


if __name__ == "__main__":

    parser = argparse.ArgumentParser(
        description="IoT-23 data cleaning pipeline"
    )

    parser.add_argument(
        "--raw",
        type=Path,
        default=RAW_DIR
    )

    parser.add_argument(
        "--output",
        type=Path,
        default=OUTPUT_CSV
    )

    parser.add_argument(
        "--report",
        type=Path,
        default=REPORT_PATH
    )

    parser.add_argument(
        "--chunksize",
        type=int,
        default=CHUNK_SIZE
    )

    parser.add_argument(
        "--max-rows-per-file",
        type=int,
        default=None
    )

    args = parser.parse_args()

    clean_iot23_dataset(

        raw_dir=args.raw,

        output_csv=args.output,

        report_path=args.report,

        chunksize=args.chunksize,

        max_rows_per_file=args.max_rows_per_file
    )
