
# IOT23_ENV_CONFIGURATION
import os as _config_os
from pathlib import Path as _ConfigPath
from dotenv import load_dotenv as _load_dotenv
_load_dotenv(_ConfigPath(__file__).resolve().parents[2] / '.env')


import os
import json
import time
from pathlib import Path

import pandas as pd
from pymongo import MongoClient, ASCENDING, UpdateOne


def load_csv_to_mongo(
    csv_path: Path,
    mongo_uri: str = _config_os.environ['MONGO_URI'],
    db_name: str = "iot23_db",
    collection_name: str = "network_flows",
    batch_size: int = 5000,
) -> None:

    if not csv_path.exists():
        raise FileNotFoundError(
            f"File not found: {csv_path}"
        )

    # Verification du fichier CSV
    columns = pd.read_csv(csv_path, nrows=0).columns

    for column in ["record_id", "source_file", "label"]:
        if column not in columns:
            raise ValueError(
                f"Missing column: {column}"
            )

    start = time.perf_counter()

    total_processed = 0
    total_inserted = 0
    total_existing = 0

    with MongoClient(
        mongo_uri,
        serverSelectionTimeoutMS=5000
    ) as client:

        client.admin.command("ping")
        print("Connexion MongoDB : OK")

        col = client[db_name][collection_name]

        col.create_index(
            [("source_file", ASCENDING)]
        )

        col.create_index(
            [("label", ASCENDING)]
        )

        col.create_index(
            [("record_id", ASCENDING)],
            unique=True
        )

        for chunk in pd.read_csv(
            csv_path,
            chunksize=batch_size,
            low_memory=False,
            dtype={"record_id": str}
        ):

            chunk = chunk.astype(object).where(
                pd.notna(chunk),
                None
            )

            operations = []

            for record in chunk.to_dict(
                orient="records"
            ):

                record_id = record.get("record_id")

                if not record_id:
                    raise ValueError("Missing record_id")

                operations.append(
                    UpdateOne(
                        {"record_id": record_id},
                        {"$setOnInsert": record},
                        upsert=True
                    )
                )

            if operations:

                result = col.bulk_write(
                    operations,
                    ordered=False
                )

                total_processed += len(operations)
                total_inserted += result.upserted_count
                total_existing += result.matched_count

                print(
                    f"Processed: {total_processed} | "
                    f"Inserted: {total_inserted} | "
                    f"Existing: {total_existing}"
                )

        total_documents = col.count_documents({})

    elapsed = time.perf_counter() - start

    report = {
        "database": db_name,
        "collection": collection_name,
        "source_csv": str(csv_path),
        "processed_flows": total_processed,
        "inserted_documents": total_inserted,
        "existing_documents": total_existing,
        "total_documents": total_documents,
        "batch_size": batch_size,
        "execution_time_seconds": round(elapsed, 4),
        "rows_per_second": round(
            total_processed / elapsed, 2
        ) if elapsed > 0 else 0,
    }

    report_path = Path(
        "reports/mongo_import_metrics.json"
    )

    report_path.parent.mkdir(
        parents=True,
        exist_ok=True
    )

    report_path.write_text(
        json.dumps(report, indent=4),
        encoding="utf-8"
    )

    print("\n--- MongoDB Import completed ---")
    print(f"Processed: {total_processed}")
    print(f"Inserted: {total_inserted}")
    print(f"Existing: {total_existing}")
    print(f"Total documents: {total_documents}")
    print(f"Execution time: {elapsed:.2f} seconds")
    print(f"Report: {report_path}")


if __name__ == "__main__":

    cleaned_file = Path(
        "data/cleaned/iot23_full_clean.csv"
    )

    uri = _config_os.environ['MONGO_URI']

    load_csv_to_mongo(
        cleaned_file,
        mongo_uri=uri
    )
