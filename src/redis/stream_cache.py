
# IOT23_ENV_CONFIGURATION
import os as _config_os
from pathlib import Path as _ConfigPath
from dotenv import load_dotenv as _load_dotenv
_load_dotenv(_ConfigPath(__file__).resolve().parents[2] / '.env')


import os
import json
import time
from pathlib import Path
from collections import Counter

import pandas as pd
import redis


def stream_to_redis(
    csv_path: Path,
    host: str = "localhost",
    port: int = 6379,
    batch_size: int = 5000,
):

    if not csv_path.exists():
        raise FileNotFoundError(
            f"File not found: {csv_path}"
        )

    required_columns = [
        "id.orig_h",
        "label",
        "ts",
        "source_file",
    ]

    columns = pd.read_csv(csv_path, nrows=0).columns

    for column in required_columns:
        if column not in columns:
            raise ValueError(
                f"Missing column: {column}"
            )

    start = time.perf_counter()

    total_processed = 0
    invalid_timestamps = 0

    ip_counts = Counter()
    malicious_ip_counts = Counter()
    label_counts = Counter()
    hourly_counts = Counter()
    hourly_malicious = Counter()
    capture_counts = Counter()

    r = redis.Redis(
        password=_config_os.environ["REDIS_PASSWORD"],
        host=host,
        port=port,
        db=0,
        decode_responses=True,
        socket_connect_timeout=5,
    )

    try:

        r.ping()
        print("Connexion Redis : OK")

        # Lecture des donnees par lots
        for chunk in pd.read_csv(
            csv_path,
            chunksize=batch_size,
            usecols=required_columns,
            dtype={
                "id.orig_h": str,
                "label": str,
                "source_file": str,
            }
        ):

            total_processed += len(chunk)

            # Nombre de flux par adresse IP
            ip_counts.update(
                chunk["id.orig_h"].dropna()
            )

            # Distribution Benign / Malicious
            label_counts.update(
                chunk["label"].dropna()
            )

            # Nombre de flux par capture
            capture_counts.update(
                chunk["source_file"].dropna()
            )

            malicious = chunk["label"].eq(
                "Malicious"
            )

            # IP sources des flux malveillants
            malicious_ip_counts.update(
                chunk.loc[
                    malicious, "id.orig_h"
                ].dropna()
            )

            # Conversion timestamp Unix vers UTC
            timestamps = pd.to_datetime(
                pd.to_numeric(
                    chunk["ts"],
                    errors="coerce"
                ),
                unit="s",
                utc=True,
                errors="coerce",
            )

            invalid_timestamps += int(
                timestamps.isna().sum()
            )

            # Fenetres temporelles d'une heure
            hours = timestamps.dt.strftime(
                "%Y-%m-%dT%H:00:00Z"
            )

            hourly_counts.update(
                hours.dropna()
            )

            hourly_malicious.update(
                hours[malicious].dropna()
            )

            print(
                f"Processed flows: {total_processed}"
            )

        if total_processed == 0:
            raise ValueError("Empty CSV file")

        # Structures Redis utilisees
        statistics = {
            "iot23:stats:labels": label_counts,
            "iot23:stats:ip_flows": ip_counts,
            "iot23:stats:malicious_ips": malicious_ip_counts,
            "iot23:stats:hourly": hourly_counts,
            "iot23:stats:hourly_malicious": hourly_malicious,
            "iot23:stats:captures": capture_counts,
        }

        # Remplacement atomique des statistiques.
        # Relancer le script ne double pas les compteurs.
        with r.pipeline(transaction=True) as pipe:

            for key, counter in statistics.items():

                pipe.delete(key)

                items = list(counter.items())

                for i in range(0, len(items), batch_size):

                    mapping = dict(
                        items[i:i + batch_size]
                    )

                    if mapping:
                        pipe.hset(
                            key,
                            mapping=mapping
                        )

            pipe.set(
                "iot23:stats:total_flows",
                total_processed
            )

            pipe.set(
                "iot23:stats:invalid_timestamps",
                invalid_timestamps
            )

            pipe.execute()

        elapsed = time.perf_counter() - start

        # Benchmark des lectures Redis
        query_start = time.perf_counter()

        redis_labels = {
            key: int(value)
            for key, value in r.hgetall(
                "iot23:stats:labels"
            ).items()
        }

        label_query_time = (
            time.perf_counter() - query_start
        )

        query_start = time.perf_counter()

        redis_total = int(
            r.get("iot23:stats:total_flows")
        )

        total_query_time = (
            time.perf_counter() - query_start
        )

        # Verification de la coherence
        if redis_total != total_processed:
            raise ValueError(
                "Redis total does not match CSV total"
            )

        if redis_labels != dict(label_counts):
            raise ValueError(
                "Redis label counts do not match"
            )

        report = {
            "source_csv": str(csv_path),
            "processed_flows": total_processed,
            "total_flows_redis": redis_total,
            "label_distribution": redis_labels,
            "unique_source_ips": len(ip_counts),
            "unique_malicious_source_ips": len(
                malicious_ip_counts
            ),
            "number_of_captures": len(capture_counts),
            "time_windows": len(hourly_counts),
            "window_size": "1 hour",
            "timezone": "UTC",
            "invalid_timestamps": invalid_timestamps,
            "execution_time_seconds": round(
                elapsed, 4
            ),
            "flows_per_second": round(
                total_processed / elapsed, 2
            ) if elapsed > 0 else 0,
            "label_query_seconds": round(
                label_query_time, 6
            ),
            "total_query_seconds": round(
                total_query_time, 6
            ),
            "top_10_source_ips": [
                {"ip": ip, "count": count}
                for ip, count in ip_counts.most_common(10)
            ],
            "top_10_malicious_ips": [
                {"ip": ip, "count": count}
                for ip, count in
                malicious_ip_counts.most_common(10)
            ],
        }

        report_path = Path(
            "reports/redis_metrics.json"
        )

        report_path.parent.mkdir(
            parents=True,
            exist_ok=True
        )

        report_path.write_text(
            json.dumps(
                report,
                indent=4,
                ensure_ascii=False
            ),
            encoding="utf-8"
        )

        print("\n--- Redis processing completed ---")
        print(f"Processed flows: {total_processed}")
        print(f"Redis total: {redis_total}")
        print(f"Labels: {redis_labels}")
        print(f"Unique source IPs: {len(ip_counts)}")
        print(f"Time windows: {len(hourly_counts)}")
        print(f"Invalid timestamps: {invalid_timestamps}")
        print(f"Execution time: {elapsed:.2f} seconds")
        print(f"Report: {report_path}")

    finally:

        r.close()


if __name__ == "__main__":

    cleaned_file = Path(
        "data/cleaned/iot23_full_clean.csv"
    )

    stream_to_redis(
        csv_path=cleaned_file,
        host=os.getenv(
            "REDIS_HOST",
            "localhost"
        ),
        port=int(
            os.getenv("REDIS_PORT", "6379")
        ),
        batch_size=5000,
    )
