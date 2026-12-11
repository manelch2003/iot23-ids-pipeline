
# IOT23_ENV_CONFIGURATION
import os as _config_os
from pathlib import Path as _ConfigPath
from dotenv import load_dotenv as _load_dotenv
_load_dotenv(_ConfigPath(__file__).resolve().parents[1] / '.env')


import os
import json
import time
from pathlib import Path
from collections import Counter

import pandas as pd
import redis

from pymongo import MongoClient, UpdateOne
from neo4j import GraphDatabase


ROOT = Path(__file__).resolve().parents[1]

CSV_PATH = ROOT / "data/cleaned/iot23_large_clean.csv"

REPORT_PATH = ROOT / "reports/large_scale_metrics.json"

QUALITY_PATH = ROOT / "reports/quality_large.json"

BATCH_SIZE = 1000

MONGO_URI = _config_os.environ['MONGO_URI']

NEO4J_URI = os.getenv(
    "NEO4J_URI",
    "bolt://localhost:7687"
)

NEO4J_USER = os.getenv(
    "NEO4J_USER",
    "neo4j"
)

NEO4J_PASSWORD = _config_os.environ['NEO4J_PASSWORD']

REDIS_HOST = os.getenv(
    "REDIS_HOST",
    "localhost"
)

REDIS_PORT = int(
    os.getenv("REDIS_PORT", "6379")
)


# ==========================================
# LECTURE PAR LOTS
# ==========================================

def read_chunks():

    for chunk in pd.read_csv(
        CSV_PATH,
        chunksize=BATCH_SIZE,
        low_memory=False,
        dtype={"record_id": str}
    ):

        chunk = chunk.astype(object).where(
            pd.notna(chunk),
            None
        )

        yield chunk


# ==========================================
# MONGODB - GRANDE ECHELLE
# ==========================================

def import_mongodb():

    print("\n--- MongoDB Large Scale ---")

    start = time.perf_counter()

    processed = 0
    inserted = 0
    existing = 0

    with MongoClient(
        MONGO_URI,
        serverSelectionTimeoutMS=5000
    ) as client:

        client.admin.command("ping")

        collection = client[
            "iot23_large_db"
        ]["network_flows"]

        collection.create_index(
            "record_id",
            unique=True
        )

        collection.create_index("label")

        collection.create_index("source_file")

        for chunk in read_chunks():

            operations = []

            for row in chunk.to_dict(
                orient="records"
            ):

                record_id = row.get("record_id")

                if not record_id:
                    raise ValueError(
                        "Missing record_id"
                    )

                operations.append(

                    UpdateOne(

                        {"record_id": record_id},

                        {"$setOnInsert": row},

                        upsert=True
                    )
                )

            if operations:

                result = collection.bulk_write(
                    operations,
                    ordered=False
                )

                processed += len(operations)

                inserted += result.upserted_count

                existing += result.matched_count

                if processed % 10000 == 0:

                    print(
                        f"MongoDB processed: "
                        f"{processed}"
                    )

        total = collection.count_documents({})

        labels = {

            row["_id"]: row["count"]

            for row in collection.aggregate([

                {
                    "$group": {
                        "_id": "$label",
                        "count": {"$sum": 1}
                    }
                }
            ])
        }

    elapsed = time.perf_counter() - start

    return {

        "processed_flows": processed,

        "inserted_documents": inserted,

        "existing_documents": existing,

        "total_documents": total,

        "label_distribution": labels,

        "execution_time_seconds": round(
            elapsed, 4
        ),

        "flows_per_second": round(
            processed / elapsed, 2
        )
    }


# ==========================================
# NEO4J - GRANDE ECHELLE
# ==========================================

def import_neo4j():

    print("\n--- Neo4j Large Scale ---")

    start = time.perf_counter()

    processed = 0

    query = """
    UNWIND $rows AS row

    MERGE (s:LargeHost {ip: row.src})

    MERGE (d:LargeHost {ip: row.dst})

    MERGE (f:LargeFlow {
        flow_id: row.flow_id
    })

    SET f.label = row.label,
        f.source_file = row.source_file,
        f.timestamp = row.timestamp,
        f.protocol = row.protocol,
        f.duration = row.duration,
        f.dst_port = row.dst_port

    MERGE (s)-[:LARGE_ORIGINATED]->(f)

    MERGE (f)-[:LARGE_DESTINED_TO]->(d)
    """

    with GraphDatabase.driver(

        NEO4J_URI,

        auth=(
            NEO4J_USER,
            NEO4J_PASSWORD
        )

    ) as driver:

        driver.verify_connectivity()

        with driver.session(
            database="neo4j"
        ) as session:

            session.run("""
                CREATE CONSTRAINT
                large_host_unique IF NOT EXISTS

                FOR (h:LargeHost)

                REQUIRE h.ip IS UNIQUE
            """).consume()

            session.run("""
                CREATE CONSTRAINT
                large_flow_unique IF NOT EXISTS

                FOR (f:LargeFlow)

                REQUIRE f.flow_id IS UNIQUE
            """).consume()

            for chunk in read_chunks():

                rows = []

                for row in chunk.to_dict(
                    orient="records"
                ):

                    rows.append({

                        "src": row["id.orig_h"],

                        "dst": row["id.resp_h"],

                        "flow_id": row["record_id"],

                        "label": row["label"],

                        "source_file": row["source_file"],

                        "timestamp": row["ts"],

                        "protocol": row["proto"],

                        "duration": row["duration"],

                        "dst_port": row["id.resp_p"]
                    })

                session.run(
                    query,
                    rows=rows
                ).consume()

                processed += len(rows)

                if processed % 10000 == 0:

                    print(
                        f"Neo4j processed: "
                        f"{processed}"
                    )

            hosts = session.run("""
                MATCH (h:LargeHost)
                RETURN count(h) AS total
            """).single()["total"]

            flows = session.run("""
                MATCH (f:LargeFlow)
                RETURN count(f) AS total
            """).single()["total"]

            relationships = session.run("""
                MATCH ()-[r:LARGE_ORIGINATED|
                LARGE_DESTINED_TO]->()

                RETURN count(r) AS total
            """).single()["total"]

            labels = {

                row["label"]: row["count"]

                for row in session.run("""
                    MATCH (f:LargeFlow)

                    RETURN f.label AS label,
                           count(f) AS count
                """)
            }

    elapsed = time.perf_counter() - start

    return {

        "processed_flows": processed,

        "total_hosts": hosts,

        "total_flows": flows,

        "total_relationships": relationships,

        "label_distribution": labels,

        "execution_time_seconds": round(
            elapsed, 4
        ),

        "flows_per_second": round(
            processed / elapsed, 2
        )
    }


# ==========================================
# REDIS - GRANDE ECHELLE
# ==========================================

def import_redis():

    print("\n--- Redis Large Scale ---")

    start = time.perf_counter()

    labels = Counter()

    ips = Counter()

    malicious_ips = Counter()

    captures = Counter()

    hourly = Counter()

    hourly_malicious = Counter()

    total = 0

    invalid_timestamps = 0

    for chunk in read_chunks():

        total += len(chunk)

        labels.update(
            chunk["label"].dropna()
        )

        ips.update(
            chunk["id.orig_h"].dropna()
        )

        captures.update(
            chunk["source_file"].dropna()
        )

        malicious = chunk["label"].eq(
            "Malicious"
        )

        malicious_ips.update(

            chunk.loc[
                malicious,
                "id.orig_h"
            ].dropna()
        )

        timestamps = pd.to_datetime(

            pd.to_numeric(
                chunk["ts"],
                errors="coerce"
            ),

            unit="s",

            utc=True,

            errors="coerce"
        )

        invalid_timestamps += int(
            timestamps.isna().sum()
        )

        hours = timestamps.dt.strftime(
            "%Y-%m-%dT%H:00:00Z"
        )

        hourly.update(
            hours.dropna()
        )

        hourly_malicious.update(
            hours[malicious].dropna()
        )

    client = redis.Redis(

        password=_config_os.environ["REDIS_PASSWORD"],
        host=REDIS_HOST,

        port=REDIS_PORT,

        decode_responses=True,

        socket_connect_timeout=5,

        socket_timeout=30
    )

    try:

        client.ping()

        statistics_data = {

            "labels": labels,

            "ip_flows": ips,

            "malicious_ips": malicious_ips,

            "captures": captures,

            "hourly": hourly,

            "hourly_malicious": hourly_malicious
        }

        with client.pipeline(
            transaction=True
        ) as pipe:

            for name, counts in (
                statistics_data.items()
            ):

                key = f"iot23:large:{name}"

                pipe.delete(key)

                items = list(counts.items())

                for i in range(
                    0,
                    len(items),
                    5000
                ):

                    mapping = dict(
                        items[i:i + 5000]
                    )

                    if mapping:

                        pipe.hset(
                            key,
                            mapping=mapping
                        )

            pipe.set(
                "iot23:large:total_flows",
                total
            )

            pipe.set(
                "iot23:large:invalid_timestamps",
                invalid_timestamps
            )

            pipe.execute()

        verified_total = int(

            client.get(
                "iot23:large:total_flows"
            )
        )

        verified_labels = {

            key: int(value)

            for key, value in client.hgetall(

                "iot23:large:labels"

            ).items()
        }

        if verified_total != total:

            raise ValueError(
                "Redis total mismatch"
            )

        if verified_labels != dict(labels):

            raise ValueError(
                "Redis labels mismatch"
            )

    finally:

        client.close()

    elapsed = time.perf_counter() - start

    return {

        "processed_flows": total,

        "total_flows_redis": verified_total,

        "label_distribution": verified_labels,

        "unique_source_ips": len(ips),

        "number_of_captures": len(captures),

        "time_windows": len(hourly),

        "invalid_timestamps": invalid_timestamps,

        "execution_time_seconds": round(
            elapsed, 4
        ),

        "flows_per_second": round(
            total / elapsed, 2
        )
    }


# ==========================================
# VALIDATION ET EXECUTION
# ==========================================

def main():

    start = time.perf_counter()

    if not CSV_PATH.exists():

        raise FileNotFoundError(
            f"Missing CSV: {CSV_PATH}"
        )

    if not QUALITY_PATH.exists():

        raise FileNotFoundError(
            f"Missing report: {QUALITY_PATH}"
        )

    quality = json.loads(

        QUALITY_PATH.read_text(
            encoding="utf-8"
        )
    )

    expected = quality["clean_rows"]

    expected_labels = quality[
        "label_distribution"
    ]

    # Verification du CSV avant importation

    csv_ids = set()

    csv_labels = Counter()

    csv_total = 0

    for chunk in read_chunks():

        required = [

            "record_id",

            "source_file",

            "id.orig_h",

            "id.resp_h",

            "label"
        ]

        if chunk[required].isna().any().any():

            raise ValueError(
                "Missing essential fields"
            )

        for record_id in chunk["record_id"]:

            if record_id in csv_ids:

                raise ValueError(
                    "Duplicate record_id"
                )

            csv_ids.add(record_id)

        csv_labels.update(chunk["label"])

        csv_total += len(chunk)

    if csv_total != expected:

        raise ValueError(
            "CSV count differs from quality report"
        )

    if dict(csv_labels) != expected_labels:

        raise ValueError(
            "CSV labels differ from quality report"
        )

    del csv_ids

    print("\n--- LARGE SCALE EXPERIMENT ---")

    print(f"Expected flows: {expected}")

    REPORT_PATH.parent.mkdir(
        parents=True,
        exist_ok=True
    )

    report = {

        "experiment": "IoT-23 Large Scale",

        "source_csv": str(CSV_PATH),

        "expected_flows": expected,

        "baseline_flows": 173114,

        "volume_multiplier": round(
            expected / 173114, 4
        ),

        "quality": quality,

        "status": "running"
    }

    def save_report():

        REPORT_PATH.write_text(

            json.dumps(
                report,
                indent=4,
                ensure_ascii=False
            ),

            encoding="utf-8"
        )

    save_report()

    report["mongodb"] = import_mongodb()

    save_report()

    report["neo4j"] = import_neo4j()

    save_report()

    report["redis"] = import_redis()

    save_report()

    mongo = report["mongodb"]

    neo = report["neo4j"]

    cache = report["redis"]

    counts_ok = (

        mongo["total_documents"]

        == neo["total_flows"]

        == cache["total_flows_redis"]

        == expected
    )

    labels_ok = (

        mongo["label_distribution"]

        == neo["label_distribution"]

        == cache["label_distribution"]

        == expected_labels
    )

    relationships_ok = (

        neo["total_relationships"]

        == expected * 2
    )

    report["validation"] = {

        "counts_ok": counts_ok,

        "labels_ok": labels_ok,

        "relationships_ok": relationships_ok
    }

    success = all([
        counts_ok,
        labels_ok,
        relationships_ok
    ])

    report["status"] = (
        "PASS" if success else "FAIL"
    )

    report["execution_time_seconds"] = round(

        time.perf_counter() - start,

        4
    )

    save_report()

    print("\n--- LARGE SCALE SUMMARY ---")

    print(f"Expected flows: {expected}")

    print(
        f"MongoDB: "
        f"{mongo['total_documents']}"
    )

    print(
        f"Neo4j: "
        f"{neo['total_flows']}"
    )

    print(
        f"Redis: "
        f"{cache['total_flows_redis']}"
    )

    print(
        f"Relationships: "
        f"{neo['total_relationships']}"
    )

    print(
        f"Counts consistency: {counts_ok}"
    )

    print(
        f"Labels consistency: {labels_ok}"
    )

    print(
        f"Graph consistency: {relationships_ok}"
    )

    print(
        f"Status: {report['status']}"
    )

    print(f"Report: {REPORT_PATH}")

    if not success:

        raise SystemExit(1)


if __name__ == "__main__":

    main()
