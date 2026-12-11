
# IOT23_ENV_CONFIGURATION
import os as _config_os
from pathlib import Path as _ConfigPath
from dotenv import load_dotenv as _load_dotenv
_load_dotenv(_ConfigPath(__file__).resolve().parents[1] / '.env')


import os
import json
import time
import uuid
import statistics

from pathlib import Path
from collections import Counter

import pandas as pd
import redis

from pymongo import MongoClient, ASCENDING
from neo4j import GraphDatabase


# ==========================================
# CONFIGURATION
# ==========================================

ROOT = Path(__file__).resolve().parents[1]

CSV_PATH = (
    ROOT / "data/cleaned/iot23_full_clean.csv"
)

REPORTS = ROOT / "reports"

VOLUMES = [
    10000,
    50000,
    100000,
    173114
]

REPETITIONS = 3

BATCH_SIZE = 1000

RANDOM_STATE = 42

RUN_ID = uuid.uuid4().hex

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
# OUTILS
# ==========================================

def batches(rows, size=BATCH_SIZE):

    for i in range(0, len(rows), size):

        yield rows[i:i + size]


def require(condition, message):

    if not condition:

        raise AssertionError(message)


def create_result(
    system,
    volume,
    repetition,
    elapsed,
    query_time,
    verified
):

    return {

        "system": system,

        "volume": volume,

        "repetition": repetition,

        "execution_time_seconds": elapsed,

        "flows_per_second": (
            volume / elapsed
            if elapsed > 0 else 0
        ),

        "query_time_ms": query_time * 1000,

        "verified": verified
    }


# ==========================================
# BENCHMARK MONGODB
# ==========================================

def benchmark_mongo(
    client,
    rows,
    repetition
):

    volume = len(rows)

    db = client["iot23_benchmark"]

    collection_name = (
        f"flows_{RUN_ID}"
    )

    col = db[collection_name]

    expected = dict(
        Counter(row["label"] for row in rows)
    )

    try:

        start = time.perf_counter()

        col.create_index(
            [("record_id", ASCENDING)],
            unique=True
        )

        col.create_index(
            [("label", ASCENDING)]
        )

        col.create_index(
            [("source_file", ASCENDING)]
        )

        for batch in batches(rows):

            documents = [
                dict(row)
                for row in batch
            ]

            col.insert_many(
                documents,
                ordered=False
            )

        elapsed = (
            time.perf_counter() - start
        )

        query_start = time.perf_counter()

        labels = {

            item["_id"]: item["count"]

            for item in col.aggregate([

                {
                    "$group": {

                        "_id": "$label",

                        "count": {"$sum": 1}
                    }
                }
            ])
        }

        query_time = (
            time.perf_counter() - query_start
        )

        total = col.count_documents({})

        require(
            total == volume,
            "MongoDB count mismatch"
        )

        require(
            labels == expected,
            "MongoDB label mismatch"
        )

        return create_result(

            "MongoDB",

            volume,

            repetition,

            elapsed,

            query_time,

            True
        )

    finally:

        # Suppression uniquement de la
        # collection temporaire du benchmark.

        db.drop_collection(collection_name)


# ==========================================
# BENCHMARK NEO4J
# ==========================================

def benchmark_neo4j(
    driver,
    rows,
    repetition
):

    volume = len(rows)

    expected = dict(
        Counter(row["label"] for row in rows)
    )

    query = """
    UNWIND $rows AS row

    MERGE (src:BenchHost {
        run_id: $run_id,
        ip: row.src
    })

    MERGE (dst:BenchHost {
        run_id: $run_id,
        ip: row.dst
    })

    MERGE (f:BenchFlow {
        run_id: $run_id,
        flow_id: row.flow_id
    })

    SET f.label = row.label,
        f.source_file = row.source_file,
        f.timestamp = row.timestamp,
        f.protocol = row.protocol,
        f.duration = row.duration,
        f.dst_port = row.dst_port

    MERGE (src)-[:BENCH_ORIGINATED]->(f)

    MERGE (f)-[:BENCH_DESTINED_TO]->(dst)
    """

    graph_rows = [

        {

            "src": row["id.orig_h"],

            "dst": row["id.resp_h"],

            "flow_id": row["record_id"],

            "label": row["label"],

            "source_file": row["source_file"],

            "timestamp": row["ts"],

            "protocol": row["proto"],

            "duration": row["duration"],

            "dst_port": row["id.resp_p"]
        }

        for row in rows
    ]

    with driver.session(
        database="neo4j"
    ) as session:

        try:

            start = time.perf_counter()

            session.run("""
                CREATE CONSTRAINT
                benchmark_host_unique
                IF NOT EXISTS

                FOR (h:BenchHost)

                REQUIRE (
                    h.run_id, h.ip
                ) IS UNIQUE
            """).consume()

            session.run("""
                CREATE CONSTRAINT
                benchmark_flow_unique
                IF NOT EXISTS

                FOR (f:BenchFlow)

                REQUIRE (
                    f.run_id, f.flow_id
                ) IS UNIQUE
            """).consume()

            for batch in batches(graph_rows):

                session.run(

                    query,

                    rows=batch,

                    run_id=RUN_ID

                ).consume()

            elapsed = (
                time.perf_counter() - start
            )

            query_start = time.perf_counter()

            labels = {

                row["label"]: row["count"]

                for row in session.run("""

                    MATCH (f:BenchFlow {
                        run_id: $run_id
                    })

                    RETURN f.label AS label,
                           count(f) AS count

                """, run_id=RUN_ID)
            }

            query_time = (
                time.perf_counter()
                - query_start
            )

            total = session.run("""

                MATCH (f:BenchFlow {
                    run_id: $run_id
                })

                RETURN count(f) AS total

            """, run_id=RUN_ID).single()["total"]

            relationships = session.run("""

                MATCH (f:BenchFlow {
                    run_id: $run_id
                })-[r]-()

                RETURN count(r) AS total

            """, run_id=RUN_ID).single()["total"]

            require(

                total == volume,

                "Neo4j count mismatch"
            )

            require(

                relationships == 2 * volume,

                "Neo4j relationship mismatch"
            )

            require(

                labels == expected,

                "Neo4j label mismatch"
            )

            return create_result(

                "Neo4j",

                volume,

                repetition,

                elapsed,

                query_time,

                True
            )

        finally:

            # Nettoyage par lots.
            # Les noeuds Host et Flow du projet
            # principal ne sont pas modifies.

            for node_label in [

                "BenchFlow",

                "BenchHost"
            ]:

                while True:

                    result = session.run(f"""

                        MATCH (n:{node_label} {{
                            run_id: $run_id
                        }})

                        WITH n LIMIT 5000

                        DETACH DELETE n

                        RETURN count(*) AS deleted

                    """, run_id=RUN_ID).single()

                    if result["deleted"] == 0:

                        break


# ==========================================
# BENCHMARK REDIS
# ==========================================

def benchmark_redis(
    client,
    rows,
    repetition
):

    volume = len(rows)

    prefix = (
        f"iot23:benchmark:{RUN_ID}"
    )

    keys = {

        "labels": f"{prefix}:labels",

        "ips": f"{prefix}:ips",

        "malicious_ips": f"{prefix}:malicious_ips",

        "captures": f"{prefix}:captures",

        "hourly": f"{prefix}:hourly",

        "hourly_malicious": (
            f"{prefix}:hourly_malicious"
        ),

        "total": f"{prefix}:total",

        "invalid_timestamps": (
            f"{prefix}:invalid_timestamps"
        )
    }

    expected = dict(
        Counter(row["label"] for row in rows)
    )

    try:

        start = time.perf_counter()

        frame = pd.DataFrame(rows)

        malicious = frame["label"].eq(
            "Malicious"
        )

        timestamps = pd.to_datetime(

            frame["ts"],

            unit="s",

            utc=True,

            errors="coerce"
        )

        hours = timestamps.dt.strftime(
            "%Y-%m-%dT%H:00:00Z"
        )

        statistics_data = {

            "labels": Counter(
                frame["label"]
            ),

            "ips": Counter(
                frame["id.orig_h"]
            ),

            "malicious_ips": Counter(
                frame.loc[
                    malicious, "id.orig_h"
                ]
            ),

            "captures": Counter(
                frame["source_file"]
            ),

            "hourly": Counter(
                hours.dropna()
            ),

            "hourly_malicious": Counter(
                hours[malicious].dropna()
            )
        }

        with client.pipeline(
            transaction=True
        ) as pipe:

            for name, counter in (
                statistics_data.items()
            ):

                items = list(counter.items())

                for batch in batches(items):

                    if batch:

                        pipe.hset(

                            keys[name],

                            mapping=dict(batch)
                        )

            pipe.set(
                keys["total"],
                volume
            )

            pipe.set(
                keys["invalid_timestamps"],
                int(timestamps.isna().sum())
            )

            pipe.execute()

        elapsed = (
            time.perf_counter() - start
        )

        query_start = time.perf_counter()

        labels = {

            key: int(value)

            for key, value in client.hgetall(

                keys["labels"]

            ).items()
        }

        query_time = (
            time.perf_counter() - query_start
        )

        total = int(
            client.get(keys["total"])
        )

        require(

            total == volume,

            "Redis count mismatch"
        )

        require(

            labels == expected,

            "Redis label mismatch"
        )

        return create_result(

            "Redis",

            volume,

            repetition,

            elapsed,

            query_time,

            True
        )

    finally:

        # Suppression uniquement des cles
        # temporaires du benchmark.

        client.delete(
            *keys.values()
        )


# ==========================================
# EXECUTION DES BENCHMARKS
# ==========================================

def main():

    start = time.perf_counter()

    REPORTS.mkdir(
        parents=True,
        exist_ok=True
    )

    print("\n--- IoT-23 Scalability Benchmark ---")

    print(f"Run ID: {RUN_ID}")

    print("Loading dataset...")

    df = pd.read_csv(

        CSV_PATH,

        low_memory=False,

        dtype={"record_id": str}
    )

    require(

        df["record_id"].notna().all(),

        "Missing record_id"
    )

    require(

        df["record_id"].is_unique,

        "Duplicate record_id"
    )

    require(

        df["label"].isin([
            "Benign", "Malicious"
        ]).all(),

        "Invalid labels"
    )

    require(

        df[[
            "id.orig_h",
            "id.resp_h",
            "source_file"
        ]].notna().all().all(),

        "Missing essential fields"
    )

    # Melange reproductible des donnees.
    # Tous les volumes utilisent le meme ordre.

    df = df.sample(

        frac=1,

        random_state=RANDOM_STATE

    ).reset_index(drop=True)

    volumes = [

        value

        for value in VOLUMES

        if value <= len(df)
    ]

    require(

        bool(volumes),

        "Not enough data for benchmark"
    )

    mongo_client = MongoClient(

        MONGO_URI,

        serverSelectionTimeoutMS=5000
    )

    neo_driver = GraphDatabase.driver(

        NEO4J_URI,

        auth=(
            NEO4J_USER,
            NEO4J_PASSWORD
        )
    )

    redis_client = redis.Redis(

        password=_config_os.environ["REDIS_PASSWORD"],
        host=REDIS_HOST,

        port=REDIS_PORT,

        decode_responses=True,

        socket_connect_timeout=5,

        socket_timeout=30
    )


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

    try:

        mongo_client.admin.command("ping")

        neo_driver.verify_connectivity()

        redis_client.ping()

        print("MongoDB: OK")
        print("Neo4j: OK")
        print("Redis: OK")

        for volume in volumes:

            subset = df.iloc[:volume].copy()

            subset = subset.astype(object).where(

                pd.notna(subset),

                None
            )

            rows = subset.to_dict(
                orient="records"
            )

            print(
                f"\n=== Volume: {volume} flows ==="
            )

            for repetition in range(

                1,

                REPETITIONS + 1
            ):

                print(

                    f"\nRepetition "
                    f"{repetition}/{REPETITIONS}"
                )

                experiments = [

                    (
                        "MongoDB",
                        benchmark_mongo,
                        mongo_client
                    ),

                    (
                        "Neo4j",
                        benchmark_neo4j,
                        neo_driver
                    ),

                    (
                        "Redis",
                        benchmark_redis,
                        redis_client
                    )
                ]

                for name, function, client in (
                    experiments
                ):


                    experiment_key = (
                        name,
                        volume,
                        repetition
                    )

                    if experiment_key in completed:

                        print(f"Skipping {name}: already completed")

                        continue

                    print(
                        f"Benchmarking {name}...",
                        flush=True
                    )

                    result = function(

                        client,

                        rows,

                        repetition
                    )

                    results.append(result)

                    print(

                        f"{name}: "

                        f"{result['execution_time_seconds']:.3f} s | "

                        f"{result['flows_per_second']:.2f} flows/s | "

                        f"Query: {result['query_time_ms']:.3f} ms | "

                        f"PASS"
                    )

                    # Sauvegarde progressive
                    # des resultats mesures.

                    pd.DataFrame(results).to_csv(

                        REPORTS /
                        "benchmark_raw_results.csv",

                        index=False
                    )

    finally:

        mongo_client.close()

        neo_driver.close()

        redis_client.close()

    # ======================================
    # CALCUL DES STATISTIQUES
    # ======================================

    raw_results = pd.DataFrame(results)

    summary = []

    for (system, volume), group in (

        raw_results.groupby([
            "system",
            "volume"
        ])
    ):

        times = group[
            "execution_time_seconds"
        ].tolist()

        throughputs = group[
            "flows_per_second"
        ].tolist()

        query_times = group[
            "query_time_ms"
        ].tolist()

        summary.append({

            "system": system,

            "volume": int(volume),

            "repetitions": len(group),

            "mean_time_seconds": round(
                statistics.mean(times), 6
            ),

            "median_time_seconds": round(
                statistics.median(times), 6
            ),

            "std_time_seconds": round(

                statistics.stdev(times)

                if len(times) > 1 else 0,

                6
            ),

            "min_time_seconds": round(
                min(times), 6
            ),

            "max_time_seconds": round(
                max(times), 6
            ),

            "mean_flows_per_second": round(

                statistics.mean(throughputs),

                2
            ),

            "median_query_time_ms": round(

                statistics.median(query_times),

                6
            ),

            "verified": bool(
                group["verified"].all()
            )
        })

    summary_df = pd.DataFrame(summary)

    summary_path = (

        REPORTS /

        "benchmark_summary.csv"
    )

    summary_df.to_csv(

        summary_path,

        index=False
    )

    report = {

        "project": "IoT-23 Big Data IDS",

        "run_id": RUN_ID,

        "dataset_flows": len(df),

        "volumes": volumes,

        "repetitions": REPETITIONS,

        "random_state": RANDOM_STATE,

        "batch_size": BATCH_SIZE,

        "total_experiments": len(results),

        "all_verified": bool(

            raw_results["verified"].all()
        ),

        "execution_time_seconds": round(

            time.perf_counter() - start,

            4
        ),

        "methodology": {

            "mongodb": (
                "Document insertion and label aggregation"
            ),

            "neo4j": (
                "Graph construction and label aggregation"
            ),

            "redis": (
                "Statistical aggregation and hash retrieval"
            ),

            "isolation": (
                "Temporary collection, node labels "
                "and Redis keys"
            ),

            "input_preparation": (
                "CSV loading and record conversion excluded "
                "from individual processing timers"
            ),

            "query": (
                "Label distribution"
            )
        },

        "summary": summary
    }

    report_path = (

        REPORTS /

        "benchmark_scalability.json"
    )

    report_path.write_text(

        json.dumps(

            report,

            indent=4,

            ensure_ascii=False
        ),

        encoding="utf-8"
    )

    print("\n--- BENCHMARK SUMMARY ---")

    print(

        summary_df[

            [

                "system",

                "volume",

                "mean_time_seconds",

                "mean_flows_per_second",

                "median_query_time_ms",

                "verified"
            ]

        ].to_string(index=False)
    )

    print("\nBenchmark completed.")

    print(

        f"Experiments: {len(results)}"
    )

    print(

        f"All verified: "
        f"{report['all_verified']}"
    )

    print(f"Report: {report_path}")

    print(f"CSV summary: {summary_path}")


if __name__ == "__main__":

    main()
