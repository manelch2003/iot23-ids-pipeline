
# IOT23_ENV_CONFIGURATION
import os as _config_os
from pathlib import Path as _ConfigPath
from dotenv import load_dotenv as _load_dotenv
_load_dotenv(_ConfigPath(__file__).resolve().parents[1] / '.env')


import os
import sys
import json
import time
import hashlib
import subprocess
from pathlib import Path
from datetime import datetime, timezone
from collections import Counter

import pandas as pd
import redis

from pymongo import MongoClient
from neo4j import GraphDatabase


# ==========================================
# 1. CONFIGURATION
# ==========================================

ROOT = Path(__file__).resolve().parents[1]

REPORTS = ROOT / "reports"

CSV_PATH = (
    ROOT / "data/cleaned/iot23_full_clean.csv"
)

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

RESULTS = []


# ==========================================
# 2. OUTILS DE TEST
# ==========================================

def require(condition, message):

    if not condition:
        raise AssertionError(message)


def run_test(name, function):

    start = time.perf_counter()

    try:

        details = function()

        status = "PASS"

        print(f"[PASS] {name}")

    except Exception as error:

        status = "FAIL"

        details = str(error)

        print(f"[FAIL] {name}: {error}")

    elapsed = time.perf_counter() - start

    RESULTS.append({

        "test": name,

        "status": status,

        "details": details,

        "execution_time_seconds": round(
            elapsed, 6
        )
    })


def load_report(filename):

    with (REPORTS / filename).open(
        encoding="utf-8"
    ) as file:

        return json.load(file)


def neo_query(driver, query):

    with driver.session(
        database="neo4j"
    ) as session:

        return [

            record.data()

            for record in session.run(query)
        ]


def fingerprint(ids):

    digest = hashlib.sha256()

    for value in sorted(ids):

        digest.update(
            str(value).encode("utf-8")
        )

        digest.update(b"\n")

    return digest.hexdigest()


# ==========================================
# 3. TESTS DU PIPELINE
# ==========================================

def main():

    start = time.perf_counter()

    REPORTS.mkdir(
        parents=True,
        exist_ok=True
    )

    print("\n====================================")
    print(" IoT-23 - PIPELINE VALIDATION")
    print("====================================\n")

    df = pd.read_csv(

        CSV_PATH,

        usecols=[
            "record_id",
            "source_file",
            "label",
            "ts"
        ],

        dtype={
            "record_id": str,
            "source_file": str
        }
    )

    expected_total = len(df)

    expected_labels = {

        str(key): int(value)

        for key, value in
        df["label"].value_counts().items()
    }

    csv_ids = set(df["record_id"])

    print(f"Expected flows: {expected_total}")
    print(f"Expected labels: {expected_labels}\n")

    mongo_client = MongoClient(

        MONGO_URI,

        serverSelectionTimeoutMS=5000
    )

    collection = mongo_client[
        "iot23_db"
    ]["network_flows"]

    driver = GraphDatabase.driver(

        NEO4J_URI,

        auth=(
            NEO4J_USER,
            NEO4J_PASSWORD
        )
    )

    r = redis.Redis(

        password=_config_os.environ["REDIS_PASSWORD"],
        host=REDIS_HOST,

        port=REDIS_PORT,

        decode_responses=True,

        socket_connect_timeout=5,

        socket_timeout=10
    )

    # ======================================
    # TEST 1 : CONNEXION MONGODB
    # ======================================

    def test_mongo_connection():

        mongo_client.admin.command("ping")

        return "MongoDB connected"

    # ======================================
    # TEST 2 : CONNEXION NEO4J
    # ======================================

    def test_neo4j_connection():

        driver.verify_connectivity()

        return "Neo4j connected"

    # ======================================
    # TEST 3 : CONNEXION REDIS
    # ======================================

    def test_redis_connection():

        require(
            r.ping(),
            "Redis connection failed"
        )

        return "Redis connected"

    # ======================================
    # TEST 4 : QUALITE DU CSV
    # ======================================

    def test_csv_quality():

        require(
            expected_total > 0,
            "Empty CSV"
        )

        require(

            not df["record_id"].isna().any(),

            "Missing record_id"
        )

        require(

            df["record_id"].is_unique,

            "Duplicate record_id"
        )

        require(

            not df["source_file"].isna().any(),

            "Missing provenance"
        )

        require(

            df["label"].isin([
                "Benign",
                "Malicious"
            ]).all(),

            "Invalid labels"
        )

        quality = load_report(
            "quality_iot23.json"
        )

        require(

            quality["clean_rows"]
            == expected_total,

            "Quality report count mismatch"
        )

        require(

            quality["label_distribution"]
            == expected_labels,

            "Quality report label mismatch"
        )

        return {

            "total_flows": expected_total,

            "unique_ids": len(csv_ids),

            "captures": int(
                df["source_file"].nunique()
            )
        }

    # ======================================
    # TEST 5 : COHERENCE DES VOLUMES
    # ======================================

    def test_total_counts():

        mongo_total = collection.count_documents({})

        graph_total = neo_query(

            driver,

            """
            MATCH (f:Flow)
            RETURN count(f) AS total
            """

        )[0]["total"]

        redis_total = int(

            r.get("iot23:stats:total_flows")
        )

        require(

            mongo_total
            == graph_total
            == redis_total
            == expected_total,

            "Flow counts differ between systems"
        )

        return {

            "csv": expected_total,

            "mongodb": mongo_total,

            "neo4j": graph_total,

            "redis": redis_total
        }

    # ======================================
    # TEST 6 : UNICITE MONGODB
    # ======================================

    def test_mongo_unique_ids():

        duplicates = list(

            collection.aggregate([

                {
                    "$group": {
                        "_id": "$record_id",
                        "count": {"$sum": 1}
                    }
                },

                {
                    "$match": {
                        "count": {"$gt": 1}
                    }
                },

                {"$limit": 1}
            ])
        )

        require(

            not duplicates,

            "Duplicate MongoDB record_id"
        )

        indexes = collection.index_information()

        unique_index = any(

            index.get("unique", False)

            and list(index["key"])
            == [("record_id", 1)]

            for index in indexes.values()
        )

        require(

            unique_index,

            "Missing unique record_id index"
        )

        return "No duplicates; unique index verified"

    # ======================================
    # TEST 7 : IDENTIFIANTS CSV/MONGO/NEO4J
    # ======================================

    def test_shared_ids():

        mongo_ids = {

            record.get("record_id")

            for record in collection.find(

                {},

                {
                    "_id": 0,
                    "record_id": 1
                }
            )
        }

        graph_ids = {

            row["flow_id"]

            for row in neo_query(

                driver,

                """
                MATCH (f:Flow)
                RETURN f.flow_id AS flow_id
                """
            )
        }

        require(

            csv_ids == mongo_ids,

            "MongoDB IDs differ from CSV IDs"
        )

        require(

            csv_ids == graph_ids,

            "Neo4j IDs differ from CSV IDs"
        )

        return {

            "matching_ids": len(csv_ids),

            "sha256": fingerprint(csv_ids)
        }

    # ======================================
    # TEST 8 : INTEGRITE DU GRAPHE
    # ======================================

    def test_graph_integrity():

        result = neo_query(

            driver,

            """
            MATCH (f:Flow)

            WITH f,
                 COUNT {
                     (:Host)-[:ORIGINATED]->(f)
                 } AS sources,

                 COUNT {
                     (f)-[:DESTINED_TO]->(:Host)
                 } AS destinations

            WHERE sources <> 1
               OR destinations <> 1

            RETURN count(f) AS invalid_flows
            """

        )[0]

        require(

            result["invalid_flows"] == 0,

            "Some flows have invalid relationships"
        )

        relationships = neo_query(

            driver,

            """
            MATCH ()-[r:ORIGINATED|DESTINED_TO]->()

            RETURN count(r) AS total
            """

        )[0]["total"]

        require(

            relationships == 2 * expected_total,

            "Relationship count mismatch"
        )

        return {

            "invalid_flows": 0,

            "relationships": relationships
        }

    # ======================================
    # TEST 9 : DISTRIBUTION DES LABELS
    # ======================================

    def test_labels():

        mongo_labels = {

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

        graph_labels = {

            row["label"]: row["count"]

            for row in neo_query(

                driver,

                """
                MATCH (f:Flow)

                RETURN f.label AS label,
                       count(f) AS count
                """
            )
        }

        redis_labels = {

            key: int(value)

            for key, value in r.hgetall(

                "iot23:stats:labels"

            ).items()
        }

        require(

            expected_labels
            == mongo_labels
            == graph_labels
            == redis_labels,

            "Label distribution mismatch"
        )

        return expected_labels

    # ======================================
    # TEST 10 : TRACABILITE
    # ======================================

    def test_provenance():

        csv_mapping = dict(zip(

            df["record_id"],

            df["source_file"]
        ))

        mongo_mapping = {

            row.get("record_id"):
            row.get("source_file")

            for row in collection.find(

                {},

                {
                    "_id": 0,
                    "record_id": 1,
                    "source_file": 1
                }
            )
        }

        graph_mapping = {

            row["record_id"]:
            row["source_file"]

            for row in neo_query(

                driver,

                """
                MATCH (f:Flow)

                RETURN f.flow_id AS record_id,
                       f.source_file AS source_file
                """
            )
        }

        require(

            csv_mapping
            == mongo_mapping
            == graph_mapping,

            "Capture provenance mismatch"
        )

        return {

            "verified_flows": expected_total,

            "captures": int(
                df["source_file"].nunique()
            )
        }

    # ======================================
    # TEST 11 : ANALYSE TEMPORELLE REDIS
    # ======================================

    def test_redis_temporal():

        timestamps = pd.to_datetime(

            pd.to_numeric(
                df["ts"],
                errors="coerce"
            ),

            unit="s",

            utc=True,

            errors="coerce"
        )

        hours = timestamps.dt.strftime(
            "%Y-%m-%dT%H:00:00Z"
        )

        expected_hourly = dict(
            Counter(hours.dropna())
        )

        expected_malicious = dict(

            Counter(

                hours[
                    df["label"].eq("Malicious")
                ].dropna()
            )
        )

        hourly = {

            key: int(value)

            for key, value in r.hgetall(

                "iot23:stats:hourly"

            ).items()
        }

        malicious = {

            key: int(value)

            for key, value in r.hgetall(

                "iot23:stats:hourly_malicious"

            ).items()
        }

        invalid = int(timestamps.isna().sum())

        require(

            hourly == expected_hourly,

            "Hourly distribution mismatch"
        )

        require(

            malicious == expected_malicious,

            "Hourly malicious count mismatch"
        )

        require(

            sum(hourly.values()) + invalid
            == expected_total,

            "Temporal total mismatch"
        )

        require(

            int(r.get(
                "iot23:stats:invalid_timestamps"
            )) == invalid,

            "Invalid timestamp count mismatch"
        )

        return {

            "hourly_windows": len(hourly),

            "temporal_flows": sum(
                hourly.values()
            ),

            "invalid_timestamps": invalid,

            "timezone": "UTC"
        }

    # ======================================
    # TEST 12 : MACHINE LEARNING
    # ======================================

    def test_machine_learning():

        v1 = load_report("ml_metrics.json")

        v2 = load_report("ml_metrics_v2.json")

        train = set(v1["training_captures"])

        test = set(v1["testing_captures"])

        require(

            not (train & test),

            "Train/Test capture overlap"
        )

        require(

            train | test
            == set(df["source_file"]),

            "Incomplete capture split"
        )

        require(

            train == set(v2["training_captures"]),

            "Training captures differ"
        )

        require(

            test == set(v2["testing_captures"]),

            "Testing captures differ"
        )

        expected_test = df.loc[

            df["source_file"].isin(test),

            ["record_id", "label"]

        ].set_index(
            "record_id"
        )["label"].sort_index()

        expected_train_size = int(

            df["source_file"].isin(train).sum()
        )

        for metrics, filename in [

            (v1, "ml_predictions.csv"),

            (v2, "ml_predictions_v2.csv")
        ]:

            require(

                metrics["training_flows"]
                == expected_train_size,

                "Training count mismatch"
            )

            require(

                metrics["testing_flows"]
                == len(expected_test),

                "Testing count mismatch"
            )

            predictions = pd.read_csv(

                REPORTS / filename,

                dtype={"record_id": str}
            )

            actual = predictions.set_index(

                "record_id"

            )["actual_label"].sort_index()

            require(

                expected_test.equals(
                    actual.rename("label")
                ),

                "Test IDs or labels differ"
            )

            require(

                predictions["predicted_label"]
                .isin(["Benign", "Malicious"]).all(),

                "Invalid predicted labels"
            )

            matrix = pd.crosstab(

                predictions["actual_label"],

                predictions["predicted_label"]

            ).reindex(

                index=["Benign", "Malicious"],

                columns=["Benign", "Malicious"],

                fill_value=0
            )

            require(

                matrix.values.tolist()
                == metrics["confusion_matrix"],

                "Confusion matrix mismatch"
            )

        return {

            "training_captures": len(train),

            "testing_captures": len(test),

            "training_flows": expected_train_size,

            "testing_flows": len(expected_test),

            "capture_overlap": 0,

            "same_test_ids": True
        }

    # ======================================
    # TEST 13 : IDEMPOTENCE
    # ======================================

    def take_snapshot():

        mongo_rows = list(

            collection.find(
                {},
                {"_id": 0}
            )
        )

        mongo_content = [

            json.dumps(
                row,
                sort_keys=True,
                default=str
            )

            for row in mongo_rows
        ]

        graph_rows = neo_query(

            driver,

            """
            MATCH (s:Host)-[:ORIGINATED]->(f:Flow)
                  -[:DESTINED_TO]->(d:Host)

            RETURN s.ip AS source,
                   properties(f) AS flow,
                   d.ip AS destination
            """
        )

        graph_content = [

            json.dumps(
                row,
                sort_keys=True,
                default=str
            )

            for row in graph_rows
        ]

        graph_counts = neo_query(

            driver,

            """
            MATCH (n)
            RETURN count(n) AS nodes
            """

        )[0]["nodes"]

        relationship_count = neo_query(

            driver,

            """
            MATCH ()-[r]->()
            RETURN count(r) AS total
            """

        )[0]["total"]

        redis_hashes = {}

        for key in [

            "iot23:stats:labels",

            "iot23:stats:ip_flows",

            "iot23:stats:malicious_ips",

            "iot23:stats:hourly",

            "iot23:stats:hourly_malicious",

            "iot23:stats:captures"
        ]:

            redis_hashes[key] = r.hgetall(key)

        return {

            "mongo_count": len(mongo_rows),

            "mongo_sha256": fingerprint(
                mongo_content
            ),

            "graph_nodes": graph_counts,

            "graph_relationships": relationship_count,

            "graph_sha256": fingerprint(
                graph_content
            ),

            "redis_total": r.get(
                "iot23:stats:total_flows"
            ),

            "redis_invalid_timestamps": r.get(
                "iot23:stats:invalid_timestamps"
            ),

            "redis_hashes": redis_hashes
        }

    def test_idempotence():

        before = take_snapshot()

        scripts = [

            "src/mongo/load_to_mongo.py",

            "src/neo4j/build_graph.py",

            "src/redis/stream_cache.py"
        ]

        # Sauvegarder les rapports de la
        # premiere importation pour ne pas
        # ecraser les benchmarks initiaux.

        report_names = [

            "mongo_import_metrics.json",

            "neo4j_metrics.json",

            "redis_metrics.json"
        ]

        backup_dir = (
            REPORTS / "idempotence"
        )

        backup_dir.mkdir(

            parents=True,

            exist_ok=True
        )

        originals = {}

        for filename in report_names:

            path = REPORTS / filename

            if path.exists():

                originals[path] = (
                    path.read_bytes()
                )

        try:

            for script in scripts:

                print(f"Re-running: {script}")

                process = subprocess.run(

                    [
                        sys.executable,
                        str(ROOT / script)
                    ],

                    cwd=ROOT,

                    capture_output=True,

                    text=True,

                    encoding="utf-8",

                    errors="replace"
                )

                log_name = (
                    Path(script).stem + ".log"
                )

                (backup_dir / log_name).write_text(

                    process.stdout
                    + "\n"
                    + process.stderr,

                    encoding="utf-8"
                )

                require(

                    process.returncode == 0,

                    f"Re-execution failed: {script}"
                )

            for filename in report_names:

                path = REPORTS / filename

                if path.exists():

                    (backup_dir / filename).write_bytes(

                        path.read_bytes()
                    )

            rerun_mongo = load_report(

                "mongo_import_metrics.json"
            )

            require(

                rerun_mongo["inserted_documents"]
                == 0,

                "MongoDB inserted new duplicates"
            )

            after = take_snapshot()

            require(

                before == after,

                "Database state changed after rerun"
            )

            return {

                "mongodb_new_documents": 0,

                "mongo_content_unchanged": True,

                "neo4j_content_unchanged": True,

                "neo4j_relationships_unchanged": True,

                "redis_counters_unchanged": True,

                "logs": str(backup_dir)
            }

        finally:

            for path, content in originals.items():

                path.write_bytes(content)

    # ======================================
    # EXECUTION DES TESTS
    # ======================================

    try:

        tests = [

            (
                "MongoDB connection",
                test_mongo_connection
            ),

            (
                "Neo4j connection",
                test_neo4j_connection
            ),

            (
                "Redis connection",
                test_redis_connection
            ),

            (
                "CSV quality",
                test_csv_quality
            ),

            (
                "Cross-system flow counts",
                test_total_counts
            ),

            (
                "MongoDB unique identifiers",
                test_mongo_unique_ids
            ),

            (
                "Shared identifiers",
                test_shared_ids
            ),

            (
                "Neo4j graph integrity",
                test_graph_integrity
            ),

            (
                "Label distribution",
                test_labels
            ),

            (
                "Data provenance",
                test_provenance
            ),

            (
                "Redis temporal consistency",
                test_redis_temporal
            ),

            (
                "Machine Learning validation",
                test_machine_learning
            )
        ]

        for name, function in tests:

            run_test(name, function)

        if all(

            result["status"] == "PASS"

            for result in RESULTS
        ):

            run_test(

                "Pipeline idempotence",

                test_idempotence
            )

        else:

            RESULTS.append({

                "test": "Pipeline idempotence",

                "status": "SKIP",

                "details": (
                    "Previous validation failed"
                ),

                "execution_time_seconds": 0
            })

            print(
                "[SKIP] Pipeline idempotence"
            )

    finally:

        mongo_client.close()

        driver.close()

        r.close()

    # ======================================
    # RAPPORT FINAL
    # ======================================

    passed = sum(

        result["status"] == "PASS"

        for result in RESULTS
    )

    failed = sum(

        result["status"] == "FAIL"

        for result in RESULTS
    )

    skipped = sum(

        result["status"] == "SKIP"

        for result in RESULTS
    )

    elapsed = time.perf_counter() - start

    report = {

        "project": "IoT-23 Big Data IDS",

        "timestamp": datetime.now(
            timezone.utc
        ).isoformat(),

        "dataset_flows": expected_total,

        "total_tests": len(RESULTS),

        "passed_tests": passed,

        "failed_tests": failed,

        "skipped_tests": skipped,

        "success_rate": (

            passed / len(RESULTS) * 100

            if RESULTS else 0
        ),

        "execution_time_seconds": round(
            elapsed, 4
        ),

        "results": RESULTS
    }

    report_path = (

        REPORTS / "test_results.json"
    )

    report_path.write_text(

        json.dumps(

            report,

            indent=4,

            ensure_ascii=False
        ),

        encoding="utf-8"
    )

    print("\n====================================")

    print(" TEST SUMMARY")

    print("====================================")

    print(f"Total tests: {len(RESULTS)}")

    print(f"Passed: {passed}")

    print(f"Failed: {failed}")

    print(f"Skipped: {skipped}")

    print(
        f"Success rate: "
        f"{report['success_rate']:.2f}%"
    )

    print(
        f"Execution time: {elapsed:.2f} s"
    )

    print(f"Report: {report_path}")

    if failed or skipped:

        sys.exit(1)


if __name__ == "__main__":

    main()
