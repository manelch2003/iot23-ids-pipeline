
import argparse
import json
import os
import subprocess
import sys
import time

from datetime import datetime, timezone
from pathlib import Path

from dotenv import dotenv_values
from pymongo import MongoClient
from neo4j import GraphDatabase

import redis


# ==========================================
# CONFIGURATION GENERALE
# ==========================================

ROOT = Path(__file__).resolve().parent
PYTHON = sys.executable

REPORTS = ROOT / "reports"
DATA = ROOT / "data" / "cleaned"

ENV_FILE = ROOT / ".env"

REPORTS.mkdir(parents=True, exist_ok=True)

BASELINE_CSV = DATA / "iot23_full_clean.csv"
LARGE_CSV = DATA / "iot23_large_clean.csv"

TEST_REPORT = REPORTS / "test_results.json"

PIPELINE_REPORT = (
    REPORTS / "pipeline_execution.json"
)


# ==========================================
# CONFIGURATION ENVIRONNEMENT
# ==========================================

def load_configuration():

    if not ENV_FILE.is_file():
        raise FileNotFoundError(
            "Fichier .env absent"
        )

    config = dotenv_values(ENV_FILE)

    required_keys = [
        "MONGO_URI",
        "NEO4J_URI",
        "NEO4J_USER",
        "NEO4J_PASSWORD",
        "REDIS_HOST",
        "REDIS_PORT",
        "REDIS_PASSWORD"
    ]

    missing = [
        key for key in required_keys
        if not config.get(key)
    ]

    if missing:
        raise ValueError(
            "Variables manquantes : "
            + ", ".join(missing)
        )

    # Eviter les anciennes variables
    # PowerShell qui remplacent le .env

    for key, value in config.items():

        if value is not None:
            os.environ[key] = str(value)

    return config


# ==========================================
# VERIFICATION DES CONNEXIONS
# ==========================================

def check_connections(config):

    print("\n--- Verification des connexions ---")

    with MongoClient(
        config["MONGO_URI"],
        serverSelectionTimeoutMS=5000
    ) as mongo:

        mongo.admin.command("ping")

    print("[OK] MongoDB")

    with GraphDatabase.driver(
        config["NEO4J_URI"],
        auth=(
            config["NEO4J_USER"],
            config["NEO4J_PASSWORD"]
        ),
        connection_timeout=5
    ) as driver:

        driver.verify_connectivity()

    print("[OK] Neo4j")

    cache = redis.Redis(
        host=config["REDIS_HOST"],
        port=int(config["REDIS_PORT"]),
        password=config["REDIS_PASSWORD"],
        socket_connect_timeout=5,
        socket_timeout=5
    )

    try:

        cache.ping()

        print("[OK] Redis")

    finally:

        cache.close()

    print("[OK] Les trois bases sont disponibles")


# ==========================================
# VERIFICATION DES VOLUMES
# ==========================================

def verify_counts(config):

    print("\n--- Verification des volumes ---")

    with MongoClient(
        config["MONGO_URI"],
        serverSelectionTimeoutMS=5000
    ) as mongo:

        mongo_baseline = mongo[
            "iot23_db"
        ]["network_flows"].count_documents({})

        mongo_large = mongo[
            "iot23_large_db"
        ]["network_flows"].count_documents({})

    with GraphDatabase.driver(
        config["NEO4J_URI"],
        auth=(
            config["NEO4J_USER"],
            config["NEO4J_PASSWORD"]
        )
    ) as driver:

        with driver.session() as session:

            neo_baseline = session.run(
                "MATCH (f:Flow) "
                "RETURN count(f) AS total"
            ).single()["total"]

            neo_large = session.run(
                "MATCH (f:LargeFlow) "
                "RETURN count(f) AS total"
            ).single()["total"]

    cache = redis.Redis(
        host=config["REDIS_HOST"],
        port=int(config["REDIS_PORT"]),
        password=config["REDIS_PASSWORD"],
        decode_responses=True,
        socket_timeout=5
    )

    try:

        redis_baseline = int(
            cache.get(
                "iot23:stats:total_flows"
            ) or 0
        )

        redis_large = int(
            cache.get(
                "iot23:large:total_flows"
            ) or 0
        )

    finally:

        cache.close()

    counts = {
        "baseline": {
            "expected": 173114,
            "mongodb": mongo_baseline,
            "neo4j": neo_baseline,
            "redis": redis_baseline
        },
        "large_scale": {
            "expected": 746662,
            "mongodb": mongo_large,
            "neo4j": neo_large,
            "redis": redis_large
        }
    }

    baseline_ok = all(
        value == 173114
        for value in counts["baseline"].values()
    )

    large_ok = all(
        value == 746662
        for value in counts["large_scale"].values()
    )

    counts["baseline_ok"] = baseline_ok
    counts["large_scale_ok"] = large_ok

    counts["status"] = (
        "PASS"
        if baseline_ok and large_ok
        else "FAIL"
    )

    print("\nBaseline :")
    print("MongoDB :", mongo_baseline)
    print("Neo4j   :", neo_baseline)
    print("Redis   :", redis_baseline)

    print("\nGrande echelle :")
    print("MongoDB :", mongo_large)
    print("Neo4j   :", neo_large)
    print("Redis   :", redis_large)

    print("\nValidation :", counts["status"])

    output = REPORTS / "final_counts_validation.json"

    output.write_text(
        json.dumps(counts, indent=4),
        encoding="utf-8"
    )

    print("Rapport :", output)

    return baseline_ok and large_ok


# ==========================================
# VALIDATION DU RAPPORT DES TESTS
# ==========================================

def validate_test_report():

    if not TEST_REPORT.is_file():

        return {
            "valid": False,
            "error": "Rapport des tests absent"
        }

    try:

        report = json.loads(
            TEST_REPORT.read_text(
                encoding="utf-8"
            )
        )

        total = report["total_tests"]
        passed = report["passed_tests"]
        failed = report["failed_tests"]
        skipped = report["skipped_tests"]

        valid = (
            total == 13
            and passed == 13
            and failed == 0
            and skipped == 0
        )

        print("\n--- Resultats des tests ---")
        print("Total   :", total)
        print("Passed  :", passed)
        print("Failed  :", failed)
        print("Skipped :", skipped)

        return {
            "valid": valid,
            "total_tests": total,
            "passed_tests": passed,
            "failed_tests": failed,
            "skipped_tests": skipped
        }

    except (OSError, ValueError, KeyError, TypeError):

        return {
            "valid": False,
            "error": "Rapport JSON invalide"
        }


# ==========================================
# EXECUTION D'UNE ETAPE
# ==========================================

def run_step(name, command):

    print("\n" + "=" * 60)
    print(name)
    print("=" * 60, flush=True)

    start = time.perf_counter()

    # Memoriser la date du rapport precedent
    # pour eviter de valider un ancien resultat.

    previous_report_time = None

    if name == "Tests de validation":

        if TEST_REPORT.is_file():

            previous_report_time = (
                TEST_REPORT.stat().st_mtime_ns
            )

    result = subprocess.run(
        [PYTHON] + command,
        cwd=ROOT,
        env=os.environ.copy()
    )

    elapsed = round(
        time.perf_counter() - start,
        4
    )

    success = result.returncode == 0

    step_report = {
        "step": name,
        "return_code": result.returncode,
        "execution_time_seconds": elapsed
    }

    if name == "Tests de validation":

        fresh_report = (
            TEST_REPORT.is_file()
            and (
                previous_report_time is None
                or TEST_REPORT.stat().st_mtime_ns
                != previous_report_time
            )
        )

        validation = validate_test_report()

        validation["fresh_report"] = fresh_report

        step_report["validation"] = validation

        success = (
            success
            and validation["valid"]
            and fresh_report
        )

    if name == "Experience grande echelle":

        large_report = (
            REPORTS / "large_scale_metrics.json"
        )

        try:

            metrics = json.loads(
                large_report.read_text(
                    encoding="utf-8"
                )
            )

            large_valid = (
                metrics.get("status") == "PASS"
                and metrics.get("expected_flows")
                == 746662
            )

            step_report[
                "large_scale_validation"
            ] = large_valid

            success = success and large_valid

        except (
            OSError,
            ValueError,
            TypeError
        ):

            success = False

    status = "PASS" if success else "FAIL"

    step_report["status"] = status

    print(
        f"[{status}] {name} : {elapsed} s"
    )

    return step_report


# ==========================================
# GENERATION DU RAPPORT FINAL
# ==========================================

def save_pipeline_report(
    status,
    steps,
    results,
    elapsed
):

    report = {
        "project": "IoT-23 Big Data IDS",
        "timestamp": datetime.now(
            timezone.utc
        ).isoformat(),
        "status": status,
        "planned_steps": len(steps),
        "executed_steps": len(results),
        "execution_time_seconds": elapsed,
        "results": results
    }

    PIPELINE_REPORT.write_text(
        json.dumps(
            report,
            indent=4,
            ensure_ascii=False
        ),
        encoding="utf-8"
    )

    print("\n" + "=" * 60)
    print("RESUME DU PIPELINE")
    print("=" * 60)

    print("Status :", status)

    print(
        "Etapes :",
        len(results),
        "/",
        len(steps)
    )

    print("Temps total :", elapsed, "s")
    print("Rapport :", PIPELINE_REPORT)


# ==========================================
# LANCEMENT DU DASHBOARD
# ==========================================

def launch_dashboard():

    print("\n--- Dashboard Streamlit ---")
    print("URL : http://127.0.0.1:8501")

    result = subprocess.run(
        [
            PYTHON,
            "-m",
            "streamlit",
            "run",
            "src/dashboard/app.py",
            "--server.address",
            "127.0.0.1",
            "--server.port",
            "8501"
        ],
        cwd=ROOT,
        env=os.environ.copy()
    )

    return result.returncode


# ==========================================
# PROGRAMME PRINCIPAL
# ==========================================

def main():

    parser = argparse.ArgumentParser(
        description=(
            "IoT-23 IDS - Automated Pipeline"
        )
    )

    modes = parser.add_mutually_exclusive_group()

    modes.add_argument(
        "--check-only",
        action="store_true",
        help="Verifier uniquement les connexions"
    )

    modes.add_argument(
        "--verify-counts",
        action="store_true",
        help="Verifier les volumes des trois bases"
    )

    modes.add_argument(
        "--validate-only",
        action="store_true",
        help="Executer uniquement les 13 tests"
    )

    modes.add_argument(
        "--dashboard-only",
        action="store_true",
        help="Lancer uniquement Streamlit"
    )

    parser.add_argument(
        "--clean",
        action="store_true",
        help="Nettoyer les donnees originales"
    )

    parser.add_argument(
        "--raw",
        type=str,
        help="Chemin du dataset IoT-23 original"
    )

    parser.add_argument(
        "--ml",
        action="store_true",
        help="Entrainer Random Forest V1 et V2"
    )

    parser.add_argument(
        "--large",
        action="store_true",
        help="Executer la grande echelle"
    )

    parser.add_argument(
        "--tests",
        action="store_true",
        help="Executer les tests de validation"
    )

    parser.add_argument(
        "--dashboard",
        action="store_true",
        help="Lancer Streamlit apres le pipeline"
    )

    parser.add_argument(
        "--dry-run",
        action="store_true",
        help="Afficher le plan sans execution"
    )

    args = parser.parse_args()

    special_mode = any([
        args.check_only,
        args.verify_counts,
        args.validate_only,
        args.dashboard_only
    ])

    if special_mode and any([
        args.clean,
        args.raw,
        args.ml,
        args.large,
        args.tests,
        args.dashboard
    ]):

        parser.error(
            "Ne pas combiner un mode independant "
            "avec les options du pipeline complet."
        )

    if args.clean and not args.raw:

        parser.error(
            "--clean necessite --raw"
        )

    if args.raw and not args.clean:

        parser.error(
            "--raw necessite --clean"
        )

    steps = []

    # --------------------------------------
    # Construction du plan
    # --------------------------------------

    if args.validate_only:

        steps.append((
            "Tests de validation",
            ["tests/test_pipeline.py"]
        ))

    elif not special_mode:

        if args.clean:

            raw_path = str(
                Path(args.raw).resolve()
            )

            steps.append((
                "Nettoyage baseline",
                [
                    "src/ingest_clean/clean_iot23.py",
                    "--raw", raw_path,
                    "--max-rows-per-file", "10000",
                    "--output",
                    "data/cleaned/iot23_full_clean.csv",
                    "--report",
                    "reports/quality_iot23.json"
                ]
            ))

            if args.large:

                steps.append((
                    "Nettoyage grande echelle",
                    [
                        "src/ingest_clean/clean_iot23.py",
                        "--raw", raw_path,
                        "--max-rows-per-file", "50000",
                        "--output",
                        "data/cleaned/iot23_large_clean.csv",
                        "--report",
                        "reports/quality_large.json"
                    ]
                ))

        steps.extend([
            (
                "Importation MongoDB",
                ["src/mongo/load_to_mongo.py"]
            ),
            (
                "Exploration MongoDB",
                ["src/mongo/explore_mongo.py"]
            ),
            (
                "Construction Neo4j",
                ["src/neo4j/build_graph.py"]
            ),
            (
                "Statistiques Redis",
                ["src/redis/stream_cache.py"]
            )
        ])

        if args.ml:

            steps.extend([
                (
                    "Machine Learning V1",
                    ["src/ml/train_ids.py"]
                ),
                (
                    "Machine Learning V2",
                    ["src/ml/train_ids_v2.py"]
                )
            ])

        if args.large:

            steps.append((
                "Experience grande echelle",
                ["experiments/run_large_scale.py"]
            ))

        if args.tests:

            steps.append((
                "Tests de validation",
                ["tests/test_pipeline.py"]
            ))

    # --------------------------------------
    # Simulation sans execution
    # --------------------------------------

    if args.dry_run:

        print("\nPLAN DU PIPELINE")

        if args.check_only:

            print("Verification des connexions")

        elif args.verify_counts:

            print("Verification des volumes")

        elif args.dashboard_only:

            print("Dashboard Streamlit")

        else:

            for index, (name, command) in enumerate(
                steps, 1
            ):

                print(f"{index}. {name}")

                print(
                    "   python",
                    subprocess.list2cmdline(command)
                )

            if args.dashboard:

                print("Dashboard Streamlit")

        print("\n[OK] Simulation terminee")

        return 0

    # --------------------------------------
    # Connexions et environnement
    # --------------------------------------

    try:

        config = load_configuration()

        check_connections(config)

    except Exception as error:

        print(
            "[ERREUR] Configuration ou connexion :",
            type(error).__name__
        )

        return 1

    # --------------------------------------
    # Modes independants
    # --------------------------------------

    if args.check_only:

        return 0

    if args.verify_counts:

        try:

            return (
                0 if verify_counts(config)
                else 1
            )

        except Exception as error:

            print(
                "[ERREUR] Verification des volumes :",
                type(error).__name__
            )

            return 1

    if args.dashboard_only:

        return launch_dashboard()

    # --------------------------------------
    # Verification des fichiers
    # --------------------------------------

    if args.clean:

        raw = Path(args.raw).resolve()

        if not raw.exists():

            print("[ERREUR] Dataset original absent")

            return 1

    elif not BASELINE_CSV.is_file():

        print("[ERREUR] CSV baseline absent")

        return 1

    if args.large and not args.clean:

        if not LARGE_CSV.is_file():

            print(
                "[ERREUR] CSV grande echelle absent"
            )

            return 1

    for name, command in steps:

        if not (ROOT / command[0]).is_file():

            print(
                "[ERREUR] Script absent :",
                command[0]
            )

            return 1

    # --------------------------------------
    # Execution du pipeline
    # --------------------------------------

    results = []
    status = "PASS"

    start_total = time.perf_counter()

    try:

        for index, (name, command) in enumerate(
            steps, 1
        ):

            print(
                f"\nETAPE {index}/{len(steps)}"
            )

            result = run_step(name, command)

            results.append(result)

            if result["status"] != "PASS":

                status = "FAIL"

                print(
                    "[ERREUR] Pipeline interrompu"
                )

                break

    except KeyboardInterrupt:

        status = "INTERRUPTED"

        print("\n[INFO] Execution interrompue")

    except Exception as error:

        status = "FAIL"

        print(
            "[ERREUR]",
            type(error).__name__
        )

    elapsed = round(
        time.perf_counter() - start_total,
        4
    )

    save_pipeline_report(
        status,
        steps,
        results,
        elapsed
    )

    if status != "PASS":

        return 1

    if args.dashboard:

        return launch_dashboard()

    return 0


# ==========================================
# POINT D'ENTREE
# ==========================================

if __name__ == "__main__":

    sys.exit(main())
