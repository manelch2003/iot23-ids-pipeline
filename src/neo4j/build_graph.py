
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
from neo4j import GraphDatabase


def build_communication_graph(
    csv_path: Path,
    uri: str = "bolt://localhost:7687",
    user: str = "neo4j",
    password: str = _config_os.environ['NEO4J_PASSWORD'],
    batch_size: int = 1000,
    limit_rows: int | None = None,
) -> None:

    if not csv_path.exists():
        raise FileNotFoundError(
            f"File not found: {csv_path}"
        )

    required_columns = [
        "record_id",
        "id.orig_h",
        "id.resp_h",
        "label",
        "source_file",
        "ts",
        "proto",
        "duration",
        "id.resp_p",
    ]

    columns = pd.read_csv(csv_path, nrows=0).columns

    for column in required_columns:
        if column not in columns:
            raise ValueError(f"Missing column: {column}")

    query = """
    UNWIND $rows AS row

    MERGE (src:Host {ip: row.src})
    MERGE (dst:Host {ip: row.dst})

    MERGE (f:Flow {flow_id: row.flow_id})

    SET f.source_file = row.source_file,
        f.dst_port = row.dst_port,
        f.label = row.label,
        f.protocol = row.protocol,
        f.duration = row.duration,
        f.timestamp = row.timestamp

    MERGE (src)-[:ORIGINATED]->(f)
    MERGE (f)-[:DESTINED_TO]->(dst)
    """

    total_processed = 0
    skipped_rows = 0

    start = time.perf_counter()

    with GraphDatabase.driver(
        uri,
        auth=(user, password)
    ) as driver:

        driver.verify_connectivity()
        print("Connexion Neo4j : OK")

        with driver.session(database="neo4j") as session:

            # Contraintes d'unicite
            session.run("""
                CREATE CONSTRAINT host_ip_unique IF NOT EXISTS
                FOR (h:Host)
                REQUIRE h.ip IS UNIQUE
            """).consume()

            session.run("""
                CREATE CONSTRAINT flow_id_unique IF NOT EXISTS
                FOR (f:Flow)
                REQUIRE f.flow_id IS UNIQUE
            """).consume()

            # Lecture du CSV par lots
            for chunk in pd.read_csv(
                csv_path,
                chunksize=batch_size,
                low_memory=False,
                nrows=limit_rows,
                dtype={"record_id": str}
            ):

                chunk = chunk.astype(object).where(
                    pd.notna(chunk), None
                )

                rows = []

                for record in chunk.to_dict(
                    orient="records"
                ):

                    src = record.get("id.orig_h")
                    dst = record.get("id.resp_h")
                    flow_id = record.get("record_id")

                    if not src or not dst or not flow_id:
                        skipped_rows += 1
                        continue

                    port = record.get("id.resp_p")

                    if port is not None:
                        try:
                            port = int(float(port))
                        except (ValueError, TypeError, OverflowError):
                            port = None

                    rows.append({
                        "flow_id": flow_id,
                        "src": str(src),
                        "dst": str(dst),
                        "dst_port": port,
                        "label": record.get("label"),
                        "protocol": record.get("proto"),
                        "duration": record.get("duration"),
                        "timestamp": record.get("ts"),
                        "source_file": record.get("source_file"),
                    })

                if rows:

                    session.run(
                        query,
                        rows=rows
                    ).consume()

                    total_processed += len(rows)

                    print(
                        f"Processed flows: {total_processed}"
                    )

            total_hosts = session.run("""
                MATCH (h:Host)
                RETURN count(h) AS total
            """).single()["total"]

            total_flows = session.run("""
                MATCH (f:Flow)
                RETURN count(f) AS total
            """).single()["total"]

            total_relationships = session.run("""
                MATCH ()-[r:ORIGINATED|DESTINED_TO]->()
                RETURN count(r) AS total
            """).single()["total"]

            labels = [
                record.data()
                for record in session.run("""
                    MATCH (f:Flow)
                    RETURN f.label AS label,
                           count(f) AS count
                    ORDER BY count DESC
                """)
            ]

    elapsed = time.perf_counter() - start

    report = {
        "source_csv": str(csv_path),
        "processed_flows": total_processed,
        "skipped_rows": skipped_rows,
        "total_hosts": total_hosts,
        "total_flows": total_flows,
        "total_relationships": total_relationships,
        "label_distribution": labels,
        "batch_size": batch_size,
        "limit_rows": limit_rows,
        "execution_time_seconds": round(elapsed, 4),
        "flows_per_second": round(
            total_processed / elapsed, 2
        ) if elapsed > 0 else 0,
    }

    report_path = Path("reports/neo4j_metrics.json")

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

    print("\n--- Neo4j Import completed ---")
    print(f"Processed flows: {total_processed}")
    print(f"Skipped rows: {skipped_rows}")
    print(f"Total hosts: {total_hosts}")
    print(f"Total flows: {total_flows}")
    print(f"Total relationships: {total_relationships}")
    print(f"Execution time: {elapsed:.2f} seconds")
    print(f"Report: {report_path}")


if __name__ == "__main__":

    cleaned_file = Path(
        "data/cleaned/iot23_full_clean.csv"
    )

    build_communication_graph(
        csv_path=cleaned_file,
        uri=os.getenv(
            "NEO4J_URI",
            "bolt://localhost:7687"
        ),
        user=os.getenv(
            "NEO4J_USER",
            "neo4j"
        ),
        password=_config_os.environ['NEO4J_PASSWORD'],
        batch_size=1000,
        limit_rows=None,
    )
