
# IOT23_ENV_CONFIGURATION
import os as _config_os
from pathlib import Path as _ConfigPath
from dotenv import load_dotenv as _load_dotenv
_load_dotenv(_ConfigPath(__file__).resolve().parents[2] / '.env')


import os
import json
import time
from pathlib import Path
from pymongo import MongoClient


def explore_mongo(
    mongo_uri: str = _config_os.environ['MONGO_URI'],
    db_name: str = "iot23_db",
    collection_name: str = "network_flows",
) -> None:

    report_path = Path("reports/mongo_exploration.json")
    report_path.parent.mkdir(parents=True, exist_ok=True)

    with MongoClient(
        mongo_uri,
        serverSelectionTimeoutMS=5000
    ) as client:

        client.admin.command("ping")
        print("Connexion MongoDB : OK")

        col = client[db_name][collection_name]

        # Nombre total de documents
        start = time.perf_counter()

        total = col.count_documents({})

        count_time = time.perf_counter() - start

        print(f"Nombre total de flux : {total}")
        print(f"Temps de comptage : {count_time:.6f} s")

        report = {
            "database": db_name,
            "collection": collection_name,
            "total_flows": total,
            "count_time_seconds": count_time,
            "fields": [],
            "label_distribution": [],
            "aggregation_time_seconds": None,
        }

        if total > 0:

            # Structure des documents
            sample = col.find_one({}, {"_id": 0})

            fields = list(sample.keys()) if sample else []

            print("Champs du document :", fields)

            report["fields"] = fields

            # Distribution des labels
            start = time.perf_counter()

            labels = list(
                col.aggregate([
                    {
                        "$group": {
                            "_id": "$label",
                            "count": {"$sum": 1}
                        }
                    },
                    {"$sort": {"count": -1}}
                ])
            )

            aggregation_time = time.perf_counter() - start

            for item in labels:

                label = item["_id"]
                count = item["count"]
                percentage = round(count / total * 100, 2)

                print(
                    f"{label} : {count} flux "
                    f"({percentage} %)"
                )

                report["label_distribution"].append({
                    "label": label,
                    "count": count,
                    "percentage": percentage
                })

            report["aggregation_time_seconds"] = aggregation_time

            print(
                f"Temps aggregation : "
                f"{aggregation_time:.6f} s"
            )

        else:
            print("La collection est vide.")

        # Sauvegarde du rapport
        report_path.write_text(
            json.dumps(
                report,
                indent=4,
                ensure_ascii=False
            ),
            encoding="utf-8"
        )

        print(f"Rapport sauvegarde : {report_path}")


if __name__ == "__main__":

    uri = _config_os.environ['MONGO_URI']

    explore_mongo(mongo_uri=uri)
