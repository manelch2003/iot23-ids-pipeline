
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
import streamlit as st
import plotly.express as px
import plotly.graph_objects as go
import graphviz
import redis

from pymongo import MongoClient
from neo4j import GraphDatabase

from validation_pages import (
    show_validation_page,
    show_scalability_page
)


# ==========================================
# 1. CONFIGURATION GENERALE
# ==========================================

ROOT = Path(__file__).resolve().parents[2]

REPORTS = ROOT / "reports"

DATA = ROOT / "data" / "cleaned"

MODELS = ROOT / "models"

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

COLORS = {
    "Benign": "#22c55e",
    "Malicious": "#ef4444",
    "MongoDB": "#22c55e",
    "Neo4j": "#3b82f6",
    "Redis": "#ef4444",
    "V1": "#64748b",
    "V2": "#2563eb"
}


# ==========================================
# 2. CONFIGURATION STREAMLIT
# ==========================================

st.set_page_config(

    page_title="IoT-23 Big Data IDS",

    page_icon="🛡️",

    layout="wide",

    initial_sidebar_state="expanded"
)

# IOT23 RESPONSIVE DASHBOARD
st.markdown(
    """
    <style>

    [data-testid="stMainBlockContainer"] {
        max-width: 100%;
        padding-left: 2rem;
        padding-right: 2rem;
    }

    [data-testid="stMetricValue"] {
        font-size: clamp(1rem, 1.7vw, 1.8rem)
            !important;
    }

    [data-testid="stMetricValue"] div {
        white-space: normal !important;
        overflow: visible !important;
        text-overflow: clip !important;
        overflow-wrap: anywhere;
    }

    [data-testid="stMetricLabel"] {
        white-space: normal !important;
    }

    [data-testid="stMetricLabel"] p {
        white-space: normal !important;
        overflow-wrap: anywhere;
        font-size: 0.9rem !important;
    }

    </style>
    """,
    unsafe_allow_html=True
)


st.markdown(
    """
    <style>

    .block-container {
        padding-top: 2rem;
        padding-bottom: 2rem;
    }

    [data-testid="stMetric"] {
        border: 1px solid rgba(128,128,128,0.25);
        padding: 15px;
        border-radius: 12px;
    }

    h1 {
        font-weight: 700;
    }

    h2, h3 {
        font-weight: 600;
    }

    </style>
    """,

    unsafe_allow_html=True
)


# ==========================================
# 3. FONCTIONS UTILITAIRES
# ==========================================

def load_json(filename):

    path = REPORTS / filename

    if not path.exists():

        return {}

    try:

        return json.loads(
            path.read_text(
                encoding="utf-8-sig"
            )
        )

    except Exception as error:

        st.warning(
            f"Impossible de lire {filename}: {error}"
        )

        return {}


def format_number(value):

    try:

        return f"{int(value):,}".replace(",", " ")

    except (ValueError, TypeError):

        return "N/A"


def format_seconds(value):

    try:

        return f"{float(value):.4f} s"

    except (ValueError, TypeError):

        return "N/A"


def format_percent(value):

    try:

        return f"{float(value) * 100:.2f}%"

    except (ValueError, TypeError):

        return "N/A"


def download_report(filename):

    path = REPORTS / filename

    if path.exists():

        st.download_button(

            label=f"Telecharger {filename}",

            data=path.read_bytes(),

            file_name=filename,

            mime="application/json",

            key=f"download_{filename}"
        )


def label_chart(distribution, title):

    if not distribution:

        st.info(
            "Aucune distribution disponible."
        )

        return

    frame = pd.DataFrame({

        "Label": list(distribution.keys()),

        "Nombre": list(distribution.values())
    })

    fig = px.pie(

        frame,

        names="Label",

        values="Nombre",

        title=title,

        hole=0.45,

        color="Label",

        color_discrete_map=COLORS
    )

    fig.update_traces(

        textposition="inside",

        textinfo="percent+label"
    )

    st.plotly_chart(

        fig,

        width="stretch"
    )


# ==========================================
# 4. CONNEXIONS AUX BASES
# ==========================================

@st.cache_resource
def get_mongo():

    return MongoClient(

        MONGO_URI,

        serverSelectionTimeoutMS=5000
    )


@st.cache_resource
def get_neo4j():

    return GraphDatabase.driver(

        NEO4J_URI,

        auth=(
            NEO4J_USER,
            NEO4J_PASSWORD
        )
    )


@st.cache_resource
def get_redis():

    return redis.Redis(

        password=_config_os.environ["REDIS_PASSWORD"],
        host=REDIS_HOST,

        port=REDIS_PORT,

        decode_responses=True,

        socket_connect_timeout=5,

        socket_timeout=10
    )


def mongo_collection():

    return get_mongo()[
        "iot23_db"
    ]["network_flows"]


def neo_query(query, parameters=None):

    with get_neo4j().session(

        database="neo4j"

    ) as session:

        return [

            record.data()

            for record in session.run(

                query,

                parameters or {}
            )
        ]


def redis_hash(key):

    return {

        name: int(value)

        for name, value in
        get_redis().hgetall(key).items()
    }


def check_connections():

    statuses = {}

    try:

        get_mongo().admin.command("ping")

        statuses["MongoDB"] = True

    except Exception:

        statuses["MongoDB"] = False

    try:

        get_neo4j().verify_connectivity()

        statuses["Neo4j"] = True

    except Exception:

        statuses["Neo4j"] = False

    try:

        statuses["Redis"] = bool(

            get_redis().ping()
        )

    except Exception:

        statuses["Redis"] = False

    return statuses


# ==========================================
# PAGE 1 : VUE GENERALE
# ==========================================

def show_overview():

    st.title("🛡️ IoT-23 Big Data IDS")

    st.caption(

        "Infrastructure Big Data pour "
        "l'analyse et la detection "
        "d'intrusions dans les reseaux IoT."
    )

    quality = load_json(
        "quality_iot23.json"
    )

    mongo = load_json(
        "mongo_import_metrics.json"
    )

    neo = load_json(
        "neo4j_metrics.json"
    )

    ml = load_json(
        "ml_metrics_v2.json"
    )

    tests = load_json(
        "test_results.json"
    )

    large = load_json(
        "large_scale_metrics.json"
    )

    total = quality.get(
        "clean_rows", 0
    )

    labels = quality.get(
        "label_distribution", {}
    )

    columns = st.columns(4)

    columns[0].metric(

        "Flux de reference",

        format_number(total)
    )

    columns[1].metric(

        "Captures IoT-23",

        quality.get(
            "number_of_files", 0
        )
    )

    columns[2].metric(

        "Flux Benign",

        format_number(
            labels.get("Benign", 0)
        )
    )

    columns[3].metric(

        "Flux Malicious",

        format_number(
            labels.get("Malicious", 0)
        )
    )

    columns = st.columns(4)

    columns[0].metric(

        "Documents MongoDB",

        format_number(

            mongo.get(
                "total_documents", 0
            )
        )
    )

    columns[1].metric(

        "Hosts Neo4j",

        format_number(

            neo.get(
                "total_hosts", 0
            )
        )
    )

    columns[2].metric(

        "Relations Neo4j",

        format_number(

            neo.get(
                "total_relationships", 0
            )
        )
    )

    columns[3].metric(

        "Tests reussis",

        f"{tests.get('passed_tests', 0)}/"
        f"{tests.get('total_tests', 0)}"
    )

    st.divider()

    left, right = st.columns(2)

    with left:

        label_chart(

            labels,

            "Distribution des classes"
        )

    with right:

        st.subheader(
            "Etat des services"
        )

        for name, connected in (
            check_connections().items()
        ):

            if connected:

                st.success(
                    f"{name} : Connecte"
                )

            else:

                st.error(
                    f"{name} : Deconnecte"
                )

    st.subheader(
        "Experimentation a grande echelle"
    )

    columns = st.columns(3)

    columns[0].metric(

        "Flux grande echelle",

        format_number(

            large.get(
                "expected_flows", 0
            )
        )
    )

    columns[1].metric(

        "Facteur de croissance",

        f"x{large.get('volume_multiplier', 0):.2f}"
    )

    columns[2].metric(

        "Validation",

        large.get(
            "status", "N/A"
        )
    )

    st.subheader(
        "Machine Learning - Random Forest V2"
    )

    columns = st.columns(3)

    columns[0].metric(

        "Accuracy",

        format_percent(
            ml.get("accuracy")
        )
    )

    columns[1].metric(

        "F1 Macro",

        format_percent(
            ml.get("f1_macro")
        )
    )

    recall = (

        ml.get(
            "classification_report", {}
        )

        .get("Malicious", {})

        .get("recall")
    )

    columns[2].metric(

        "Recall Malicious",

        format_percent(recall)
    )

    st.subheader(
        "Architecture du pipeline"
    )

    graph = graphviz.Digraph()

    graph.attr(
        rankdir="TB"
    )

    graph.attr(

        "node",

        shape="box",

        style="rounded,filled",

        fillcolor="#dbeafe",

        fontcolor="#172554"
    )

    graph.node(
        "raw",
        "IoT-23 - 23 captures"
    )

    graph.node(
        "clean",
        "Ingestion et nettoyage"
    )

    graph.node(
        "csv",
        "CSV nettoye"
    )

    graph.node(
        "mongo",
        "MongoDB"
    )

    graph.node(
        "neo",
        "Neo4j"
    )

    graph.node(
        "redis",
        "Redis"
    )

    graph.node(
        "ml",
        "Machine Learning V1 / V2"
    )

    graph.node(
        "report",
        "Rapports et tests"
    )

    graph.node(
        "dashboard",
        "Dashboard Streamlit"
    )

    graph.edge("raw", "clean")

    graph.edge("clean", "csv")

    for node in [

        "mongo",
        "neo",
        "redis",
        "ml"
    ]:

        graph.edge("csv", node)

        graph.edge(node, "report")

    graph.edge(
        "report",
        "dashboard"
    )

    st.graphviz_chart(graph)

    st.info(

        "Les modeles ML sont entraines "
        "sur la baseline de reference. "
        "La grande echelle constitue "
        "une experimentation de stockage "
        "et de traitement distincte."
    )


# ==========================================
# PAGE 2 : MONGODB
# ==========================================

def show_mongodb():

    st.title("🍃 MongoDB")

    st.caption(

        "Stockage documentaire, "
        "indexation et exploration des flux."
    )

    try:

        collection = mongo_collection()

        start = time.perf_counter()

        total = collection.count_documents({})

        query_time = (
            time.perf_counter() - start
        )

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

        columns = st.columns(4)

        columns[0].metric(

            "Documents",

            format_number(total)
        )

        columns[1].metric(

            "Benign",

            format_number(
                labels.get("Benign", 0)
            )
        )

        columns[2].metric(

            "Malicious",

            format_number(
                labels.get("Malicious", 0)
            )
        )

        columns[3].metric(

            "Temps de comptage",

            f"{query_time * 1000:.2f} ms"
        )

        label_chart(

            labels,

            "Distribution MongoDB"
        )

        st.subheader(
            "Distribution par capture"
        )

        captures = list(

            collection.aggregate([

                {
                    "$group": {
                        "_id": "$source_file",
                        "count": {"$sum": 1}
                    }
                },

                {
                    "$sort": {
                        "count": -1
                    }
                }
            ])
        )

        if captures:

            frame = pd.DataFrame(captures)

            frame = frame.rename(

                columns={

                    "_id": "Capture",

                    "count": "Flux"
                }
            )

            frame["Capture"] = (

                frame["Capture"]

                .astype(str)

                .str.extract(
                    r"(CTU-[^/]+)",
                    expand=False
                )

                .fillna(frame["Capture"])
            )

            fig = px.bar(

                frame,

                x="Flux",

                y="Capture",

                orientation="h",

                color="Flux",

                title="Flux par capture"
            )

            fig.update_layout(
                height=650
            )

            st.plotly_chart(

                fig,

                width="stretch"
            )

        st.subheader(
            "Exploration des documents"
        )

        label_filter = st.selectbox(

            "Filtrer les labels",

            [
                "Tous",
                "Benign",
                "Malicious"
            ]
        )

        limit = st.slider(

            "Nombre de documents",

            10,

            200,

            30,

            key="mongo_limit"
        )

        query = {}

        if label_filter != "Tous":

            query["label"] = label_filter

        documents = list(

            collection.find(

                query,

                {"_id": 0}

            ).limit(limit)
        )

        if documents:

            frame = pd.json_normalize(
                documents
            )

            st.dataframe(

                frame,

                width="stretch",

                hide_index=True
            )

            st.download_button(

                "Telecharger les documents",

                data=frame.to_csv(
                    index=False
                ),

                file_name="mongodb_export.csv",

                mime="text/csv"
            )

        st.subheader(
            "Index MongoDB"
        )

        st.json(

            collection.index_information()
        )

        with st.expander(
            "Exemple de requete MongoDB"
        ):

            st.code(

                """
db.network_flows.aggregate([
    {
        $group: {
            _id: "$label",
            count: {$sum: 1}
        }
    }
])
                """,

                language="javascript"
            )

        download_report(
            "mongo_import_metrics.json"
        )

    except Exception as error:

        st.error(
            f"Erreur MongoDB : {error}"
        )


# ==========================================
# PAGE 3 : NEO4J
# ==========================================

def show_neo4j():

    st.title("🕸️ Neo4j")

    st.caption(

        "Analyse des relations "
        "entre les adresses IP et les flux."
    )

    try:

        hosts = neo_query(
            """
            MATCH (h:Host)
            RETURN count(h) AS total
            """
        )[0]["total"]

        flows = neo_query(
            """
            MATCH (f:Flow)
            RETURN count(f) AS total
            """
        )[0]["total"]

        relationships = neo_query(
            """
            MATCH ()-[r:ORIGINATED|DESTINED_TO]->()
            RETURN count(r) AS total
            """
        )[0]["total"]

        columns = st.columns(4)

        columns[0].metric(

            "Hosts",

            format_number(hosts)
        )

        columns[1].metric(

            "Flows",

            format_number(flows)
        )

        columns[2].metric(

            "Total des noeuds",

            format_number(
                hosts + flows
            )
        )

        columns[3].metric(

            "Relations",

            format_number(
                relationships
            )
        )

        labels = {

            row["label"]: row["count"]

            for row in neo_query(
                """
                MATCH (f:Flow)

                RETURN f.label AS label,
                       count(f) AS count
                """
            )
        }

        label_chart(

            labels,

            "Distribution des flux Neo4j"
        )

        st.subheader(
            "Visualisation du graphe"
        )

        selected_label = st.selectbox(

            "Type de flux",

            [
                "Tous",
                "Benign",
                "Malicious"
            ],

            key="neo_label"
        )

        limit = st.slider(

            "Nombre de flux a visualiser",

            5,

            50,

            15,

            key="neo_limit"
        )

        query = """
        MATCH (s:Host)-[:ORIGINATED]->(f:Flow)
              -[:DESTINED_TO]->(d:Host)

        WHERE $label = 'Tous'
           OR f.label = $label

        RETURN s.ip AS source,
               f.flow_id AS flow_id,
               d.ip AS destination,
               f.label AS label

        LIMIT $limit
        """

        rows = neo_query(

            query,

            {
                "label": selected_label,
                "limit": limit
            }
        )

        if rows:

            graph = graphviz.Digraph()

            graph.attr(
                rankdir="LR"
            )

            for row in rows:

                src = str(
                    row["source"]
                )

                dst = str(
                    row["destination"]
                )

                flow_id = str(
                    row["flow_id"]
                )

                label = row["label"]

                color = (

                    "#fecaca"

                    if label == "Malicious"

                    else "#bbf7d0"
                )

                graph.node(

                    f"host_{src}",

                    label=src,

                    shape="ellipse",

                    style="filled",

                    fillcolor="#dbeafe",

                    fontcolor="#172554"
                )

                graph.node(

                    f"host_{dst}",

                    label=dst,

                    shape="ellipse",

                    style="filled",

                    fillcolor="#dbeafe",

                    fontcolor="#172554"
                )

                graph.node(

                    f"flow_{flow_id}",

                    label=label,

                    shape="box",

                    style="filled",

                    fillcolor=color,

                    fontcolor="#111827"
                )

                graph.edge(

                    f"host_{src}",

                    f"flow_{flow_id}"
                )

                graph.edge(

                    f"flow_{flow_id}",

                    f"host_{dst}"
                )

            st.graphviz_chart(graph)

            st.dataframe(

                pd.DataFrame(rows),

                width="stretch",

                hide_index=True
            )

        else:

            st.info(
                "Aucun flux correspondant."
            )

        st.subheader(
            "Top 10 des IP sources malveillantes"
        )

        top = neo_query(
            """
            MATCH (h:Host)-[:ORIGINATED]->(f:Flow)

            WHERE f.label = 'Malicious'

            RETURN h.ip AS IP,
                   count(f) AS Flux

            ORDER BY Flux DESC

            LIMIT 10
            """
        )

        if top:

            fig = px.bar(

                pd.DataFrame(top),

                x="Flux",

                y="IP",

                orientation="h",

                color_discrete_sequence=[
                    "#ef4444"
                ]
            )

            st.plotly_chart(

                fig,

                width="stretch"
            )

        with st.expander(
            "Requete Cypher utilisee"
        ):

            st.code(
                query,
                language="cypher"
            )

        st.caption(

            "Un noeud Host represente "
            "une adresse IP distincte, "
            "pas necessairement un "
            "equipement physique unique."
        )

        download_report(
            "neo4j_metrics.json"
        )

    except Exception as error:

        st.error(
            f"Erreur Neo4j : {error}"
        )


# ==========================================
# PAGE 4 : REDIS
# ==========================================

def show_redis():

    st.title("⚡ Redis")

    st.caption(

        "Statistiques agregees et "
        "analyse temporelle des flux IoT."
    )

    try:

        client = get_redis()

        start = time.perf_counter()

        total = int(

            client.get(
                "iot23:stats:total_flows"
            ) or 0
        )

        labels = redis_hash(
            "iot23:stats:labels"
        )

        latency = (

            time.perf_counter() - start

        ) * 1000

        ips = redis_hash(
            "iot23:stats:ip_flows"
        )

        malicious_ips = redis_hash(
            "iot23:stats:malicious_ips"
        )

        hourly = redis_hash(
            "iot23:stats:hourly"
        )

        hourly_malicious = redis_hash(
            "iot23:stats:hourly_malicious"
        )

        columns = st.columns(4)

        columns[0].metric(

            "Flux",

            format_number(total)
        )

        columns[1].metric(

            "IP sources",

            format_number(len(ips))
        )

        columns[2].metric(

            "Fenetres horaires",

            len(hourly)
        )

        columns[3].metric(

            "Latence de lecture",

            f"{latency:.3f} ms"
        )

        label_chart(

            labels,

            "Distribution des labels Redis"
        )

        st.subheader(
            "Analyse temporelle UTC"
        )

        temporal_rows = []

        for hour, count in hourly.items():

            temporal_rows.append({

                "Heure": hour,

                "Total": count,

                "Malicious":
                    hourly_malicious.get(
                        hour, 0
                    )
            })

        if temporal_rows:

            frame = pd.DataFrame(
                temporal_rows
            )

            frame["Heure"] = pd.to_datetime(

                frame["Heure"],

                utc=True,

                errors="coerce"
            )

            frame = frame.dropna(

                subset=["Heure"]

            ).sort_values("Heure")

            frame["Benign"] = (

                frame["Total"]
                - frame["Malicious"]
            )

            fig = px.scatter(

                frame,

                x="Heure",

                y=[
                    "Benign",
                    "Malicious"
                ],

                title="Activite par heure",

                color_discrete_map=COLORS
            )

            st.plotly_chart(

                fig,

                width="stretch"
            )

            st.dataframe(

                frame,

                width="stretch",

                hide_index=True
            )

            st.download_button(

                "Exporter les statistiques temporelles",

                data=frame.to_csv(
                    index=False
                ),

                file_name="redis_hourly.csv",

                mime="text/csv"
            )

        st.subheader(
            "Top 10 IP sources"
        )

        if ips:

            top_ips = pd.DataFrame(

                list(ips.items()),

                columns=[
                    "IP",
                    "Flux"
                ]
            ).nlargest(
                10, "Flux"
            )

            fig = px.bar(

                top_ips,

                x="Flux",

                y="IP",

                orientation="h"
            )

            st.plotly_chart(

                fig,

                width="stretch"
            )

        st.subheader(
            "IP sources malveillantes"
        )

        if malicious_ips:

            malicious_frame = pd.DataFrame(

                list(
                    malicious_ips.items()
                ),

                columns=[
                    "IP",
                    "Flux malveillants"
                ]
            ).nlargest(

                10,

                "Flux malveillants"
            )

            fig = px.bar(

                malicious_frame,

                x="Flux malveillants",

                y="IP",

                orientation="h",

                color_discrete_sequence=[
                    "#ef4444"
                ]
            )

            st.plotly_chart(

                fig,

                width="stretch"
            )

        st.info(

            "Redis stocke des compteurs "
            "historiques precalcules. "
            "Cette implementation ne constitue "
            "pas un flux reseau temps reel."
        )

        download_report(
            "redis_metrics.json"
        )

    except Exception as error:

        st.error(
            f"Erreur Redis : {error}"
        )


# ==========================================
# PAGE 5 : MACHINE LEARNING
# ==========================================

def show_machine_learning():

    st.title("🤖 Machine Learning")

    version = st.radio(

        "Version du modele",

        [
            "Random Forest V1",
            "Random Forest V2"
        ],

        horizontal=True
    )

    if version == "Random Forest V1":

        metrics_file = "ml_metrics.json"

        prediction_file = (
            "ml_predictions.csv"
        )

        model_file = (
            "random_forest_ids.joblib"
        )

    else:

        metrics_file = (
            "ml_metrics_v2.json"
        )

        prediction_file = (
            "ml_predictions_v2.csv"
        )

        model_file = (
            "random_forest_ids_v2.joblib"
        )

    metrics = load_json(
        metrics_file
    )

    if not metrics:

        st.warning(
            "Rapport ML indisponible."
        )

        return

    report = metrics.get(

        "classification_report",

        {}
    )

    malicious_recall = (

        report.get(
            "Malicious", {}
        ).get("recall")
    )

    benign_recall = (

        report.get(
            "Benign", {}
        ).get("recall")
    )

    columns = st.columns(4)

    columns[0].metric(

        "Accuracy",

        format_percent(
            metrics.get("accuracy")
        )
    )

    columns[1].metric(

        "Balanced Accuracy",

        format_percent(

            metrics.get(
                "balanced_accuracy"
            )
        )
    )

    columns[2].metric(

        "F1 Macro",

        format_percent(
            metrics.get("f1_macro")
        )
    )

    columns[3].metric(

        "Recall Malicious",

        format_percent(
            malicious_recall
        )
    )

    columns = st.columns(3)

    columns[0].metric(

        "Flux Train",

        format_number(

            metrics.get(
                "training_flows", 0
            )
        )
    )

    columns[1].metric(

        "Flux Test",

        format_number(

            metrics.get(
                "testing_flows", 0
            )
        )
    )

    columns[2].metric(

        "Recall Benign",

        format_percent(
            benign_recall
        )
    )

    st.subheader(
        "Matrice de confusion"
    )

    matrix = metrics.get(
        "confusion_matrix"
    )

    matrix_labels = metrics.get(

        "confusion_matrix_labels",

        ["Benign", "Malicious"]
    )

    if matrix:

        fig = px.imshow(

            matrix,

            x=matrix_labels,

            y=matrix_labels,

            text_auto=True,

            color_continuous_scale="Blues",

            labels={

                "x": "Prediction",

                "y": "Classe reelle",

                "color": "Nombre"
            }
        )

        st.plotly_chart(

            fig,

            width="stretch"
        )

        if (

            len(matrix) == 2

            and matrix_labels
            == ["Benign", "Malicious"]
        ):

            tn, fp = matrix[0]

            fn, tp = matrix[1]

            columns = st.columns(4)

            columns[0].metric(

                "True Negatives",

                format_number(tn)
            )

            columns[1].metric(

                "False Positives",

                format_number(fp)
            )

            columns[2].metric(

                "False Negatives",

                format_number(fn)
            )

            columns[3].metric(

                "True Positives",

                format_number(tp)
            )

            if tn + fp:

                fpr = fp / (tn + fp)

                st.warning(

                    f"Taux de fausses alertes : "
                    f"{fpr * 100:.2f}%"
                )

    st.subheader(
        "Rapport de classification"
    )

    if report:

        table_rows = []

        for label, values in report.items():

            if isinstance(values, dict):

                table_rows.append({

                    "Classe": label,

                    **values
                })

        if table_rows:

            st.dataframe(

                pd.DataFrame(
                    table_rows
                ).round(4),

                width="stretch",

                hide_index=True
            )

    st.subheader(
        "Separation Train / Test"
    )

    training = metrics.get(
        "training_captures", []
    )

    testing = metrics.get(
        "testing_captures", []
    )

    overlap = set(training) & set(testing)

    columns = st.columns(3)

    columns[0].metric(

        "Captures Train",

        len(training)
    )

    columns[1].metric(

        "Captures Test",

        len(testing)
    )

    columns[2].metric(

        "Captures communes",

        len(overlap)
    )

    if training and testing and not overlap:

        st.success(

            "Aucune capture commune "
            "entre Train et Test."
        )

    elif overlap:

        st.error(
            "Chevauchement Train/Test detecte."
        )

    with st.expander(
        "Captures d'entrainement"
    ):

        st.write(training)

    with st.expander(
        "Captures de test"
    ):

        st.write(testing)

    st.subheader(
        "Exemples de predictions"
    )

    prediction_path = (

        REPORTS / prediction_file
    )

    if prediction_path.exists():

        predictions = pd.read_csv(

            prediction_path,

            nrows=100
        )

        st.dataframe(

            predictions,

            width="stretch",

            hide_index=True
        )

        st.download_button(

            "Telecharger les predictions",

            data=prediction_path.read_bytes(),

            file_name=prediction_file,

            mime="text/csv"
        )

    model_path = MODELS / model_file

    if model_path.exists():

        st.success(

            f"Modele sauvegarde : "
            f"{model_file}"
        )

    else:

        st.warning(
            "Fichier modele indisponible."
        )

    st.warning(

        "Le modele est experimental. "
        "Le rappel Malicious est eleve, "
        "mais le nombre de fausses alertes "
        "limite son utilisation operationnelle."
    )

    download_report(
        metrics_file
    )


# ==========================================
# PAGE 6 : COMPARAISON V1 / V2
# ==========================================

def show_comparison():

    st.title("📊 Comparaison V1 / V2")

    v1 = load_json(
        "ml_metrics.json"
    )

    v2 = load_json(
        "ml_metrics_v2.json"
    )

    if not v1 or not v2:

        st.warning(

            "Les deux rapports ML "
            "sont necessaires."
        )

        return

    st.subheader(
        "Comparaison des performances"
    )

    metrics_names = {

        "accuracy": "Accuracy",

        "balanced_accuracy":
            "Balanced Accuracy",

        "f1_macro": "F1 Macro"
    }

    rows = []

    for key, label in metrics_names.items():

        first = v1.get(key)

        second = v2.get(key)

        if first is not None and second is not None:

            rows.append({

                "Metrique": label,

                "V1": first,

                "V2": second
            })

    for label in [

        "Benign",

        "Malicious"
    ]:

        first = (

            v1.get(
                "classification_report", {}
            )

            .get(label, {})

            .get("recall")
        )

        second = (

            v2.get(
                "classification_report", {}
            )

            .get(label, {})

            .get("recall")
        )

        if first is not None and second is not None:

            rows.append({

                "Metrique":
                    f"Recall {label}",

                "V1": first,

                "V2": second
            })

    if rows:

        comparison = pd.DataFrame(rows)

        comparison["Difference (points %)"] = (

            comparison["V2"]

            - comparison["V1"]

        ) * 100

        fig = px.bar(

            comparison,

            x="Metrique",

            y=["V1", "V2"],

            barmode="group",

            color_discrete_map=COLORS
        )

        fig.update_yaxes(

            tickformat=".0%",

            range=[0, 1.05]
        )

        st.plotly_chart(

            fig,

            width="stretch"
        )

        display = comparison.copy()

        for column in ["V1", "V2"]:

            display[column] = (

                display[column]

                .map(
                    lambda x:
                        f"{x * 100:.4f}%"
                )
            )

        display["Difference (points %)"] = (

            display["Difference (points %)"]

            .round(4)
        )

        st.dataframe(

            display,

            width="stretch",

            hide_index=True
        )

    st.subheader(
        "Matrices de confusion"
    )

    left, right = st.columns(2)

    for column, name, metrics in [

        (left, "V1", v1),

        (right, "V2", v2)
    ]:

        with column:

            matrix = metrics.get(
                "confusion_matrix"
            )

            labels = metrics.get(

                "confusion_matrix_labels",

                ["Benign", "Malicious"]
            )

            if matrix:

                fig = px.imshow(

                    matrix,

                    x=labels,

                    y=labels,

                    text_auto=True,

                    title=f"Random Forest {name}",

                    color_continuous_scale="Blues",

                    labels={

                        "x": "Prediction",

                        "y": "Classe reelle"
                    }
                )

                st.plotly_chart(

                    fig,

                    width="stretch"
                )

    st.subheader(
        "Analyse des erreurs"
    )

    m1 = v1.get("confusion_matrix")

    m2 = v2.get("confusion_matrix")

    if (

        m1 and m2

        and v1.get(
            "confusion_matrix_labels",
            ["Benign", "Malicious"]
        ) == ["Benign", "Malicious"]

        and v2.get(
            "confusion_matrix_labels",
            ["Benign", "Malicious"]
        ) == ["Benign", "Malicious"]
    ):

        errors = pd.DataFrame({

            "Type": [

                "False Positives",

                "False Negatives"
            ],

            "V1": [

                m1[0][1],

                m1[1][0]
            ],

            "V2": [

                m2[0][1],

                m2[1][0]
            ]
        })

        fig = px.bar(

            errors,

            x="Type",

            y=["V1", "V2"],

            barmode="group",

            text_auto=True,

            color_discrete_map=COLORS
        )

        st.plotly_chart(

            fig,

            width="stretch"
        )

        columns = st.columns(2)

        columns[0].metric(

            "Variation False Negatives",

            m2[1][0] - m1[1][0]
        )

        columns[1].metric(

            "Variation False Positives",

            m2[0][1] - m1[0][1]
        )

    st.subheader(
        "Comparabilite des experiences"
    )

    tests = load_json(
        "test_results.json"
    )

    ml_test = next(

        (

            item

            for item in tests.get(
                "results", []
            )

            if item.get("test")
            == "Machine Learning validation"
        ),

        {}
    )

    details = ml_test.get(
        "details", {}
    )

    if (

        ml_test.get("status") == "PASS"

        and isinstance(details, dict)

        and details.get("same_test_ids") is True
    ):

        st.success(

            "Les deux modeles ont ete "
            "evalues sur les memes identifiants "
            "de test."
        )

    else:

        st.info(

            "Consulter les tests pour "
            "confirmer la comparabilite."
        )

    comparison_path = (

        REPORTS / "ml_comparison.csv"
    )

    if comparison_path.exists():

        st.download_button(

            "Telecharger la comparaison",

            data=comparison_path.read_bytes(),

            file_name="ml_comparison.csv",

            mime="text/csv"
        )

    st.info(

        "La V2 introduit des variables "
        "derivees et une optimisation "
        "des hyperparametres. "
        "L'amelioration globale reste faible. "
        "Les performances doivent etre "
        "interpretees avec les fausses alertes."
    )


# ==========================================
# PAGE 7 : QUALITE DES DONNEES
# ==========================================

def show_quality():

    st.title("✅ Qualite des donnees")

    experiment = st.radio(

        "Experimentation",

        [

            "Baseline",

            "Grande echelle"
        ],

        horizontal=True
    )

    filename = (

        "quality_iot23.json"

        if experiment == "Baseline"

        else "quality_large.json"
    )

    quality = load_json(filename)

    if not quality:

        st.warning(

            "Rapport qualite indisponible."
        )

        return

    columns = st.columns(4)

    columns[0].metric(

        "Lignes brutes",

        format_number(

            quality.get(
                "raw_rows", 0
            )
        )
    )

    columns[1].metric(

        "Lignes nettoyees",

        format_number(

            quality.get(
                "clean_rows", 0
            )
        )
    )

    columns[2].metric(

        "Taux de conservation",

        format_percent(

            quality.get(
                "retention_ratio"
            )
        )
    )

    columns[3].metric(

        "Captures",

        quality.get(
            "number_of_files", 0
        )
    )

    columns = st.columns(4)

    columns[0].metric(

        "Lignes malformees",

        quality.get(
            "malformed_rows", 0
        )
    )

    columns[1].metric(

        "IP invalides",

        quality.get(
            "invalid_ip_rows", 0
        )
    )

    columns[2].metric(

        "Labels inconnus",

        quality.get(
            "unknown_label_rows", 0
        )
    )

    columns[3].metric(

        "Doublons retires par lot",

        quality.get(

            "dropped_duplicates_in_chunks",

            0
        )
    )

    label_chart(

        quality.get(
            "label_distribution", {}
        ),

        "Distribution apres nettoyage"
    )

    st.subheader(
        "Valeurs manquantes"
    )

    null_counts = quality.get(
        "null_counts", {}
    )

    if null_counts:

        null_frame = pd.DataFrame({

            "Variable": list(
                null_counts.keys()
            ),

            "Valeurs manquantes": list(
                null_counts.values()
            )
        })

        total = quality.get(
            "clean_rows", 0
        )

        if total:

            null_frame["Pourcentage"] = (

                null_frame[
                    "Valeurs manquantes"
                ]

                / total * 100
            ).round(2)

        fig = px.bar(

            null_frame.sort_values(

                "Valeurs manquantes"
            ),

            x="Valeurs manquantes",

            y="Variable",

            orientation="h",

            color="Valeurs manquantes"
        )

        fig.update_layout(
            height=650
        )

        st.plotly_chart(

            fig,

            width="stretch"
        )

        st.dataframe(

            null_frame,

            width="stretch",

            hide_index=True
        )

    st.subheader(
        "Traçabilite des captures"
    )

    statistics = quality.get(

        "file_statistics",

        []
    )

    if statistics:

        st.dataframe(

            pd.DataFrame(statistics),

            width="stretch",

            hide_index=True
        )

    st.subheader(
        "Performances du nettoyage"
    )

    columns = st.columns(3)

    columns[0].metric(

        "Temps",

        format_seconds(

            quality.get(
                "execution_time_seconds"
            )
        )
    )

    columns[1].metric(

        "Flux/seconde",

        format_number(

            quality.get(
                "rows_per_second"
            )
        )
    )

    columns[2].metric(

        "Limite par capture",

        format_number(

            quality.get(
                "max_rows_per_file"
            )
        )
    )

    st.info(

        "Un taux de conservation de 100% "
        "ne signifie pas que toutes les "
        "variables sont completes. "
        "Les valeurs manquantes sont "
        "documentees et conservees "
        "lorsque cela est necessaire."
    )

    with st.expander(
        "Rapport qualite complet"
    ):

        st.json(quality)

    download_report(filename)


# ==========================================
# PAGE 8 : BENCHMARKS
# ==========================================

def show_benchmarks():

    st.title("⏱️ Benchmarks")

    st.caption(

        "Mesures de performance "
        "de l'infrastructure Big Data."
    )

    quality = load_json(
        "quality_iot23.json"
    )

    mongo = load_json(
        "mongo_import_metrics.json"
    )

    neo = load_json(
        "neo4j_metrics.json"
    )

    cache = load_json(
        "redis_metrics.json"
    )

    st.subheader(
        "Performances de la baseline"
    )

    rows = []

    for name, report in [

        ("Nettoyage", quality),

        ("MongoDB", mongo),

        ("Neo4j", neo),

        ("Redis", cache)
    ]:

        if report:

            elapsed = report.get(

                "execution_time_seconds"
            )

            throughput = report.get(

                "flows_per_second",

                report.get(
                    "rows_per_second"
                )
            )

            if elapsed is not None:

                rows.append({

                    "Systeme": name,

                    "Temps (s)": elapsed,

                    "Flux/seconde":
                        throughput
                })

    if rows:

        frame = pd.DataFrame(rows)

        fig = px.bar(

            frame,

            x="Systeme",

            y="Temps (s)",

            color="Systeme",

            text_auto=".2f",

            color_discrete_map=COLORS
        )

        st.plotly_chart(

            fig,

            width="stretch"
        )

        st.dataframe(

            frame.round(4),

            width="stretch",

            hide_index=True
        )

    st.divider()

    st.subheader(
        "Benchmarks multi-volumes"
    )

    raw_path = (

        REPORTS / "benchmark_raw_results.csv"
    )

    if not raw_path.exists():

        st.warning(

            "Aucun resultat multi-volumes "
            "disponible."
        )

        return

    try:

        raw = pd.read_csv(raw_path)

        required = {

            "system",

            "volume",

            "repetition",

            "verified",

            "execution_time_seconds",

            "flows_per_second",

            "query_time_ms"
        }

        if not required.issubset(raw.columns):

            st.error(

                "Colonnes manquantes dans "
                "le fichier benchmark."
            )

            return

        valid = raw[

            raw["verified"]

            .astype(str)

            .str.lower()

            .eq("true")

        ].copy()

        valid = valid[

            valid["system"].isin([

                "MongoDB",

                "Neo4j",

                "Redis"
            ])

            & valid["volume"].isin([

                10000,

                50000,

                100000,

                173114
            ])

            & valid["repetition"].isin([

                1, 2, 3
            ])
        ]

        valid = valid.drop_duplicates(

            subset=[

                "system",

                "volume",

                "repetition"
            ],

            keep="last"
        )

        count = len(valid)

        columns = st.columns(3)

        columns[0].metric(

            "Experiences validees",

            f"{count}/36"
        )

        columns[1].metric(

            "Experiences restantes",

            max(36 - count, 0)
        )

        columns[2].metric(

            "Progression",

            f"{count / 36 * 100:.2f}%"
        )

        st.progress(

            min(count / 36, 1.0)
        )

        if count == 36:

            st.success(

                "Toutes les experiences "
                "sont validees."
            )

        else:

            st.warning(

                "Les benchmarks sont partiels. "
                "Les graphiques utilisent "
                "uniquement les mesures disponibles."
            )

        if valid.empty:

            st.info(

                "Aucune mesure valide."
            )

            return

        summary = (

            valid.groupby(

                [
                    "system",

                    "volume"
                ],

                as_index=False
            )

            .agg(

                repetitions=(

                    "repetition",

                    "count"
                ),

                mean_time_seconds=(

                    "execution_time_seconds",

                    "mean"
                ),

                median_time_seconds=(

                    "execution_time_seconds",

                    "median"
                ),

                mean_flows_per_second=(

                    "flows_per_second",

                    "mean"
                ),

                median_query_time_ms=(

                    "query_time_ms",

                    "median"
                )
            )
        )

        st.subheader(
            "Tableau des mesures"
        )

        st.dataframe(

            summary.round(4),

            width="stretch",

            hide_index=True
        )

        complete_groups = summary[

            summary["repetitions"] == 3
        ]

        st.caption(

            "Les courbes suivantes utilisent "
            "uniquement les groupes disposant "
            "des trois repetitions."
        )

        if not complete_groups.empty:

            for metric, title in [

                (

                    "mean_time_seconds",

                    "Temps moyen de traitement (s)"
                ),

                (

                    "mean_flows_per_second",

                    "Debit moyen (flux/s)"
                ),

                (

                    "median_query_time_ms",

                    "Latence mediane de lecture (ms)"
                )
            ]:

                fig = px.line(

                    complete_groups.sort_values(

                        "volume"
                    ),

                    x="volume",

                    y=metric,

                    color="system",

                    markers=True,

                    title=title,

                    color_discrete_map=COLORS
                )

                fig.update_xaxes(

                    title="Nombre de flux"
                )

                st.plotly_chart(

                    fig,

                    width="stretch"
                )

        with st.expander(

            "Mesures individuelles"
        ):

            st.dataframe(

                valid,

                width="stretch",

                hide_index=True
            )

        st.download_button(

            "Exporter les mesures disponibles",

            data=valid.to_csv(index=False),

            file_name="benchmark_raw_results.csv",

            mime="text/csv"
        )

        st.download_button(

            "Exporter la synthese",

            data=summary.to_csv(index=False),

            file_name="benchmark_summary.csv",

            mime="text/csv"
        )

    except Exception as error:

        st.error(

            f"Erreur de lecture des "
            f"benchmarks : {error}"
        )

    st.info(

        "MongoDB stocke des documents, "
        "Neo4j construit un graphe, "
        "et Redis conserve des agregations. "
        "Les operations ne sont donc "
        "pas strictement equivalentes."
    )


# ==========================================
# 9. SIDEBAR - NAVIGATION
# ==========================================

with st.sidebar:

    st.title("🛡️ IoT-23 IDS")

    st.caption(
        "Big Data Project - Master 2"
    )

    st.divider()

    page = st.radio(

        "Navigation",

        [

            "Vue generale",

            "MongoDB",

            "Neo4j",

            "Redis",

            "Machine Learning",

            "Comparaison V1 / V2",

            "Qualite des donnees",

            "Benchmarks",

            "Tests et validation",

            "Scalabilite"
        ]
    )

    st.divider()

    st.subheader(
        "Etat de l'infrastructure"
    )

    statuses = check_connections()

    for name, connected in statuses.items():

        if connected:

            st.success(
                f"{name} : Online"
            )

        else:

            st.error(
                f"{name} : Offline"
            )

    st.divider()

    if st.button(

        "Actualiser les connexions",

        width="stretch"
    ):

        st.rerun()

    st.caption(
        "Dashboard final V3"
    )

    st.caption(
        "IoT-23 Big Data IDS"
    )


# ==========================================
# 10. ROUTAGE DES PAGES
# ==========================================

if page == "Vue generale":

    show_overview()

elif page == "MongoDB":

    show_mongodb()

elif page == "Neo4j":

    show_neo4j()

elif page == "Redis":

    show_redis()

elif page == "Machine Learning":

    show_machine_learning()

elif page == "Comparaison V1 / V2":

    show_comparison()

elif page == "Qualite des donnees":

    show_quality()

elif page == "Benchmarks":

    show_benchmarks()

elif page == "Tests et validation":

    show_validation_page()

elif page == "Scalabilite":

    show_scalability_page()


# ==========================================
# 11. FOOTER
# ==========================================

st.divider()

st.caption(

    "IoT-23 Big Data IDS | "
    "MongoDB - Neo4j - Redis - "
    "Random Forest - Streamlit | "
    "Master 2 Big Data"
)
