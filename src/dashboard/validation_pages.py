
import json

from pathlib import Path

import pandas as pd
import streamlit as st
import plotly.express as px


# ==========================================
# CONFIGURATION
# ==========================================

ROOT = Path(__file__).resolve().parents[2]

REPORTS = ROOT / "reports"

COLORS = {
    "Benign": "#22c55e",
    "Malicious": "#ef4444",
    "Baseline": "#64748b",
    "Grande echelle": "#2563eb",
    "MongoDB": "#16a34a",
    "Neo4j": "#2563eb",
    "Redis": "#dc2626"
}


# ==========================================
# UTILITAIRES
# ==========================================

def load_json(filename):

    path = REPORTS / filename

    if not path.exists():

        return None

    try:

        return json.loads(
            path.read_text(
                encoding="utf-8-sig"
            )
        )

    except Exception as error:

        st.error(
            f"Erreur de lecture : {filename}"
        )

        st.caption(str(error))

        return None


def format_number(value):

    return f"{int(value):,}".replace(",", " ")


def download_json(data, filename):

    st.download_button(

        label=f"Telecharger {filename}",

        data=json.dumps(
            data,
            indent=4,
            ensure_ascii=False
        ),

        file_name=filename,

        mime="application/json",

        key=f"download_{filename}"
    )


# ==========================================
# PAGE 9 : TESTS ET VALIDATION
# ==========================================

def show_validation_page():

    st.title("Tests et validation")

    st.caption(
        "Validation de la coherence, "
        "de l'integrite et de la reproductibilite."
    )

    report = load_json("test_results.json")

    if report is None:

        st.warning(
            "Le rapport test_results.json "
            "n'est pas disponible."
        )

        return

    total = report.get("total_tests", 0)

    passed = report.get("passed_tests", 0)

    failed = report.get("failed_tests", 0)

    skipped = report.get("skipped_tests", 0)

    success_rate = report.get(
        "success_rate", 0
    )

    columns = st.columns(4)

    columns[0].metric(
        "Tests executes",
        total
    )

    columns[1].metric(
        "Tests reussis",
        passed
    )

    columns[2].metric(
        "Tests echoues",
        failed
    )

    columns[3].metric(
        "Taux de reussite",
        f"{success_rate:.2f}%"
    )

    st.progress(
        max(
            0.0,
            min(success_rate / 100, 1.0)
        )
    )

    if total > 0 and passed == total:

        st.success(
            "Tous les tests de validation "
            "ont reussi."
        )

    else:

        st.warning(
            "Certains tests restent a verifier."
        )

    col1, col2, col3 = st.columns(3)

    col1.metric(

        "Flux verifies",

        format_number(
            report.get("dataset_flows", 0)
        )
    )

    col2.metric(

        "Temps de validation",

        f"{report.get('execution_time_seconds', 0):.2f} s"
    )

    col3.metric(

        "Tests ignores",

        skipped
    )

    # --------------------------------------
    # DISTRIBUTION DES RESULTATS
    # --------------------------------------

    st.subheader("Distribution des resultats")

    status_df = pd.DataFrame({

        "Statut": [
            "PASS",
            "FAIL",
            "SKIP"
        ],

        "Nombre": [
            passed,
            failed,
            skipped
        ]
    })

    fig = px.pie(

        status_df,

        names="Statut",

        values="Nombre",

        hole=0.65,

        color="Statut",

        color_discrete_map={

            "PASS": "#22c55e",

            "FAIL": "#ef4444",

            "SKIP": "#f59e0b"
        }
    )

    st.plotly_chart(
        fig,
        use_container_width=True
    )

    # --------------------------------------
    # TABLEAU DES TESTS
    # --------------------------------------

    st.subheader("Resultats detailles")

    results = pd.DataFrame(
        report.get("results", [])
    )

    if not results.empty:

        display_df = results[

            [
                "test",
                "status",
                "execution_time_seconds"
            ]

        ].copy()

        display_df.columns = [

            "Test",

            "Statut",

            "Temps (s)"
        ]

        display_df["Temps (s)"] = (
            display_df["Temps (s)"].round(4)
        )

        st.dataframe(

            display_df,

            use_container_width=True,

            hide_index=True
        )

        fig = px.bar(

            display_df,

            x="Temps (s)",

            y="Test",

            color="Statut",

            orientation="h",

            color_discrete_map={

                "PASS": "#22c55e",

                "FAIL": "#ef4444",

                "SKIP": "#f59e0b"
            },

            title="Temps d'execution des tests"
        )

        fig.update_layout(
            height=550
        )

        st.plotly_chart(
            fig,
            use_container_width=True
        )

    # --------------------------------------
    # IDEMPOTENCE
    # --------------------------------------

    st.subheader("Validation de l'idempotence")

    idempotence = next(

        (
            item

            for item in report.get("results", [])

            if item["test"]
            == "Pipeline idempotence"
        ),

        None
    )

    if idempotence:

        details = idempotence.get(
            "details", {}
        )

        if idempotence["status"] == "PASS":

            st.success(

                "La reexecution du pipeline "
                "ne modifie pas les donnees "
                "deja importees."
            )

        else:

            st.warning(
                "Idempotence non validee."
            )

        if isinstance(details, dict):

            st.metric(

                "Nouveaux documents MongoDB",

                details.get(
                    "mongodb_new_documents",
                    "N/A"
                )
            )

            checks = {

                "Contenu MongoDB inchange":
                    "mongo_content_unchanged",

                "Contenu Neo4j inchange":
                    "neo4j_content_unchanged",

                "Relations Neo4j inchangees":
                    "neo4j_relationships_unchanged",

                "Compteurs Redis inchanges":
                    "redis_counters_unchanged"
            }

            for label, key in checks.items():

                if details.get(key) is True:

                    st.success(label)

                else:

                    st.warning(
                        f"{label} : non confirme"
                    )

    # --------------------------------------
    # DETAILS COMPLETS
    # --------------------------------------

    st.subheader("Details techniques")

    for item in report.get("results", []):

        with st.expander(
            item["test"]
        ):

            st.write(
                "Statut :", item["status"]
            )

            st.write(

                "Temps :",

                item["execution_time_seconds"],

                "secondes"
            )

            details = item.get("details")

            if isinstance(
                details,
                (dict, list)
            ):

                st.json(details)

            else:

                st.write(details)

    st.info(

        "Ces 13 tests concernent "
        "l'experimentation de reference "
        "sur 173 114 flux."
    )

    download_json(
        report,
        "test_results.json"
    )


# ==========================================
# PAGE 10 : SCALABILITE
# ==========================================

def show_scalability_page():

    st.title("Scalabilite et grande echelle")

    st.caption(

        "Evaluation de l'infrastructure "
        "sur plusieurs volumes de donnees."
    )

    large = load_json(
        "large_scale_metrics.json"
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

    if large is None:

        st.warning(
            "Rapport grande echelle indisponible."
        )

        return

    baseline = large.get(
        "baseline_flows", 0
    )

    large_volume = large.get(
        "expected_flows", 0
    )

    multiplier = large.get(
        "volume_multiplier", 0
    )

    col1, col2, col3 = st.columns(3)

    col1.metric(

        "Baseline",

        format_number(baseline)
    )

    col2.metric(

        "Grande echelle",

        format_number(large_volume),

        delta=format_number(
            large_volume - baseline
        )
    )

    col3.metric(

        "Facteur de croissance",

        f"x{multiplier:.2f}"
    )

    if large.get("status") == "PASS":

        st.success(

            "Experimentation a grande "
            "echelle validee."
        )

    else:

        st.warning(
            "Experimentation non finalisee."
        )

    # --------------------------------------
    # COMPARAISON DES VOLUMES
    # --------------------------------------

    st.subheader("Volumes traites")

    volumes = pd.DataFrame({

        "Experimentation": [

            "Baseline",

            "Grande echelle"
        ],

        "Flux": [

            baseline,

            large_volume
        ]
    })

    fig = px.bar(

        volumes,

        x="Experimentation",

        y="Flux",

        color="Experimentation",

        text_auto=True,

        color_discrete_map=COLORS
    )

    st.plotly_chart(
        fig,
        use_container_width=True
    )

    # --------------------------------------
    # DISTRIBUTION DES CLASSES
    # --------------------------------------

    st.subheader("Distribution des classes")

    baseline_labels = (

        quality.get(
            "label_distribution", {}
        )

        if quality else {}
    )

    large_quality = large.get(
        "quality", {}
    )

    large_labels = large_quality.get(

        "label_distribution", {}
    )

    label_rows = []

    for experiment, labels in [

        (
            "Baseline",
            baseline_labels
        ),

        (
            "Grande echelle",
            large_labels
        )
    ]:

        for label, count in labels.items():

            label_rows.append({

                "Experimentation": experiment,

                "Label": label,

                "Flux": count
            })

    if label_rows:

        label_df = pd.DataFrame(
            label_rows
        )

        fig = px.bar(

            label_df,

            x="Experimentation",

            y="Flux",

            color="Label",

            barmode="stack",

            text_auto=True,

            color_discrete_map=COLORS
        )

        st.plotly_chart(
            fig,
            use_container_width=True
        )

    # --------------------------------------
    # VALIDATION DES TROIS SYSTEMES
    # --------------------------------------

    st.subheader("Validation grande echelle")

    large_mongo = large.get(
        "mongodb", {}
    )

    large_neo = large.get(
        "neo4j", {}
    )

    large_redis = large.get(
        "redis", {}
    )

    columns = st.columns(3)

    columns[0].metric(

        "MongoDB - Documents",

        format_number(

            large_mongo.get(
                "total_documents", 0
            )
        )
    )

    columns[1].metric(

        "Neo4j - Flows",

        format_number(

            large_neo.get(
                "total_flows", 0
            )
        )
    )

    columns[2].metric(

        "Redis - Flux",

        format_number(

            large_redis.get(
                "total_flows_redis", 0
            )
        )
    )

    columns = st.columns(3)

    columns[0].metric(

        "Neo4j - Hosts",

        format_number(

            large_neo.get(
                "total_hosts", 0
            )
        )
    )

    columns[1].metric(

        "Neo4j - Relations",

        format_number(

            large_neo.get(
                "total_relationships", 0
            )
        )
    )

    columns[2].metric(

        "Redis - Fenetres horaires",

        large_redis.get(
            "time_windows", 0
        )
    )

    validation = large.get(
        "validation", {}
    )

    checks = {

        "Cohérence des volumes":
            "counts_ok",

        "Cohérence des labels":
            "labels_ok",

        "Cohérence des relations":
            "relationships_ok"
    }

    for label, key in checks.items():

        if validation.get(key) is True:

            st.success(
                f"{label} : PASS"
            )

        else:

            st.warning(
                f"{label} : non valide"
            )

    # --------------------------------------
    # COMPARAISON DES PERFORMANCES
    # --------------------------------------

    st.subheader("Comparaison des performances")

    sources = [

        (
            "Nettoyage",
            quality,
            large_quality
        ),

        (
            "MongoDB",
            mongo,
            large_mongo
        ),

        (
            "Neo4j",
            neo,
            large_neo
        ),

        (
            "Redis",
            cache,
            large_redis
        )
    ]

    performance_rows = []

    for name, first, second in sources:

        for experiment, report in [

            (
                "Baseline",
                first
            ),

            (
                "Grande echelle",
                second
            )
        ]:

            if report:

                elapsed = report.get(
                    "execution_time_seconds"
                )

                if elapsed is not None:

                    performance_rows.append({

                        "Systeme": name,

                        "Experimentation":
                            experiment,

                        "Temps (s)": elapsed
                    })

    if performance_rows:

        performance = pd.DataFrame(
            performance_rows
        )

        fig = px.bar(

            performance,

            x="Systeme",

            y="Temps (s)",

            color="Experimentation",

            barmode="group",

            text_auto=".2f",

            color_discrete_map=COLORS
        )

        st.plotly_chart(
            fig,
            use_container_width=True
        )

        st.dataframe(

            performance.round(4),

            use_container_width=True,

            hide_index=True
        )

    st.info(

        "Les implementations et tailles "
        "des lots ne sont pas strictement "
        "identiques entre les deux experiences. "
        "Cette comparaison montre la capacite "
        "de traitement, pas uniquement "
        "l'effet du volume."
    )

    # --------------------------------------
    # DEBIT DE TRAITEMENT
    # --------------------------------------

    st.subheader("Debit a grande echelle")

    throughput_rows = []

    for name, report in [

        (
            "MongoDB",
            large_mongo
        ),

        (
            "Neo4j",
            large_neo
        ),

        (
            "Redis",
            large_redis
        )
    ]:

        value = report.get(
            "flows_per_second"
        )

        if value is not None:

            throughput_rows.append({

                "Systeme": name,

                "Flux/seconde": value
            })

    if throughput_rows:

        throughput = pd.DataFrame(
            throughput_rows
        )

        fig = px.bar(

            throughput,

            x="Systeme",

            y="Flux/seconde",

            color="Systeme",

            text_auto=".0f",

            color_discrete_map=COLORS
        )

        st.plotly_chart(
            fig,
            use_container_width=True
        )

    # --------------------------------------
    # BENCHMARKS MULTI-VOLUMES
    # --------------------------------------

    st.subheader("Benchmarks multi-volumes")

    summary_path = (
        REPORTS / "benchmark_summary.csv"
    )

    raw_path = (
        REPORTS / "benchmark_raw_results.csv"
    )

    benchmark_report = load_json(
        "benchmark_scalability.json"
    )

    if raw_path.exists():

        raw = pd.read_csv(raw_path)

        required = {

            "system",

            "volume",

            "repetition",

            "verified"
        }

        if required.issubset(raw.columns):

            valid = raw[

                raw["verified"]
                .astype(str)
                .str.lower()
                .eq("true")
            ].copy()

            completed = valid.drop_duplicates(

                subset=[
                    "system",
                    "volume",
                    "repetition"
                ]
            )

            count = len(completed)

            st.metric(
                "Experiences validees",
                f"{count}/36"
            )

            st.progress(
                min(count / 36, 1.0)
            )

            if count == 36:

                st.success(
                    "36 experiences validees."
                )

            else:

                st.warning(

                    "Les benchmarks "
                    "ne sont pas encore complets."
                )

    if summary_path.exists():

        summary = pd.read_csv(
            summary_path
        )

        st.dataframe(

            summary,

            use_container_width=True,

            hide_index=True
        )

        graphs = [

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
        ]

        for column, title in graphs:

            if column in summary.columns:

                fig = px.line(

                    summary.sort_values(
                        "volume"
                    ),

                    x="volume",

                    y=column,

                    color="system",

                    markers=True,

                    title=title,

                    color_discrete_map=COLORS
                )

                st.plotly_chart(

                    fig,

                    use_container_width=True
                )

        st.download_button(

            "Telecharger les benchmarks",

            data=summary.to_csv(
                index=False
            ),

            file_name="benchmark_summary.csv",

            mime="text/csv"
        )

    else:

        st.warning(

            "Le rapport de synthese "
            "des benchmarks est indisponible."
        )

    if benchmark_report:

        with st.expander(

            "Methodologie des benchmarks"
        ):

            st.json(

                benchmark_report.get(
                    "methodology", {}
                )
            )

    # --------------------------------------
    # LIMITATIONS
    # --------------------------------------

    st.subheader("Limitations experimentales")

    st.markdown("""

- L'experience utilise un sous-ensemble
  des 23 captures originales IoT-23.

- Les modeles Random Forest V1 et V2
  ont ete entraines sur la baseline.

- Redis conserve des statistiques agregees,
  contrairement a MongoDB et Neo4j.

- Le traitement Redis est un traitement
  historique par lots.

- Les tests complets d'idempotence concernent
  la baseline de 173 114 flux.

- Les performances dependent des ressources
  de la machine et de Docker.

""")

    download_json(

        large,

        "large_scale_metrics.json"
    )


# ==========================================
# EXECUTION AUTONOME DU MODULE
# ==========================================

if __name__ == "__main__":

    st.set_page_config(

        page_title="IoT-23 Validation",

        page_icon="shield",

        layout="wide"
    )

    page = st.sidebar.radio(

        "Navigation",

        [
            "Tests et validation",
            "Scalabilite"
        ]
    )

    if page == "Tests et validation":

        show_validation_page()

    else:

        show_scalability_page()
