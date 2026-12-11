
import json
import time
from pathlib import Path

import numpy as np
import pandas as pd
import joblib
import matplotlib

matplotlib.use("Agg")

import matplotlib.pyplot as plt

from sklearn.compose import ColumnTransformer
from sklearn.preprocessing import OneHotEncoder
from sklearn.impute import SimpleImputer
from sklearn.pipeline import Pipeline
from sklearn.ensemble import RandomForestClassifier

from sklearn.model_selection import (
    GroupShuffleSplit,
    RandomizedSearchCV
)

from sklearn.metrics import (
    accuracy_score,
    balanced_accuracy_score,
    classification_report,
    confusion_matrix,
    ConfusionMatrixDisplay,
    f1_score
)


# ==========================================
# 1. CONFIGURATION
# ==========================================

CSV_PATH = Path(
    "data/cleaned/iot23_full_clean.csv"
)

REPORTS_DIR = Path("reports")

MODELS_DIR = Path("models")

RANDOM_STATE = 42

LABELS = ["Benign", "Malicious"]

BASE_FEATURES = [
    "id.orig_p",
    "id.resp_p",
    "duration",
    "orig_bytes",
    "resp_bytes",
    "missed_bytes",
    "orig_pkts",
    "orig_ip_bytes",
    "resp_pkts",
    "resp_ip_bytes",
]

CATEGORICAL_FEATURES = [
    "proto",
    "service",
    "conn_state",
]

ENGINEERED_FEATURES = [
    "total_bytes",
    "total_packets",
    "bytes_ratio",
    "packets_ratio",
    "bytes_per_second",
    "packets_per_second",
    "avg_packet_size",
]

NUMERIC_FEATURES = (
    BASE_FEATURES + ENGINEERED_FEATURES
)


# ==========================================
# 2. FEATURE ENGINEERING
# ==========================================

def create_features(df):

    X = df[
        BASE_FEATURES + CATEGORICAL_FEATURES
    ].copy()

    # Conversion des variables numeriques
    for col in BASE_FEATURES:

        X[col] = pd.to_numeric(
            X[col],
            errors="coerce"
        )

    # Nombre total d'octets
    X["total_bytes"] = (
        X["orig_bytes"]
        + X["resp_bytes"]
    )

    # Nombre total de paquets
    X["total_packets"] = (
        X["orig_pkts"]
        + X["resp_pkts"]
    )

    # Ratio des octets
    X["bytes_ratio"] = (
        X["orig_bytes"]
        / (X["resp_bytes"] + 1)
    )

    # Ratio des paquets
    X["packets_ratio"] = (
        X["orig_pkts"]
        / (X["resp_pkts"] + 1)
    )

    # Eviter la division par zero
    valid_duration = X["duration"].where(
        X["duration"] > 0
    )

    # Octets par seconde
    X["bytes_per_second"] = (
        X["total_bytes"]
        / valid_duration
    )

    # Paquets par seconde
    X["packets_per_second"] = (
        X["total_packets"]
        / valid_duration
    )

    # Taille IP moyenne des paquets
    X["avg_packet_size"] = (
        X["orig_ip_bytes"]
        + X["resp_ip_bytes"]
    ) / X["total_packets"].where(
        X["total_packets"] > 0
    )

    # Gestion des valeurs infinies
    X = X.replace(
        [np.inf, -np.inf],
        np.nan
    )

    # Gestion des variables categorielles
    for col in CATEGORICAL_FEATURES:

        X[col] = (
            X[col]
            .fillna("Unknown")
            .astype(str)
        )

    return X


# ==========================================
# 3. SCORER F1 MACRO CORRIGE
# ==========================================

def macro_f1_scorer(estimator, X, y_true):

    y_pred = estimator.predict(X)

    return f1_score(
        y_true,
        y_pred,
        labels=LABELS,
        average="macro",
        zero_division=0
    )


# ==========================================
# 4. ENTRAINEMENT RANDOM FOREST V2
# ==========================================

def train_ids_v2():

    start = time.perf_counter()

    REPORTS_DIR.mkdir(
        parents=True,
        exist_ok=True
    )

    MODELS_DIR.mkdir(
        parents=True,
        exist_ok=True
    )

    if not CSV_PATH.exists():

        raise FileNotFoundError(
            f"Dataset not found: {CSV_PATH}"
        )

    # ======================================
    # CHARGEMENT DU RAPPORT V1
    # ======================================

    baseline_path = (
        REPORTS_DIR / "ml_metrics.json"
    )

    if not baseline_path.exists():

        raise FileNotFoundError(
            "Baseline V1 report not found."
        )

    with baseline_path.open(
        encoding="utf-8"
    ) as file:

        baseline = json.load(file)

    # ======================================
    # CHARGEMENT DE LA DATASET
    # ======================================

    print("Loading IoT-23 dataset...")

    df = pd.read_csv(
        CSV_PATH,

        usecols=(
            BASE_FEATURES
            + CATEGORICAL_FEATURES
            + [
                "record_id",
                "source_file",
                "label"
            ]
        ),

        dtype={
            "record_id": str,
            "source_file": str
        },

        low_memory=False
    )

    df = df[
        df["label"].isin(LABELS)
    ].copy().reset_index(drop=True)

    if df.empty:

        raise ValueError(
            "Dataset contains no valid flows."
        )

    if df["record_id"].isna().any():

        raise ValueError(
            "Missing record_id"
        )

    if df["record_id"].duplicated().any():

        raise ValueError(
            "Duplicate record_id"
        )

    if df["source_file"].isna().any():

        raise ValueError(
            "Missing source_file"
        )

    print(f"Total flows: {len(df)}")

    # ======================================
    # MEME TRAIN / TEST QUE V1
    # ======================================

    train_captures = set(
        baseline["training_captures"]
    )

    test_captures = set(
        baseline["testing_captures"]
    )

    if train_captures & test_captures:

        raise ValueError(
            "Data leakage between captures"
        )

    train_mask = df["source_file"].isin(
        train_captures
    )

    test_mask = df["source_file"].isin(
        test_captures
    )

    if not (train_mask | test_mask).all():

        raise ValueError(
            "Unexpected captures in dataset"
        )

    if (
        int(train_mask.sum())
        != baseline["training_flows"]
    ):

        raise ValueError(
            "Train size differs from V1"
        )

    if (
        int(test_mask.sum())
        != baseline["testing_flows"]
    ):

        raise ValueError(
            "Test size differs from V1"
        )

    # ======================================
    # VERIFICATION DES DONNEES V1 ET V2
    # ======================================

    old_predictions_path = (
        REPORTS_DIR / "ml_predictions.csv"
    )

    if not old_predictions_path.exists():

        raise FileNotFoundError(
            "V1 predictions not found."
        )

    old_predictions = pd.read_csv(
        old_predictions_path,
        dtype={"record_id": str}
    )

    current_test = df.loc[
        test_mask,
        ["record_id", "label"]
    ].set_index(
        "record_id"
    )["label"].sort_index()

    old_test = old_predictions.set_index(
        "record_id"
    )["actual_label"].sort_index()

    if not current_test.equals(
        old_test.rename("label")
    ):

        raise ValueError(
            "Test records differ from V1"
        )

    print(
        "Train/Test verification: OK"
    )

    # ======================================
    # EXTRACTION DES CARACTERISTIQUES
    # ======================================

    X = create_features(df)

    y = df["label"]

    X_train = X.loc[
        train_mask
    ].reset_index(drop=True)

    X_test = X.loc[
        test_mask
    ].reset_index(drop=True)

    y_train = y.loc[
        train_mask
    ].reset_index(drop=True)

    y_test = y.loc[
        test_mask
    ].reset_index(drop=True)

    groups_train = df.loc[
        train_mask,
        "source_file"
    ].reset_index(drop=True)

    if set(y_train) != set(LABELS):

        raise ValueError(
            "Both classes are required in training."
        )

    if set(y_test) != set(LABELS):

        raise ValueError(
            "Both classes are required in testing."
        )

    print(
        f"Training flows: {len(X_train)}"
    )

    print(
        f"Testing flows: {len(X_test)}"
    )

    print(
        f"Training captures: "
        f"{len(train_captures)}"
    )

    print(
        f"Testing captures: "
        f"{len(test_captures)}"
    )

    print(
        f"Numeric features: "
        f"{len(NUMERIC_FEATURES)}"
    )

    print(
        f"Categorical features: "
        f"{len(CATEGORICAL_FEATURES)}"
    )

    # ======================================
    # PREPROCESSING
    # ======================================

    preprocessing = ColumnTransformer([

        (
            "numeric",

            SimpleImputer(
                strategy="median",
                keep_empty_features=True
            ),

            NUMERIC_FEATURES
        ),

        (
            "categorical",

            OneHotEncoder(
                handle_unknown="ignore"
            ),

            CATEGORICAL_FEATURES
        )
    ])

    # ======================================
    # PIPELINE RANDOM FOREST
    # ======================================

    pipeline = Pipeline([

        (
            "preprocessing",
            preprocessing
        ),

        (
            "classifier",

            RandomForestClassifier(
                random_state=RANDOM_STATE,
                n_jobs=2
            )
        )
    ])

    # ======================================
    # VALIDATION INTERNE PAR CAPTURE
    # ======================================

    splitter = GroupShuffleSplit(
        n_splits=50,
        test_size=0.25,
        random_state=RANDOM_STATE
    )

    cv_splits = []

    for train_idx, val_idx in splitter.split(
        X_train,
        y_train,
        groups_train
    ):

        if (
            set(y_train.iloc[train_idx])
            != set(LABELS)
        ):

            continue

        if (
            set(y_train.iloc[val_idx])
            != set(LABELS)
        ):

            continue

        cv_splits.append(
            (train_idx, val_idx)
        )

        if len(cv_splits) == 3:

            break

    if len(cv_splits) < 3:

        raise ValueError(
            "Not enough valid group splits."
        )

    # ======================================
    # OPTIMISATION DES HYPERPARAMETRES
    # ======================================

    parameters = {

        "classifier__n_estimators": [
            100,
            150,
            200
        ],

        "classifier__max_depth": [
            15,
            20,
            30,
            None
        ],

        "classifier__min_samples_leaf": [
            1,
            2,
            5,
            10
        ],

        "classifier__class_weight": [
            None,
            "balanced",
            "balanced_subsample"
        ],

        "classifier__max_features": [
            "sqrt",
            "log2"
        ]
    }

    # ======================================
    # RANDOMIZED SEARCH - SCORER CORRIGE
    # ======================================

    search = RandomizedSearchCV(

        estimator=pipeline,

        param_distributions=parameters,

        n_iter=8,

        scoring=macro_f1_scorer,

        cv=cv_splits,

        random_state=RANDOM_STATE,

        n_jobs=1,

        verbose=2,

        refit=True,

        error_score="raise"
    )

    print(
        "\nOptimizing Random Forest V2..."
    )

    training_start = time.perf_counter()

    search.fit(
        X_train,
        y_train
    )

    training_time = (
        time.perf_counter()
        - training_start
    )

    model = search.best_estimator_

    print("\nBest parameters:")

    print(search.best_params_)

    print(
        f"Best validation F1: "
        f"{search.best_score_:.4f}"
    )

    # ======================================
    # PREDICTION SUR LE TEST
    # ======================================

    prediction_start = time.perf_counter()

    y_pred = model.predict(X_test)

    prediction_time = (
        time.perf_counter()
        - prediction_start
    )

    # ======================================
    # EVALUATION DU MODELE
    # ======================================

    accuracy = accuracy_score(
        y_test,
        y_pred
    )

    balanced_accuracy = (
        balanced_accuracy_score(
            y_test,
            y_pred
        )
    )

    f1 = f1_score(
        y_test,
        y_pred,
        labels=LABELS,
        average="macro",
        zero_division=0
    )

    report = classification_report(
        y_test,
        y_pred,
        labels=LABELS,
        output_dict=True,
        zero_division=0
    )

    cm = confusion_matrix(
        y_test,
        y_pred,
        labels=LABELS
    )

    tn, fp, fn, tp = (
        int(value)
        for value in cm.ravel()
    )

    print(
        "\n--- Random Forest V2 Results ---"
    )

    print(
        f"Accuracy: {accuracy:.4f}"
    )

    print(
        f"Balanced accuracy: "
        f"{balanced_accuracy:.4f}"
    )

    print(
        f"F1 macro: {f1:.4f}"
    )

    print(

        classification_report(
            y_test,
            y_pred,
            labels=LABELS,
            zero_division=0
        )
    )

    print(
        f"False positives: {fp}"
    )

    print(
        f"False negatives: {fn}"
    )

    # ======================================
    # MATRICE DE CONFUSION
    # ======================================

    fig, ax = plt.subplots(
        figsize=(7, 6)
    )

    ConfusionMatrixDisplay(

        confusion_matrix=cm,

        display_labels=LABELS

    ).plot(

        ax=ax,

        cmap="Blues",

        values_format="d"
    )

    ax.set_title(
        "IoT-23 IDS - Random Forest V2"
    )

    fig.tight_layout()

    fig.savefig(

        REPORTS_DIR
        / "confusion_matrix_v2.png",

        dpi=150
    )

    plt.close(fig)

    # ======================================
    # IMPORTANCE DES CARACTERISTIQUES
    # ======================================

    feature_names = model.named_steps[
        "preprocessing"
    ].get_feature_names_out()

    importances = model.named_steps[
        "classifier"
    ].feature_importances_

    feature_importance = sorted(

        [
            {
                "feature": str(name),
                "importance": float(value)
            }

            for name, value in zip(
                feature_names,
                importances
            )
        ],

        key=lambda item: item["importance"],

        reverse=True
    )

    # ======================================
    # SAUVEGARDE DU MODELE
    # ======================================

    model_path = (

        MODELS_DIR
        / "random_forest_ids_v2.joblib"
    )

    joblib.dump(
        model,
        model_path
    )

    # ======================================
    # EXPORT DES CARACTERISTIQUES
    # ======================================

    export_df = X.copy()

    export_df["record_id"] = df["record_id"]

    export_df["source_file"] = df["source_file"]

    export_df["label"] = df["label"]

    export_df["split"] = np.where(
        train_mask,
        "train",
        "test"
    )

    features_path = Path(
        "data/cleaned/iot23_features_v2.csv"
    )

    export_df.to_csv(
        features_path,
        index=False
    )

    # ======================================
    # EXPORT DES PREDICTIONS
    # ======================================

    predictions = pd.DataFrame({

        "record_id": df.loc[
            test_mask,
            "record_id"
        ].values,

        "source_file": df.loc[
            test_mask,
            "source_file"
        ].values,

        "actual_label": y_test.values,

        "predicted_label": y_pred
    })

    predictions.to_csv(

        REPORTS_DIR
        / "ml_predictions_v2.csv",

        index=False
    )

    # ======================================
    # RAPPORT DES METRIQUES V2
    # ======================================

    metrics = {

        "model": "RandomForestClassifier",

        "version": "V2",

        "source_csv": str(CSV_PATH),

        "total_flows": len(df),

        "training_flows": len(X_train),

        "testing_flows": len(X_test),

        "test_ratio": (
            len(X_test) / len(df)
        ),

        "training_captures": sorted(
            train_captures
        ),

        "testing_captures": sorted(
            test_captures
        ),

        "split_method": (
            "Same group split as V1"
        ),

        "validation_method": (
            "GroupShuffleSplit"
        ),

        "validation_splits": len(cv_splits),

        "best_validation_f1": float(
            search.best_score_
        ),

        "best_parameters": (
            search.best_params_
        ),

        "numeric_features": NUMERIC_FEATURES,

        "categorical_features": (
            CATEGORICAL_FEATURES
        ),

        "features": (
            NUMERIC_FEATURES
            + CATEGORICAL_FEATURES
        ),

        "random_state": RANDOM_STATE,

        "accuracy": float(accuracy),

        "balanced_accuracy": float(
            balanced_accuracy
        ),

        "f1_macro": float(f1),

        "classification_report": report,

        "confusion_matrix": cm.tolist(),

        "confusion_matrix_labels": LABELS,

        "true_negatives": tn,

        "false_positives": fp,

        "false_negatives": fn,

        "true_positives": tp,

        "false_positive_rate": (
            fp / (fp + tn)
            if fp + tn > 0
            else 0
        ),

        "false_negative_rate": (
            fn / (fn + tp)
            if fn + tp > 0
            else 0
        ),

        "feature_importance": (
            feature_importance
        ),

        "training_time_seconds": round(
            training_time,
            4
        ),

        "prediction_time_seconds": round(
            prediction_time,
            4
        ),

        "execution_time_seconds": round(
            time.perf_counter() - start,
            4
        ),

        "model_path": str(model_path),

        "features_export": str(
            features_path
        )
    }

    report_path = (

        REPORTS_DIR
        / "ml_metrics_v2.json"
    )

    report_path.write_text(

        json.dumps(
            metrics,
            indent=4,
            ensure_ascii=False
        ),

        encoding="utf-8"
    )

    # ======================================
    # COMPARAISON V1 / V2
    # ======================================

    comparison = pd.DataFrame({

        "Metric": [

            "Accuracy",

            "Balanced accuracy",

            "F1 Macro",

            "Recall Benign",

            "Recall Malicious",

            "False positives",

            "False negatives"
        ],

        "V1": [

            baseline["accuracy"],

            baseline["balanced_accuracy"],

            baseline["f1_macro"],

            baseline[
                "classification_report"
            ]["Benign"]["recall"],

            baseline[
                "classification_report"
            ]["Malicious"]["recall"],

            baseline[
                "confusion_matrix"
            ][0][1],

            baseline[
                "confusion_matrix"
            ][1][0]
        ],

        "V2": [

            accuracy,

            balanced_accuracy,

            f1,

            report["Benign"]["recall"],

            report["Malicious"]["recall"],

            fp,

            fn
        ]
    })

    comparison["Difference"] = (
        comparison["V2"]
        - comparison["V1"]
    )

    comparison.to_csv(

        REPORTS_DIR
        / "ml_comparison.csv",

        index=False
    )

    # ======================================
    # EXPORT DES RESULTATS DE VALIDATION
    # ======================================

    pd.DataFrame(

        search.cv_results_

    ).to_csv(

        REPORTS_DIR
        / "ml_validation_results_v2.csv",

        index=False
    )

    # ======================================
    # AFFICHAGE DES RESULTATS FINAUX
    # ======================================

    print(
        "\n--- V1 vs V2 Comparison ---"
    )

    print(
        comparison.to_string(index=False)
    )

    print(
        "\n--- Training V2 completed ---"
    )

    print(
        f"Training time: "
        f"{training_time:.2f} s"
    )

    print(
        f"Prediction time: "
        f"{prediction_time:.4f} s"
    )

    print(
        f"Model saved: {model_path}"
    )

    print(
        f"Metrics saved: {report_path}"
    )

    print(
        f"Features saved: {features_path}"
    )

    print(
        "Comparison saved: "
        "reports/ml_comparison.csv"
    )


# ==========================================
# 5. EXECUTION PRINCIPALE
# ==========================================

if __name__ == "__main__":

    train_ids_v2()
