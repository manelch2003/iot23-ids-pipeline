
import json
import time
from pathlib import Path

import pandas as pd
import joblib
import matplotlib

matplotlib.use("Agg")

import matplotlib.pyplot as plt

from sklearn.ensemble import RandomForestClassifier
from sklearn.model_selection import GroupShuffleSplit
from sklearn.impute import SimpleImputer
from sklearn.pipeline import Pipeline

from sklearn.metrics import (
    accuracy_score,
    balanced_accuracy_score,
    classification_report,
    confusion_matrix,
    ConfusionMatrixDisplay,
    f1_score,
)


CSV_PATH = Path(
    "data/cleaned/iot23_full_clean.csv"
)

REPORTS_DIR = Path("reports")
MODELS_DIR = Path("models")

FEATURES = [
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

LABELS = ["Benign", "Malicious"]

RANDOM_STATE = 42


def train_ids():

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
        raise FileNotFoundError(CSV_PATH)

    print("Loading IoT-23 dataset...")

    df = pd.read_csv(
        CSV_PATH,
        usecols=FEATURES + [
            "label",
            "source_file",
            "record_id",
        ],
        low_memory=False
    )

    df = df[
        df["label"].isin(LABELS)
    ].copy()

    if df.empty:
        raise ValueError("No valid data")

    if df["source_file"].isna().any():
        raise ValueError("Missing capture provenance")

    if df["record_id"].duplicated().any():
        raise ValueError("Duplicate record_id")

    print(f"Total flows: {len(df)}")

    print("\nClass distribution:")
    print(df["label"].value_counts())

    # Conversion des caracteristiques numeriques
    X = df[FEATURES].apply(
        pd.to_numeric,
        errors="coerce"
    )

    X = X.replace(
        [float("inf"), float("-inf")],
        float("nan")
    )

    y = df["label"]

    groups = df["source_file"]

    # Separation par capture pour limiter
    # les risques de fuite de donnees
    splitter = GroupShuffleSplit(
        n_splits=100,
        test_size=0.20,
        random_state=RANDOM_STATE
    )

    best_split = None
    best_score = float("inf")

    for train_idx, test_idx in splitter.split(
        X, y, groups
    ):

        if set(y.iloc[train_idx]) != set(LABELS):
            continue

        if set(y.iloc[test_idx]) != set(LABELS):
            continue

        ratio = len(test_idx) / len(df)

        score = abs(ratio - 0.20)

        if score < best_score:
            best_score = score
            best_split = (train_idx, test_idx)

    if best_split is None:

        raise ValueError(
            "Unable to split captures "
            "with both classes."
        )

    train_idx, test_idx = best_split

    X_train = X.iloc[train_idx]
    X_test = X.iloc[test_idx]

    y_train = y.iloc[train_idx]
    y_test = y.iloc[test_idx]

    train_captures = sorted(
        groups.iloc[train_idx].unique().tolist()
    )

    test_captures = sorted(
        groups.iloc[test_idx].unique().tolist()
    )

    assert not (
        set(train_captures) & set(test_captures)
    )

    print(f"\nTraining flows: {len(X_train)}")
    print(f"Testing flows: {len(X_test)}")

    print(
        f"Training captures: {len(train_captures)}"
    )

    print(
        f"Testing captures: {len(test_captures)}"
    )

    # Imputation apprise uniquement sur le train
    # Random Forest avec ponderation des classes
    model = Pipeline([

        (
            "imputer",
            SimpleImputer(
                strategy="median",
                keep_empty_features=True
            )
        ),

        (
            "classifier",
            RandomForestClassifier(
                n_estimators=100,
                max_depth=20,
                class_weight="balanced",
                random_state=RANDOM_STATE,
                n_jobs=2
            )
        )
    ])

    print("\nTraining Random Forest...")

    train_start = time.perf_counter()

    model.fit(X_train, y_train)

    training_time = (
        time.perf_counter() - train_start
    )

    prediction_start = time.perf_counter()

    y_pred = model.predict(X_test)

    prediction_time = (
        time.perf_counter() - prediction_start
    )

    # Evaluation
    accuracy = accuracy_score(
        y_test, y_pred
    )

    balanced_accuracy = balanced_accuracy_score(
        y_test, y_pred
    )

    f1 = f1_score(
        y_test,
        y_pred,
        average="macro"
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

    print("\n--- Random Forest Results ---")

    print(f"Accuracy: {accuracy:.4f}")

    print(
        f"Balanced accuracy: "
        f"{balanced_accuracy:.4f}"
    )

    print(f"F1 macro: {f1:.4f}")

    print(
        classification_report(
            y_test,
            y_pred,
            labels=LABELS,
            zero_division=0
        )
    )

    # Sauvegarde de la matrice de confusion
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
        "IoT-23 IDS - Confusion Matrix"
    )

    fig.tight_layout()

    fig.savefig(
        REPORTS_DIR / "confusion_matrix.png",
        dpi=150
    )

    plt.close(fig)

    # Importance des caracteristiques
    importances = model.named_steps[
        "classifier"
    ].feature_importances_

    feature_importance = sorted(

        [
            {
                "feature": name,
                "importance": float(value)
            }

            for name, value in zip(
                FEATURES, importances
            )
        ],

        key=lambda item: item["importance"],

        reverse=True
    )

    # Sauvegarde du modele complet
    model_path = (
        MODELS_DIR / "random_forest_ids.joblib"
    )

    joblib.dump(model, model_path)

    # Export des caracteristiques et provenance
    export_df = X.copy()

    export_df["record_id"] = df["record_id"]
    export_df["source_file"] = df["source_file"]
    export_df["label"] = y

    export_df["split"] = "train"

    export_df.iloc[
        test_idx,
        export_df.columns.get_loc("split")
    ] = "test"

    export_path = Path(
        "data/cleaned/iot23_features.csv"
    )

    export_df.to_csv(
        export_path,
        index=False
    )

    # Export des predictions de test
    predictions = pd.DataFrame({

        "record_id": (
            df.iloc[test_idx]["record_id"].values
        ),

        "source_file": (
            groups.iloc[test_idx].values
        ),

        "actual_label": y_test.values,

        "predicted_label": y_pred,

    })

    predictions.to_csv(
        REPORTS_DIR / "ml_predictions.csv",
        index=False
    )

    metrics = {

        "model": "RandomForestClassifier",

        "source_csv": str(CSV_PATH),

        "total_flows": len(df),

        "training_flows": len(X_train),

        "testing_flows": len(X_test),

        "test_ratio": len(X_test) / len(df),

        "split_method": "GroupShuffleSplit",

        "training_captures": train_captures,

        "testing_captures": test_captures,

        "training_label_distribution": {
            str(k): int(v)
            for k, v in
            y_train.value_counts().items()
        },

        "testing_label_distribution": {
            str(k): int(v)
            for k, v in
            y_test.value_counts().items()
        },

        "features": FEATURES,

        "n_estimators": 100,

        "max_depth": 20,

        "random_state": RANDOM_STATE,

        "accuracy": float(accuracy),

        "balanced_accuracy": float(
            balanced_accuracy
        ),

        "f1_macro": float(f1),

        "classification_report": report,

        "confusion_matrix": cm.tolist(),

        "confusion_matrix_labels": LABELS,

        "feature_importance": feature_importance,

        "training_time_seconds": round(
            training_time, 4
        ),

        "prediction_time_seconds": round(
            prediction_time, 4
        ),

        "execution_time_seconds": round(
            time.perf_counter() - start, 4
        ),

        "model_path": str(model_path),

        "features_export": str(export_path),
    }

    report_path = (
        REPORTS_DIR / "ml_metrics.json"
    )

    report_path.write_text(
        json.dumps(
            metrics,
            indent=4,
            ensure_ascii=False
        ),
        encoding="utf-8"
    )

    print("\n--- Training completed ---")

    print(f"Training time: {training_time:.2f} s")

    print(f"Model saved: {model_path}")

    print(f"Features saved: {export_path}")

    print(f"Metrics saved: {report_path}")


if __name__ == "__main__":

    train_ids()
