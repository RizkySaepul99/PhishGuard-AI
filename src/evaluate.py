"""Evaluasi model klasifikasi PhishGuard AI pada himpunan uji terpisah (Skenario U08).

Metrik wajib sesuai proposal Kelompok 14:
- Precision (kelas phishing, label 0)
- Recall phishing (dibandingkan terhadap sasaran pengembangan minimal 95%)
- F1-score (kelas phishing)
- Confusion Matrix (TN, FP, FN, TP)
- False Positive Rate (FPR)
"""

from __future__ import annotations

import argparse
import json
import os
from typing import Dict

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
import numpy as np
import pandas as pd

from src.url_parser import LEXICAL_FEATURE_NAMES, extract_lexical_features

TARGET_PHISHING_RECALL = 0.95


def compute_phishing_metrics(y_true: np.ndarray, y_pred: np.ndarray) -> Dict[str, object]:
    """Menghitung metrik evaluasi dengan kelas positif = phishing (label 0 pada PhiUSIIL)."""
    y_true = np.asarray(y_true, dtype=int)
    y_pred = np.asarray(y_pred, dtype=int)

    # Kelas positif = phishing (0), kelas negatif = legitimate (1)
    tp = int(np.sum((y_true == 0) & (y_pred == 0)))
    fn = int(np.sum((y_true == 0) & (y_pred == 1)))
    fp = int(np.sum((y_true == 1) & (y_pred == 0)))
    tn = int(np.sum((y_true == 1) & (y_pred == 1)))

    precision = tp / (tp + fp) if (tp + fp) > 0 else 0.0
    recall = tp / (tp + fn) if (tp + fn) > 0 else 0.0
    f1 = (2 * precision * recall / (precision + recall)) if (precision + recall) > 0 else 0.0
    fpr = fp / (fp + tn) if (fp + tn) > 0 else 0.0

    return {
        "positive_class": "phishing (label 0)",
        "total_test_samples": int(len(y_true)),
        "precision_phishing": round(precision, 4),
        "recall_phishing": round(recall, 4),
        "f1_score_phishing": round(f1, 4),
        "false_positive_rate": round(fpr, 4),
        "confusion_matrix": {"TP_phishing": tp, "FN_phishing": fn, "FP_legitimate": fp, "TN_legitimate": tn},
        "target_recall_phishing": TARGET_PHISHING_RECALL,
        "meets_recall_target_95pct": bool(recall >= TARGET_PHISHING_RECALL),
    }


def save_confusion_matrix_plot(cm_dict: Dict[str, int], out_png: str) -> None:
    """Menyimpan plot Confusion Matrix resolusi 300 DPI siap pakai untuk Bab VI artikel."""
    matrix = np.array([
        [cm_dict["TP_phishing"], cm_dict["FN_phishing"]],
        [cm_dict["FP_legitimate"], cm_dict["TN_legitimate"]],
    ])
    fig, ax = plt.subplots(figsize=(5.2, 4.4), dpi=300)
    im = ax.imshow(matrix, cmap="Blues")
    ax.set_xticks([0, 1])
    ax.set_yticks([0, 1])
    ax.set_xticklabels(["Prediksi Phishing (0)", "Prediksi Legitimate (1)"], fontsize=9)
    ax.set_yticklabels(["Aktual Phishing (0)", "Aktual Legitimate (1)"], fontsize=9)
    ax.set_title("Confusion Matrix Evaluasi Model PhishGuard AI (U08)", fontsize=10.5, fontweight="bold", pad=10)

    thresh = matrix.max() / 2.0 if matrix.max() > 0 else 0
    for i in range(2):
        for j in range(2):
            color = "white" if matrix[i, j] > thresh else "#0F172A"
            ax.text(j, i, f"{matrix[i, j]:,}", ha="center", va="center", color=color, fontsize=11, fontweight="bold")

    fig.colorbar(im, ax=ax, fraction=0.046, pad=0.04)
    plt.tight_layout()
    os.makedirs(os.path.dirname(os.path.abspath(out_png)), exist_ok=True)
    plt.savefig(out_png, dpi=300, bbox_inches="tight")
    plt.close(fig)


def evaluate_saved_model(model_path: str, test_csv: str, out_dir: str = "reports") -> Dict[str, object]:
    """Memuat model joblib dan data uji terpisah, lalu mengekspor laporan JSON dan PNG."""
    import joblib

    os.makedirs(out_dir, exist_ok=True)
    clf = joblib.load(model_path)
    df_test = pd.read_csv(test_csv)
    x_test = pd.DataFrame(
        [extract_lexical_features(u) for u in df_test["URL"].astype(str)],
        columns=LEXICAL_FEATURE_NAMES,
    )
    y_true = df_test["label"].to_numpy(dtype=int)
    y_pred = clf.predict(x_test)

    metrics = compute_phishing_metrics(y_true, y_pred)
    json_path = os.path.join(out_dir, "u08_model_evaluation.json")
    png_path = os.path.join(out_dir, "u08_confusion_matrix.png")

    with open(json_path, "w", encoding="utf-8") as f:
        json.dump(metrics, f, indent=2, ensure_ascii=False)
    save_confusion_matrix_plot(metrics["confusion_matrix"], png_path)
    return metrics


def main() -> None:
    parser = argparse.ArgumentParser(description="Evaluasi model PhishGuard AI (Skenario U08).")
    parser.add_argument("--model", default="models/rf_phishguard.joblib", help="Path model joblib.")
    parser.add_argument("--test-csv", default="models/phiusiil_test_split.csv", help="Path CSV split uji.")
    parser.add_argument("--out", default="reports", help="Direktori keluaran laporan.")
    args = parser.parse_args()

    report = evaluate_saved_model(args.model, args.test_csv, args.out)
    print(json.dumps(report, indent=2, ensure_ascii=False))


if __name__ == "__main__":
    main()
