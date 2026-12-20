"""Evaluasi eksternal FPR pada 40 URL resmi Indonesia (hanya teks, tanpa akses jaringan).

Jalankan dari direktori proyek:
    python eval_external_id_urls.py

Output:
    reports/u08_external_id_eval.json
"""

from __future__ import annotations

import json
import os
from collections import defaultdict
from pathlib import Path
from typing import Dict, List, Tuple

import joblib
import pandas as pd

from src.url_parser import LEXICAL_FEATURE_NAMES, extract_lexical_features

MODEL_PATH = Path("models") / "rf_phishguard.joblib"
OUT_PATH = Path("reports") / "u08_external_id_eval.json"

# 40 URL resmi Indonesia (10 .ac.id, 10 .go.id, 10 .co.id, 10 .com/.id layanan/UMKM)
# Gabungan URL root dan URL dengan path bertingkat; hanya dianalisis sebagai string teks.
INDONESIAN_LEGIT_URLS: List[Tuple[str, str]] = [
    # 10 .ac.id (pendidikan tinggi)
    ("https://www.polban.ac.id", ".ac.id"),
    ("https://www.polban.ac.id/akademik", ".ac.id"),
    ("https://www.itb.ac.id", ".ac.id"),
    ("https://www.itb.ac.id/pendidikan", ".ac.id"),
    ("https://www.ui.ac.id", ".ac.id"),
    ("https://www.ugm.ac.id", ".ac.id"),
    ("https://www.ugm.ac.id/id/berita", ".ac.id"),
    ("https://www.its.ac.id", ".ac.id"),
    ("https://www.unpad.ac.id", ".ac.id"),
    ("https://www.upi.edu", ".ac.id"),
    # 10 .go.id (pemerintahan & layanan UMKM)
    ("https://oss.go.id", ".go.id"),
    ("https://oss.go.id/informasi", ".go.id"),
    ("https://www.pajak.go.id", ".go.id"),
    ("https://www.ojk.go.id", ".go.id"),
    ("https://www.bi.go.id", ".go.id"),
    ("https://www.komdigi.go.id", ".go.id"),
    ("https://www.bssn.go.id", ".go.id"),
    ("https://www.kemendag.go.id", ".go.id"),
    ("https://www.kemenkopukm.go.id", ".go.id"),
    ("https://www.bandung.go.id", ".go.id"),
    # 10 .co.id (perbankan, lokapasar, korporasi Indonesia)
    ("https://bri.co.id", ".co.id"),
    ("https://www.bca.co.id", ".co.id"),
    ("https://www.bca.co.id/id/individu", ".co.id"),
    ("https://www.bankmandiri.co.id", ".co.id"),
    ("https://www.bni.co.id", ".co.id"),
    ("https://shopee.co.id", ".co.id"),
    ("https://www.lazada.co.id", ".co.id"),
    ("https://www.telkom.co.id", ".co.id"),
    ("https://www.pertamina.com", ".co.id"),
    ("https://www.pln.co.id", ".co.id"),
    # 10 .com / .id (ekosistem digital & UMKM Indonesia)
    ("https://www.tokopedia.com", ".com/.id"),
    ("https://seller.tokopedia.com", ".com/.id"),
    ("https://www.bukalapak.com", ".com/.id"),
    ("https://www.blibli.com", ".com/.id"),
    ("https://www.gojek.com", ".com/.id"),
    ("https://www.traveloka.com", ".com/.id"),
    ("https://www.tiket.com", ".com/.id"),
    ("https://www.posindonesia.co.id", ".com/.id"),
    ("https://www.jne.co.id", ".com/.id"),
    ("https://www.kompas.com", ".com/.id"),
]


def main() -> None:
    if not MODEL_PATH.is_file():
        raise FileNotFoundError(f"Model tidak ditemukan di {MODEL_PATH}. Jalankan src/train_rf.py terlebih dahulu.")

    clf = joblib.load(MODEL_PATH)
    OUT_PATH.parent.mkdir(parents=True, exist_ok=True)

    rows = []
    by_group: Dict[str, Dict[str, int]] = defaultdict(lambda: {"total": 0, "fp": 0, "tn": 0})
    by_path: Dict[str, Dict[str, int]] = {
        "root_only": {"total": 0, "fp": 0, "tn": 0},
        "with_path": {"total": 0, "fp": 0, "tn": 0},
    }

    for url, group in INDONESIAN_LEGIT_URLS:
        feats = extract_lexical_features(url)
        X = pd.DataFrame([feats], columns=LEXICAL_FEATURE_NAMES)
        pred = int(clf.predict(X)[0])  # 0 = phishing (FP), 1 = legitimate (TN)
        proba_phish = float(clf.predict_proba(X)[0][0]) if hasattr(clf, "predict_proba") else (1.0 if pred == 0 else 0.0)
        is_fp = pred == 0
        has_path = feats["path_length"] > 1

        by_group[group]["total"] += 1
        by_group[group]["fp" if is_fp else "tn"] += 1

        pk = "with_path" if has_path else "root_only"
        by_path[pk]["total"] += 1
        by_path[pk]["fp" if is_fp else "tn"] += 1

        rows.append({
            "url": url,
            "group": group,
            "has_path": has_path,
            "path_length": int(feats["path_length"]),
            "predicted_label": "PHISHING_FP" if is_fp else "LEGITIMATE_TN",
            "phishing_probability": round(proba_phish, 4),
        })

    total = len(rows)
    fp_total = sum(1 for r in rows if r["predicted_label"] == "PHISHING_FP")
    tn_total = total - fp_total

    importances = {}
    if hasattr(clf, "feature_importances_"):
        pairs = sorted(zip(LEXICAL_FEATURE_NAMES, clf.feature_importances_), key=lambda x: x[1], reverse=True)
        importances = {k: round(float(v), 4) for k, v in pairs}

    report = {
        "scope": "External text-only evaluation on 40 legitimate Indonesian URLs (zero network requests)",
        "total_urls": total,
        "false_positives": fp_total,
        "true_negatives": tn_total,
        "external_fpr": round(fp_total / total, 4),
        "external_fpr_pct": round(100.0 * fp_total / total, 2),
        "breakdown_by_group": dict(by_group),
        "breakdown_by_path": by_path,
        "feature_importances": importances,
        "predictions": rows,
    }

    OUT_PATH.write_text(json.dumps(report, indent=2, ensure_ascii=False), encoding="utf-8")
    print(f"Selesai! Total={total}, FP={fp_total}, TN={tn_total}, External FPR={report['external_fpr_pct']}%")
    print("Breakdown by path:", json.dumps(by_path, ensure_ascii=False))
    print("Saved to:", OUT_PATH)


if __name__ == "__main__":
    main()