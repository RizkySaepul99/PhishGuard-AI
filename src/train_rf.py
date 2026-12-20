"""Pelatihan model awal Random Forest pada dataset UCI PhiUSIIL.

Ketentuan sesuai proposal PhishGuard AI Kelompok 14:
- Dataset acuan: UCI PhiUSIIL (235.795 URL), label 0 = phishing, label 1 = legitimate.
- Hanya menggunakan kolom teks URL dan label (fitur HTML/konten halaman dibuang agar bebas data leakage).
- URL duplikat dibersihkan sebelum pemisahan data latih dan data uji.
- Pemisahan data mempertimbangkan domain (GroupShuffleSplit berdasarkan registered_domain) agar domain yang sama tidak bocor antara data latih dan uji.
"""

from __future__ import annotations

import argparse
import json
import os
from typing import Tuple

import joblib
import numpy as np
import pandas as pd
from sklearn.ensemble import RandomForestClassifier
from sklearn.model_selection import GroupShuffleSplit

from src.url_parser import (
    LEXICAL_FEATURE_NAMES,
    extract_lexical_features,
    extract_registered_domain,
    validate_and_parse_url,
)


def load_and_clean_phiusiil(csv_path: str) -> pd.DataFrame:
    """Memuat hanya kolom URL dan label dari PhiUSIIL, lalu membersihkan duplikat."""
    df = pd.read_csv(csv_path)
    cols_lower = {c.lower().strip(): c for c in df.columns}
    if "url" not in cols_lower or "label" not in cols_lower:
        raise ValueError("Dataset harus memiliki kolom 'URL' dan 'label'.")

    clean_df = df[[cols_lower["url"], cols_lower["label"]]].copy()
    clean_df.columns = ["URL", "label"]
    clean_df = clean_df.dropna(subset=["URL", "label"])
    clean_df["URL"] = clean_df["URL"].astype(str).str.strip()
    clean_df["label"] = clean_df["label"].astype(int)

    # Validasi label biner PhiUSIIL: 0 = phishing, 1 = legitimate
    invalid_labels = set(clean_df["label"].unique()) - {0, 1}
    if invalid_labels:
        raise ValueError(f"Label tidak sesuai konvensi PhiUSIIL (0/1): {invalid_labels}")

    # Hapus URL duplikat sebelum pembagian train/test
    clean_df = clean_df.drop_duplicates(subset=["URL"]).reset_index(drop=True)
    return clean_df


def build_feature_matrix(df: pd.DataFrame) -> Tuple[pd.DataFrame, np.ndarray, np.ndarray]:
    """Mengekstrak fitur leksikal teks URL dan grup domain untuk pemisahan data."""
    feature_rows = []
    domains = []
    for url in df["URL"]:
        feature_rows.append(extract_lexical_features(url))
        parsed = validate_and_parse_url(url)
        domains.append(parsed.registered_domain if parsed.is_valid else url[:32])

    x_df = pd.DataFrame(feature_rows, columns=LEXICAL_FEATURE_NAMES)
    y_arr = df["label"].to_numpy(dtype=int)
    groups = np.array(domains)
    return x_df, y_arr, groups


def train_random_forest(
    csv_path: str,
    model_dir: str = "models",
    test_size: float = 0.2,
    random_state: int = 42,
) -> dict:
    """Melatih baseline Random Forest dan menyimpan model serta split data uji terpisah."""
    os.makedirs(model_dir, exist_ok=True)
    df = load_and_clean_phiusiil(csv_path)
    x_df, y_arr, groups = build_feature_matrix(df)

    # Pemisahan berbasis domain agar tidak terjadi kebocoran domain latih -> uji
    splitter = GroupShuffleSplit(n_splits=1, test_size=test_size, random_state=random_state)
    train_idx, test_idx = next(splitter.split(x_df, y_arr, groups=groups))

    x_train, x_test = x_df.iloc[train_idx], x_df.iloc[test_idx]
    y_train, y_test = y_arr[train_idx], y_arr[test_idx]

    clf = RandomForestClassifier(
        n_estimators=200,
        max_depth=None,
        min_samples_split=4,
        class_weight="balanced",
        random_state=random_state,
        n_jobs=-1,
    )
    clf.fit(x_train, y_train)

    model_path = os.path.join(model_dir, "rf_phishguard.joblib")
    joblib.dump(clf, model_path)

    # Simpan data uji terpisah (hanya fitur, URL, dan label) untuk skrip evaluate.py (U08)
    test_export = df.iloc[test_idx].copy()
    test_csv_path = os.path.join(model_dir, "phiusiil_test_split.csv")
    test_export.to_csv(test_csv_path, index=False)

    meta = {
        "dataset_source": os.path.basename(csv_path),
        "total_rows_after_dedup": int(len(df)),
        "train_rows": int(len(train_idx)),
        "test_rows": int(len(test_idx)),
        "feature_names": LEXICAL_FEATURE_NAMES,
        "label_convention": {"0": "phishing", "1": "legitimate"},
        "split_strategy": "GroupShuffleSplit by registered_domain",
        "model_path": model_path,
        "test_split_path": test_csv_path,
    }
    meta_path = os.path.join(model_dir, "training_metadata.json")
    with open(meta_path, "w", encoding="utf-8") as f:
        json.dump(meta, f, indent=2, ensure_ascii=False)

    return meta


def main() -> None:
    parser = argparse.ArgumentParser(description="Latih model awal Random Forest PhishGuard AI.")
    parser.add_argument("--data", required=True, help="Path ke file CSV dataset UCI PhiUSIIL.")
    parser.add_argument("--out", default="models", help="Direktori penyimpanan model dan split uji.")
    args = parser.parse_args()

    meta = train_random_forest(args.data, model_dir=args.out)
    print("Pelatihan Random Forest selesai:")
    print(json.dumps(meta, indent=2, ensure_ascii=False))


if __name__ == "__main__":
    main()
