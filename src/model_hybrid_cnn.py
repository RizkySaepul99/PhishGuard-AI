"""Kerangka arsitektur lanjutan Hybrid CNN untuk MK Machine Learning.

Mengacu pada proposal PhishGuard AI Kelompok 14:
- Cabang 1 (Char-CNN): mempelajari urutan karakter teks URL (mengacu pada URLNet).
- Cabang 2 (Lexical Features): memproses fitur numerik karakteristik URL.
- Penggabungan (Hybrid): menggabungkan kedua representasi sebelum klasifikasi akhir.
- Catatan: Model ini merupakan arah pengembangan lanjutan dan hanya diadopsi jika terbukti
  meningkatkan kinerja pada himpunan uji yang sama dibandingkan baseline Random Forest.
"""

from __future__ import annotations

from typing import Dict, List

import numpy as np

from src.url_parser import LEXICAL_FEATURE_NAMES

CHAR_ALPHABET = (
    "abcdefghijklmnopqrstuvwxyz0123456789"
    "-._~:/?#[]@!$&'()*+,;=%"
)
CHAR_TO_IDX: Dict[str, int] = {ch: idx + 1 for idx, ch in enumerate(CHAR_ALPHABET)}
MAX_URL_LEN = 200


def encode_url_chars(url: str, max_len: int = MAX_URL_LEN) -> np.ndarray:
    """Mengodekan teks URL ke urutan indeks karakter dengan padding/pemotongan konsisten."""
    seq = [CHAR_TO_IDX.get(ch, 0) for ch in url.lower()[:max_len]]
    if len(seq) < max_len:
        seq.extend([0] * (max_len - len(seq)))
    return np.asarray(seq, dtype=np.int32)


def encode_url_batch(urls: List[str], max_len: int = MAX_URL_LEN) -> np.ndarray:
    return np.stack([encode_url_chars(u, max_len=max_len) for u in urls], axis=0)


def build_hybrid_cnn_model(
    max_len: int = MAX_URL_LEN,
    num_lexical_features: int = len(LEXICAL_FEATURE_NAMES),
):
    """Membangun model Keras Hybrid CNN (membutuhkan TensorFlow/Keras terpasang)."""
    import tensorflow as tf
    from tensorflow.keras import layers, models

    # Cabang 1: Representasi urutan karakter URL (Char-CNN)
    char_input = layers.Input(shape=(max_len,), name="url_char_sequence")
    x1 = layers.Embedding(input_dim=len(CHAR_ALPHABET) + 2, output_dim=32, name="char_embedding")(char_input)
    conv_3 = layers.GlobalMaxPooling1D()(layers.Conv1D(64, kernel_size=3, activation="relu", padding="same")(x1))
    conv_5 = layers.GlobalMaxPooling1D()(layers.Conv1D(64, kernel_size=5, activation="relu", padding="same")(x1))
    char_repr = layers.Concatenate(name="char_concat")([conv_3, conv_5])

    # Cabang 2: Fitur karakteristik leksikal URL
    lex_input = layers.Input(shape=(num_lexical_features,), name="url_lexical_features")
    x2 = layers.BatchNormalization()(lex_input)
    x2 = layers.Dense(32, activation="relu")(x2)

    # Penggabungan Hybrid
    merged = layers.Concatenate(name="hybrid_concat")([char_repr, x2])
    dense = layers.Dense(64, activation="relu")(merged)
    dense = layers.Dropout(0.3)(dense)
    # Output probabilitas kelas 1 (legitimate); label 0 = phishing sesuai PhiUSIIL
    output = layers.Dense(1, activation="sigmoid", name="legitimate_prob")(dense)

    model = models.Model(inputs=[char_input, lex_input], outputs=output, name="PhishGuard_Hybrid_CNN")
    model.compile(
        optimizer=tf.keras.optimizers.Adam(learning_rate=1e-3),
        loss="binary_crossentropy",
        metrics=["accuracy"],
    )
    return model
