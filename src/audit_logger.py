"""Pencatatan log audit tersanitasi untuk pemeriksaan URL dan simulasi browser.

Memenuhi U02 (bukti urutan pemeriksaan sebelum navigasi), U05 (catat pembatalan),
U06 (rekap permintaan eksternal dicoba, diblokir, dan lolos), dan U09 (perlindungan log).
"""

from __future__ import annotations

import json
import os
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional

from src.url_parser import sanitize_url_for_log


class AuditLogger:
    """Logger JSONL yang selalu menyamarkan URL sensitif sebelum menulis ke disk."""

    def __init__(self, log_path: str = "logs/audit_events.jsonl") -> None:
        self.log_path = log_path
        parent = os.path.dirname(os.path.abspath(log_path))
        os.makedirs(parent, exist_ok=True)

    def _now_iso(self) -> str:
        return datetime.now(timezone.utc).isoformat()

    def log_event(
        self,
        event_type: str,
        raw_url: str,
        classification: str,
        security_decision: str,
        details: Optional[Dict[str, Any]] = None,
    ) -> Dict[str, Any]:
        record: Dict[str, Any] = {
            "timestamp_utc": self._now_iso(),
            "event_type": event_type,
            "sanitized_url": sanitize_url_for_log(raw_url),
            "classification": classification,
            "security_decision": security_decision,
            "details": details or {},
        }
        with open(self.log_path, "a", encoding="utf-8") as f:
            f.write(json.dumps(record, ensure_ascii=False) + "\n")
        return record

    def read_events(self, limit: int = 100) -> List[Dict[str, Any]]:
        if not os.path.isfile(self.log_path):
            return []
        with open(self.log_path, "r", encoding="utf-8") as f:
            lines = [line.strip() for line in f if line.strip()]
        events = [json.loads(line) for line in lines[-limit:]]
        return events
