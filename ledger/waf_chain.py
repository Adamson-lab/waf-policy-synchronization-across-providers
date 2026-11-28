from dataclasses import dataclass
import hashlib
import json
from typing import Any


@dataclass(frozen=True)
class WafLedgerEntry:
    seq: int
    prev_hash: str
    operation: str
    payload_json: str
    entry_hash: str


def compute_waf_hash(seq: int, prev_hash: str, operation: str, payload_json: str) -> str:
    raw = f"{seq}|{prev_hash}|{operation}|{payload_json}".encode("utf-8")
    return hashlib.sha256(raw).hexdigest()


class WafAuditLedger:
    def __init__(self) -> None:
        self._entries: list[WafLedgerEntry] = []

    def append(self, operation: str, payload: dict[str, Any]) -> WafLedgerEntry:
        seq = len(self._entries) + 1
        prev_hash = self._entries[-1].entry_hash if self._entries else "0" * 64
        payload_json = json.dumps(payload, sort_keys=True, separators=(",", ":"))
        entry_hash = compute_waf_hash(seq, prev_hash, operation, payload_json)
        entry = WafLedgerEntry(
            seq=seq,
            prev_hash=prev_hash,
            operation=operation,
            payload_json=payload_json,
            entry_hash=entry_hash,
        )
        self._entries.append(entry)
        return entry

    def verify(self) -> tuple[bool, str]:
        prev = "0" * 64
        for idx, entry in enumerate(self._entries, start=1):
            if entry.seq != idx:
                return False, f"sequence gap at {idx}"
            if entry.prev_hash != prev:
                return False, f"prev_hash mismatch at seq {entry.seq}"
            expected = compute_waf_hash(entry.seq, entry.prev_hash, entry.operation, entry.payload_json)
            if expected != entry.entry_hash:
                return False, f"hash mismatch at seq {entry.seq}"
            prev = entry.entry_hash
        return True, "ok"

    def entries(self) -> list[WafLedgerEntry]:
        return list(self._entries)
