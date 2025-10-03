# audit_log.py
import hashlib
import json
from datetime import datetime


class AuditLog:
    """Immutable audit log for transactions and security events"""

    def __init__(self, logfile="audit_chain.json"):
        self.logfile = logfile
        self.chain = []
        self._load_chain()

    def _load_chain(self):
        try:
            with open(self.logfile, "r") as f:
                self.chain = json.load(f)
        except (FileNotFoundError, json.JSONDecodeError):
            self.chain = []

    def _save_chain(self):
        with open(self.logfile, "w") as f:
            json.dump(self.chain, f, indent=4)

    def _hash_entry(self, entry: dict) -> str:
        return hashlib.sha256(json.dumps(entry, sort_keys=True).encode()).hexdigest()

    def log_event(self, event_type: str, details: dict):
        """Add a new immutable log entry"""
        timestamp = datetime.utcnow().isoformat()
        entry = {
            "timestamp": timestamp,
            "event_type": event_type,
            "details": details,
            "prev_hash": self.chain[-1]["entry_hash"] if self.chain else "0"
        }
        entry["entry_hash"] = self._hash_entry(entry)

        self.chain.append(entry)
        self._save_chain()
        print(f"[AuditLog] 📝 Logged event {event_type} at {timestamp}")

    def verify_chain(self) -> bool:
        """Verify integrity of the audit chain"""
        for i in range(1, len(self.chain)):
            if self.chain[i]["prev_hash"] != self.chain[i - 1]["entry_hash"]:
                return False
        return True
