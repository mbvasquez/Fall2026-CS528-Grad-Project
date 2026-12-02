import json
from datetime import datetime, timezone
from pathlib import Path

def log_event(username: str, action: str, decision: str, details: str = "",
              path: str | Path = "audit.log"):
    """Append a simple JSON-lines audit event. Never log passwords."""
    event = {
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "username": username,
        "action": action,
        "decision": decision,
        "details": details,
    }
    with open(path, "a", encoding="utf-8") as file:
        file.write(json.dumps(event) + "\n")
