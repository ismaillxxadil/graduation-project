"""Create twin-graph/.env with a random local Neo4j password (owner-only, never printed).

Does nothing if .env already exists.
"""

import os
import secrets
from pathlib import Path

path = Path(__file__).resolve().parents[1] / ".env"
if path.exists():
    print(".env already exists, left unchanged")
else:
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as handle:
        handle.write("NEO4J_URI=bolt://127.0.0.1:7687\n")
        handle.write("NEO4J_USER=neo4j\n")
        handle.write(f"NEO4J_PASSWORD={secrets.token_urlsafe(24)}\n")
    print(".env created (password not shown)")
