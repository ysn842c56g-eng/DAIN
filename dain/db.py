import hashlib
import hmac
import json
import secrets
import sqlite3
from contextlib import contextmanager
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Dict, Iterator, List, Optional, Tuple


PASSWORD_ITERATIONS = 310_000
SESSION_HOURS = 12
MAX_JOB_ATTEMPTS = 3
CIRCUIT_BREAKER_FAILURES = 3
CIRCUIT_BREAKER_MINUTES = 5


def utc_now() -> str:
    return datetime.now(timezone.utc).isoformat()


def _hash_password(password: str, salt: bytes, iterations: int = PASSWORD_ITERATIONS) -> str:
    digest = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, iterations)
    return digest.hex()


def _hash_token(token: str) -> str:
    return hashlib.sha256(token.encode("utf-8")).hexdigest()


class Database:
    def __init__(self, path: str):
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self.artifacts_dir = self.path.parent / "artifacts"
        self.artifacts_dir.mkdir(parents=True, exist_ok=True)

    @contextmanager
    def connect(self) -> Iterator[sqlite3.Connection]:
        """Open a connection, commit or roll back on exit, and always close it.

        ``with sqlite3.connect(...) as db`` only ends the transaction -- it does not
        close the connection -- so the handle would otherwise stay open until the
        garbage collector reclaimed it and raised a ResourceWarning.
        """
        connection = sqlite3.connect(str(self.path), timeout=10)
        try:
            connection.row_factory = sqlite3.Row
            connection.execute("PRAGMA foreign_keys = ON")
            connection.execute("PRAGMA journal_mode = WAL")
            with connection:
                yield connection
        finally:
            connection.close()

    def initialize(self, admin_user: str, admin_password: str) -> bool:
        """Create tables and the first admin. Returns True when the admin was created."""
        with self.connect() as db:
            db.executescript(
                """
                CREATE TABLE IF NOT EXISTS admins (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    username TEXT NOT NULL UNIQUE,
                    password_hash TEXT NOT NULL,
                    salt TEXT NOT NULL,
                    iterations INTEGER NOT NULL,
                    created_at TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS sessions (
                    token_hash TEXT PRIMARY KEY,
                    admin_id INTEGER NOT NULL REFERENCES admins(id) ON DELETE CASCADE,
                    expires_at TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS nodes (
                    id TEXT PRIMARY KEY,
                    name TEXT NOT NULL,
                    token_hash TEXT NOT NULL UNIQUE,
                    capabilities_json TEXT NOT NULL,
                    status TEXT NOT NULL,
                    registered_at TEXT NOT NULL,
                    last_seen_at TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS jobs (
                    id TEXT PRIMARY KEY,
                    task_type TEXT NOT NULL,
                    input_json TEXT NOT NULL,
                    status TEXT NOT NULL,
                    priority INTEGER NOT NULL DEFAULT 0,
                    attempts INTEGER NOT NULL DEFAULT 0,
                    created_by INTEGER NOT NULL REFERENCES admins(id),
                    created_at TEXT NOT NULL,
                    claimed_by TEXT REFERENCES nodes(id),
                    claimed_at TEXT,
                    completed_at TEXT,
                    result_json TEXT,
                    error TEXT
                );
                CREATE INDEX IF NOT EXISTS idx_jobs_queue
                    ON jobs(status, priority DESC, created_at ASC);
                CREATE TABLE IF NOT EXISTS artifacts (
                    id TEXT PRIMARY KEY,
                    sha256 TEXT NOT NULL,
                    filename TEXT NOT NULL,
                    content_type TEXT NOT NULL,
                    size INTEGER NOT NULL,
                    storage_path TEXT NOT NULL,
                    kind TEXT NOT NULL,
                    created_at TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS job_attempts (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    job_id TEXT NOT NULL,
                    node_id TEXT NOT NULL,
                    attempt_number INTEGER NOT NULL,
                    started_at TEXT NOT NULL,
                    ended_at TEXT,
                    outcome TEXT,
                    failure_type TEXT,
                    error TEXT
                );
                CREATE INDEX IF NOT EXISTS idx_job_attempts_job
                    ON job_attempts(job_id, started_at);
                """
            )
            self._ensure_column(db, "nodes", "completed_tasks", "INTEGER NOT NULL DEFAULT 0")
            self._ensure_column(db, "nodes", "failed_tasks", "INTEGER NOT NULL DEFAULT 0")
            self._ensure_column(db, "nodes", "consecutive_failures", "INTEGER NOT NULL DEFAULT 0")
            self._ensure_column(db, "nodes", "paused_until", "TEXT")
            self._ensure_column(db, "jobs", "parent_job_id", "TEXT")
            self._ensure_column(db, "jobs", "chunk_index", "INTEGER")
            self._ensure_column(db, "jobs", "chunk_count", "INTEGER")
            self._ensure_column(db, "jobs", "replica_index", "INTEGER NOT NULL DEFAULT 0")
            self._ensure_column(db, "jobs", "replication_factor", "INTEGER NOT NULL DEFAULT 1")
            self._ensure_column(db, "jobs", "lease_expires_at", "TEXT")
            self._ensure_column(db, "jobs", "speculate_after_at", "TEXT")
            self._ensure_column(db, "jobs", "is_speculative", "INTEGER NOT NULL DEFAULT 0")
            db.execute(
                "CREATE INDEX IF NOT EXISTS idx_jobs_parent ON jobs(parent_job_id, chunk_index)"
            )
            db.execute(
                """UPDATE nodes SET completed_tasks = (
                       SELECT COUNT(*) FROM jobs
                       WHERE jobs.claimed_by = nodes.id AND jobs.status = 'completed'
                   )"""
            )
            existing = db.execute("SELECT 1 FROM admins LIMIT 1").fetchone()
            if existing:
                return False
            salt = secrets.token_bytes(16)
            db.execute(
                "INSERT INTO admins(username, password_hash, salt, iterations, created_at) VALUES (?, ?, ?, ?, ?)",
                (admin_user, _hash_password(admin_password, salt), salt.hex(), PASSWORD_ITERATIONS, utc_now()),
            )
            return True

    @staticmethod
    def _ensure_column(db: sqlite3.Connection, table: str, column: str, definition: str) -> None:
        columns = {row["name"] for row in db.execute("PRAGMA table_info(%s)" % table)}
        if column not in columns:
            db.execute("ALTER TABLE %s ADD COLUMN %s %s" % (table, column, definition))

    def login(self, username: str, password: str) -> Optional[str]:
        with self.connect() as db:
            row = db.execute("SELECT * FROM admins WHERE username = ?", (username,)).fetchone()
            if not row:
                # Equalize some of the work for unknown usernames.
                _hash_password(password, b"\x00" * 16)
                return None
            candidate = _hash_password(password, bytes.fromhex(row["salt"]), row["iterations"])
            if not hmac.compare_digest(candidate, row["password_hash"]):
                return None
            token = secrets.token_urlsafe(32)
            expires = (datetime.now(timezone.utc) + timedelta(hours=SESSION_HOURS)).isoformat()
            db.execute("DELETE FROM sessions WHERE expires_at <= ?", (utc_now(),))
            db.execute(
                "INSERT INTO sessions(token_hash, admin_id, expires_at) VALUES (?, ?, ?)",
                (_hash_token(token), row["id"], expires),
            )
            return token

    def admin_for_token(self, token: str) -> Optional[int]:
        if not token:
            return None
        with self.connect() as db:
            row = db.execute(
                "SELECT admin_id FROM sessions WHERE token_hash = ? AND expires_at > ?",
                (_hash_token(token), utc_now()),
            ).fetchone()
            return int(row["admin_id"]) if row else None

    def register_node(self, name: str, capabilities: Dict[str, Any]) -> Tuple[str, str]:
        node_id = secrets.token_hex(8)
        token = secrets.token_urlsafe(32)
        now = utc_now()
        with self.connect() as db:
            db.execute(
                """INSERT INTO nodes(id, name, token_hash, capabilities_json, status, registered_at, last_seen_at)
                   VALUES (?, ?, ?, ?, 'online', ?, ?)""",
                (node_id, name, _hash_token(token), json.dumps(capabilities), now, now),
            )
        return node_id, token

    def node_for_token(self, token: str) -> Optional[str]:
        if not token:
            return None
        with self.connect() as db:
            row = db.execute("SELECT id FROM nodes WHERE token_hash = ?", (_hash_token(token),)).fetchone()
            if not row:
                return None
            db.execute("UPDATE nodes SET status = 'online', last_seen_at = ? WHERE id = ?", (utc_now(), row["id"]))
            return str(row["id"])

    def update_node_capabilities(self, node_id: str, capabilities: Dict[str, Any]) -> None:
        with self.connect() as db:
            db.execute(
                """UPDATE nodes SET capabilities_json = ?, status = 'online', last_seen_at = ?
                   WHERE id = ?""",
                (json.dumps(capabilities), utc_now(), node_id),
            )

    def create_job(self, admin_id: int, task_type: str, job_input: Dict[str, Any]) -> Dict[str, Any]:
        job_id = secrets.token_hex(12)
        now = utc_now()
        with self.connect() as db:
            db.execute(
                """INSERT INTO jobs(id, task_type, input_json, status, created_by, created_at)
                   VALUES (?, ?, ?, 'queued', ?, ?)""",
                (job_id, task_type, json.dumps(job_input), admin_id, now),
            )
        return self.get_job(job_id)

    def create_chunked_gzip_job(
        self,
        admin_id: int,
        job_input: Dict[str, Any],
        chunk_artifacts: List[Dict[str, Any]],
        replication_factor: int = 1,
    ) -> Dict[str, Any]:
        """Create one visible parent job and independently claimable GZIP chunk jobs."""
        parent_id = secrets.token_hex(12)
        now = utc_now()
        chunk_count = len(chunk_artifacts)
        if chunk_count < 1:
            raise ValueError("a chunked job requires at least one chunk")
        if replication_factor not in {1, 3}:
            raise ValueError("replication factor must be 1 or 3")
        with self.connect() as db:
            db.execute("BEGIN IMMEDIATE")
            db.execute(
                """INSERT INTO jobs
                   (id, task_type, input_json, status, created_by, created_at, chunk_count,
                    replication_factor)
                   VALUES (?, 'gzip_compress', ?, 'waiting', ?, ?, ?, ?)""",
                (
                    parent_id,
                    json.dumps(job_input),
                    admin_id,
                    now,
                    chunk_count,
                    replication_factor,
                ),
            )
            for index, artifact in enumerate(chunk_artifacts):
                child_input = {
                    "artifact_id": artifact["id"],
                    "filename": artifact["filename"],
                    "size": artifact["size"],
                    "sha256": artifact["sha256"],
                }
                for replica_index in range(replication_factor):
                    db.execute(
                        """INSERT INTO jobs
                           (id, task_type, input_json, status, created_by, created_at,
                            parent_job_id, chunk_index, chunk_count, replica_index,
                            replication_factor)
                           VALUES (?, 'gzip_compress', ?, 'queued', ?, ?, ?, ?, ?, ?, ?)""",
                        (
                            secrets.token_hex(12),
                            json.dumps(child_input),
                            admin_id,
                            now,
                            parent_id,
                            index,
                            chunk_count,
                            replica_index,
                            replication_factor,
                        ),
                    )
            db.commit()
        return self.get_job(parent_id)

    def save_artifact(
        self, data: bytes, filename: str, content_type: str, kind: str = "input"
    ) -> Dict[str, Any]:
        artifact_id = secrets.token_hex(12)
        digest = hashlib.sha256(data).hexdigest()
        storage_path = self.artifacts_dir / digest
        if not storage_path.exists():
            storage_path.write_bytes(data)
        with self.connect() as db:
            db.execute(
                """INSERT INTO artifacts
                   (id, sha256, filename, content_type, size, storage_path, kind, created_at)
                   VALUES (?, ?, ?, ?, ?, ?, ?, ?)""",
                (
                    artifact_id,
                    digest,
                    filename,
                    content_type,
                    len(data),
                    str(storage_path),
                    kind,
                    utc_now(),
                ),
            )
        return self.get_artifact(artifact_id)

    def get_artifact(self, artifact_id: str) -> Dict[str, Any]:
        with self.connect() as db:
            row = db.execute("SELECT * FROM artifacts WHERE id = ?", (artifact_id,)).fetchone()
            if not row:
                raise KeyError(artifact_id)
            return {
                "id": row["id"],
                "sha256": row["sha256"],
                "filename": row["filename"],
                "content_type": row["content_type"],
                "size": row["size"],
                "kind": row["kind"],
                "created_at": row["created_at"],
                "storage_path": row["storage_path"],
            }

    def read_artifact(self, artifact_id: str) -> bytes:
        artifact = self.get_artifact(artifact_id)
        path = Path(artifact["storage_path"])
        if path.parent.resolve() != self.artifacts_dir.resolve():
            raise ValueError("artifact storage path is outside the artifact directory")
        try:
            data = path.read_bytes()
        except OSError:
            data = self._recover_chunk_artifact(artifact_id, artifact)
        if hashlib.sha256(data).hexdigest() != artifact["sha256"]:
            data = self._recover_chunk_artifact(artifact_id, artifact)
        if hashlib.sha256(data).hexdigest() != artifact["sha256"]:
            raise ValueError("artifact checksum verification failed")
        return data

    def _recover_chunk_artifact(
        self, artifact_id: str, artifact: Dict[str, Any]
    ) -> bytes:
        """Reconstruct one unavailable input chunk from XOR parity and its siblings."""
        with self.connect() as db:
            rows = db.execute(
                """SELECT parent_job_id, chunk_index, input_json FROM jobs
                   WHERE parent_job_id IS NOT NULL"""
            ).fetchall()
            target = None
            for row in rows:
                if json.loads(row["input_json"]).get("artifact_id") == artifact_id:
                    target = row
                    break
            if target is None:
                raise OSError("artifact data is unavailable")
            parent = db.execute(
                "SELECT input_json, chunk_count FROM jobs WHERE id = ?",
                (target["parent_job_id"],),
            ).fetchone()
            if not parent:
                raise OSError("chunk parent is unavailable")
            parent_input = json.loads(parent["input_json"])
            parity_id = parent_input.get("parity_artifact_id")
            chunk_sizes = parent_input.get("parity_chunk_sizes")
            if not parity_id or not isinstance(chunk_sizes, list):
                raise OSError("no parity is available for this chunk")
            parity = self.get_artifact(parity_id)
            parity_path = Path(parity["storage_path"])
            parity_data = parity_path.read_bytes()
            if hashlib.sha256(parity_data).hexdigest() != parity["sha256"]:
                raise ValueError("parity block checksum verification failed")
            recovered = bytearray(parity_data)
            seen = set()
            siblings = db.execute(
                """SELECT chunk_index, input_json FROM jobs
                   WHERE parent_job_id = ? AND status != 'superseded'
                   ORDER BY chunk_index, replica_index""",
                (target["parent_job_id"],),
            ).fetchall()
            for sibling in siblings:
                index = sibling["chunk_index"]
                if index == target["chunk_index"] or index in seen:
                    continue
                seen.add(index)
                sibling_id = json.loads(sibling["input_json"])["artifact_id"]
                sibling_artifact = self.get_artifact(sibling_id)
                sibling_data = Path(sibling_artifact["storage_path"]).read_bytes()
                if hashlib.sha256(sibling_data).hexdigest() != sibling_artifact["sha256"]:
                    raise ValueError("a second chunk is corrupt; single parity cannot recover it")
                for offset, value in enumerate(sibling_data):
                    recovered[offset] ^= value
            expected_size = int(chunk_sizes[target["chunk_index"]])
            data = bytes(recovered[:expected_size])
            if hashlib.sha256(data).hexdigest() != artifact["sha256"]:
                raise ValueError("parity reconstruction did not match the expected checksum")
            Path(artifact["storage_path"]).write_bytes(data)
            return data

    def get_job(self, job_id: str) -> Dict[str, Any]:
        with self.connect() as db:
            row = db.execute("SELECT * FROM jobs WHERE id = ?", (job_id,)).fetchone()
            if not row:
                raise KeyError(job_id)
            job = self._job_dict(row)
            self._add_chunk_progress(db, job)
            return job

    def delete_job(self, job_id: str) -> str:
        """Delete a non-running job and return deleted, running, or not_found."""
        with self.connect() as db:
            db.execute("BEGIN IMMEDIATE")
            row = db.execute(
                "SELECT status, parent_job_id FROM jobs WHERE id = ?", (job_id,)
            ).fetchone()
            if not row:
                db.commit()
                return "not_found"
            running_child = db.execute(
                "SELECT 1 FROM jobs WHERE parent_job_id = ? AND status = 'running' LIMIT 1",
                (job_id,),
            ).fetchone()
            if row["status"] in {"running", "assembling"} or running_child:
                db.commit()
                return "running"
            db.execute(
                """DELETE FROM job_attempts WHERE job_id = ? OR job_id IN (
                       SELECT id FROM jobs WHERE parent_job_id = ?
                   )""",
                (job_id, job_id),
            )
            db.execute("DELETE FROM jobs WHERE parent_job_id = ?", (job_id,))
            db.execute("DELETE FROM jobs WHERE id = ?", (job_id,))
            db.commit()
            return "deleted"

    def list_jobs(self, limit: int = 100) -> List[Dict[str, Any]]:
        with self.connect() as db:
            rows = db.execute(
                """SELECT * FROM jobs WHERE parent_job_id IS NULL
                   ORDER BY created_at DESC LIMIT ?""",
                (limit,),
            ).fetchall()
            jobs = [self._job_dict(row) for row in rows]
            for job in jobs:
                self._add_chunk_progress(db, job)
            return jobs

    def chunk_jobs(self, parent_job_id: str) -> List[Dict[str, Any]]:
        with self.connect() as db:
            rows = db.execute(
                """SELECT * FROM jobs WHERE parent_job_id = ?
                   ORDER BY chunk_index ASC""",
                (parent_job_id,),
            ).fetchall()
            return [self._job_dict(row) for row in rows]

    def canonical_chunk_artifacts(self, parent_job_id: str) -> List[Dict[str, Any]]:
        """Return one input artifact for each current logical chunk."""
        children = self.chunk_jobs(parent_job_id)
        artifacts = []
        seen = set()
        for child in children:
            if child["chunk_index"] in seen or child["status"] == "superseded":
                continue
            seen.add(child["chunk_index"])
            artifacts.append(self.get_artifact(child["input"]["artifact_id"]))
        return artifacts

    def update_parent_input(self, parent_job_id: str, job_input: Dict[str, Any]) -> None:
        with self.connect() as db:
            db.execute(
                "UPDATE jobs SET input_json = ? WHERE id = ? AND parent_job_id IS NULL",
                (json.dumps(job_input), parent_job_id),
            )

    def replace_chunk_with_smaller_jobs(
        self,
        parent_job_id: str,
        chunk_index: int,
        chunk_artifacts: List[Dict[str, Any]],
    ) -> bool:
        if len(chunk_artifacts) != 2:
            raise ValueError("adaptive re-chunking requires exactly two replacement chunks")
        with self.connect() as db:
            db.execute("BEGIN IMMEDIATE")
            parent = db.execute(
                """SELECT created_by, chunk_count, status, replication_factor
                   FROM jobs WHERE id = ?""",
                (parent_job_id,),
            ).fetchone()
            if not parent or parent["status"] != "waiting" or parent["replication_factor"] != 1:
                db.commit()
                return False
            running_sibling = db.execute(
                """SELECT 1 FROM jobs WHERE parent_job_id = ? AND chunk_index = ?
                   AND status = 'running' LIMIT 1""",
                (parent_job_id, chunk_index),
            ).fetchone()
            if running_sibling:
                db.commit()
                return False
            new_count = parent["chunk_count"] + 1
            db.execute(
                """UPDATE jobs SET status = 'superseded', completed_at = ?,
                   error = 'replaced by smaller chunks after resource exhaustion'
                   WHERE parent_job_id = ? AND chunk_index = ?""",
                (utc_now(), parent_job_id, chunk_index),
            )
            db.execute(
                """UPDATE jobs SET chunk_index = chunk_index + 1, chunk_count = ?
                   WHERE parent_job_id = ? AND chunk_index > ?""",
                (new_count, parent_job_id, chunk_index),
            )
            now = utc_now()
            for offset, artifact in enumerate(chunk_artifacts):
                child_input = {
                    "artifact_id": artifact["id"],
                    "filename": artifact["filename"],
                    "size": artifact["size"],
                    "sha256": artifact["sha256"],
                }
                db.execute(
                    """INSERT INTO jobs
                       (id, task_type, input_json, status, created_by, created_at,
                        parent_job_id, chunk_index, chunk_count)
                       VALUES (?, 'gzip_compress', ?, 'queued', ?, ?, ?, ?, ?)""",
                    (
                        secrets.token_hex(12),
                        json.dumps(child_input),
                        parent["created_by"],
                        now,
                        parent_job_id,
                        chunk_index + offset,
                        new_count,
                    ),
                )
            db.execute(
                "UPDATE jobs SET chunk_count = ? WHERE id = ?",
                (new_count, parent_job_id),
            )
            db.commit()
            return True

    def begin_parent_assembly(self, parent_job_id: str) -> bool:
        """Atomically reserve assembly once every child has completed."""
        with self.connect() as db:
            db.execute("BEGIN IMMEDIATE")
            parent = db.execute(
                "SELECT status, chunk_count FROM jobs WHERE id = ? AND parent_job_id IS NULL",
                (parent_job_id,),
            ).fetchone()
            if not parent or parent["status"] != "waiting":
                db.commit()
                return False
            if not self._all_chunks_have_consensus(
                db, parent_job_id, parent["chunk_count"]
            ):
                db.commit()
                return False
            changed = db.execute(
                "UPDATE jobs SET status = 'assembling' WHERE id = ? AND status = 'waiting'",
                (parent_job_id,),
            ).rowcount
            if changed:
                db.execute(
                    """UPDATE jobs SET status = 'cancelled', completed_at = ?,
                       error = 'cancelled after another replica reached consensus'
                       WHERE parent_job_id = ? AND status = 'queued'""",
                    (utc_now(), parent_job_id),
                )
            db.commit()
            return changed == 1

    @staticmethod
    def _all_chunks_have_consensus(
        db: sqlite3.Connection, parent_job_id: str, chunk_count: int
    ) -> bool:
        parent = db.execute(
            "SELECT replication_factor FROM jobs WHERE id = ?", (parent_job_id,)
        ).fetchone()
        replication_factor = parent["replication_factor"] if parent else 1
        quorum = 1 if replication_factor == 1 else replication_factor // 2 + 1
        rows = db.execute(
            """SELECT chunk_index, result_json FROM jobs
               WHERE parent_job_id = ? AND status = 'completed'""",
            (parent_job_id,),
        ).fetchall()
        votes: Dict[int, Dict[str, int]] = {}
        for row in rows:
            result = json.loads(row["result_json"] or "{}")
            fingerprint = result.get("output_sha256") or result.get("digest")
            if not isinstance(fingerprint, str):
                continue
            chunk_votes = votes.setdefault(row["chunk_index"], {})
            chunk_votes[fingerprint] = chunk_votes.get(fingerprint, 0) + 1
        return all(
            max(votes.get(index, {}).values(), default=0) >= quorum
            for index in range(chunk_count)
        )

    def complete_parent(self, parent_job_id: str, result: Dict[str, Any]) -> bool:
        with self.connect() as db:
            changed = db.execute(
                """UPDATE jobs SET status = 'completed', result_json = ?, completed_at = ?
                   WHERE id = ? AND status = 'assembling'""",
                (json.dumps(result), utc_now(), parent_job_id),
            ).rowcount
            return changed == 1

    def fail_parent(self, parent_job_id: str, error: str) -> None:
        with self.connect() as db:
            db.execute(
                """UPDATE jobs SET status = 'failed', error = ?, completed_at = ?
                   WHERE id = ? AND status IN ('waiting', 'assembling')""",
                (error[:1000], utc_now(), parent_job_id),
            )

    def list_nodes(self) -> List[Dict[str, Any]]:
        with self.connect() as db:
            rows = db.execute("SELECT * FROM nodes ORDER BY registered_at DESC").fetchall()
            raw_nodes = []
            for row in rows:
                capabilities = json.loads(row["capabilities_json"])
                raw_nodes.append(
                    {
                        "id": row["id"],
                        "name": row["name"],
                        "capabilities": capabilities,
                        "registered_at": row["registered_at"],
                        "last_seen_at": row["last_seen_at"],
                        "completed_tasks": row["completed_tasks"],
                        "failed_tasks": row["failed_tasks"],
                        "consecutive_failures": row["consecutive_failures"],
                        "paused_until": row["paused_until"],
                    }
                )

        best_throughput = max(
            (float(node["capabilities"].get("sha256_mbps", 0)) for node in raw_nodes),
            default=0,
        )
        now = datetime.now(timezone.utc)
        for node in raw_nodes:
            completed = node["completed_tasks"]
            failed = node["failed_tasks"]
            # Beta(8, 2) prior: new nodes start at 80%, then measured work takes over.
            reliability = 100.0 * (completed + 8) / (completed + failed + 10)
            throughput = float(node["capabilities"].get("sha256_mbps", 0))
            compute = 100.0 * throughput / best_throughput if best_throughput else 0.0
            try:
                last_seen = datetime.fromisoformat(node["last_seen_at"])
                age_seconds = max(0.0, (now - last_seen).total_seconds())
            except (TypeError, ValueError):
                age_seconds = float("inf")
            if age_seconds <= 15:
                availability = 100.0
                status = "online"
            elif age_seconds <= 60:
                availability = 75.0
                status = "idle"
            elif age_seconds <= 300:
                availability = 35.0
                status = "stale"
            else:
                availability = 0.0
                status = "offline"
            overall = 0.60 * reliability + 0.30 * compute + 0.10 * availability
            node.update(
                {
                    "status": status,
                    "reliability_score": round(reliability, 1),
                    "compute_score": round(compute, 1),
                    "availability_score": round(availability, 1),
                    "overall_score": round(overall, 1),
                    "sha256_mbps": round(throughput, 1),
                    "circuit_open": bool(
                        node["paused_until"] and node["paused_until"] > utc_now()
                    ),
                }
            )
        raw_nodes.sort(key=lambda node: (-node["overall_score"], -node["completed_tasks"], node["name"]))
        for rank, node in enumerate(raw_nodes, start=1):
            node["rank"] = rank
        return raw_nodes

    def claim_job(self, node_id: str) -> Optional[Dict[str, Any]]:
        with self.connect() as db:
            db.execute("BEGIN IMMEDIATE")
            now_dt = datetime.now(timezone.utc)
            now = now_dt.isoformat()
            expired = db.execute(
                """SELECT id, claimed_by, attempts FROM jobs
                   WHERE status = 'running' AND lease_expires_at IS NOT NULL
                   AND lease_expires_at < ?""",
                (now,),
            ).fetchall()
            for stale in expired:
                db.execute(
                    """UPDATE job_attempts SET ended_at = ?, outcome = 'failed',
                       failure_type = 'network_timeout', error = 'adaptive lease expired'
                       WHERE id = (
                           SELECT id FROM job_attempts WHERE job_id = ? AND ended_at IS NULL
                           ORDER BY id DESC LIMIT 1
                       )""",
                    (now, stale["id"]),
                )
                self._record_node_failure(db, stale["claimed_by"], 1, now_dt)
                terminal = stale["attempts"] >= MAX_JOB_ATTEMPTS
                db.execute(
                    """UPDATE jobs SET status = ?, claimed_by = NULL, claimed_at = NULL,
                       lease_expires_at = NULL, speculate_after_at = NULL, error = ?,
                       completed_at = CASE WHEN ? THEN ? ELSE NULL END
                       WHERE id = ?""",
                    (
                        "failed" if terminal else "queued",
                        "adaptive lease expired%s" % (
                            " after maximum attempts" if terminal else "; job requeued"
                        ),
                        terminal,
                        now,
                        stale["id"],
                    ),
                )
            self._fail_unrecoverable_parents(db)
            self._spawn_speculative_jobs(db, now)

            node = db.execute("SELECT * FROM nodes WHERE id = ?", (node_id,)).fetchone()
            if not node or (node["paused_until"] and node["paused_until"] > now):
                db.commit()
                return None

            capabilities = json.loads(node["capabilities_json"])
            allowed_tasks = capabilities.get("allowed_tasks")
            candidates = db.execute(
                """SELECT * FROM jobs WHERE status = 'queued' AND attempts < ?
                   ORDER BY priority DESC, created_at ASC""",
                (MAX_JOB_ATTEMPTS,),
            ).fetchall()
            row = None
            for candidate in candidates:
                if isinstance(allowed_tasks, list) and candidate["task_type"] not in allowed_tasks:
                    continue
                attempted_here = db.execute(
                    "SELECT 1 FROM job_attempts WHERE job_id = ? AND node_id = ? LIMIT 1",
                    (candidate["id"], node_id),
                ).fetchone()
                if attempted_here:
                    active_cutoff = (now_dt - timedelta(seconds=60)).isoformat()
                    alternatives = db.execute(
                        """SELECT n.capabilities_json FROM nodes AS n
                           WHERE n.id != ? AND n.last_seen_at >= ?
                           AND (n.paused_until IS NULL OR n.paused_until <= ?)
                           AND NOT EXISTS (
                               SELECT 1 FROM job_attempts AS a
                               WHERE a.job_id = ? AND a.node_id = n.id
                           )""",
                        (node_id, active_cutoff, now, candidate["id"]),
                    ).fetchall()
                    capable_alternative = any(
                        not isinstance(
                            json.loads(other["capabilities_json"]).get("allowed_tasks"), list
                        )
                        or candidate["task_type"]
                        in json.loads(other["capabilities_json"]).get("allowed_tasks", [])
                        for other in alternatives
                    )
                    if capable_alternative:
                        continue
                if candidate["parent_job_id"] is not None:
                    sibling_on_node = db.execute(
                        """SELECT 1 FROM jobs WHERE parent_job_id = ? AND chunk_index = ?
                           AND claimed_by = ? AND (
                               status = 'running' OR (? > 1 AND status = 'completed')
                           ) LIMIT 1""",
                        (
                            candidate["parent_job_id"],
                            candidate["chunk_index"],
                            node_id,
                            candidate["replication_factor"],
                        ),
                    ).fetchone()
                    if sibling_on_node:
                        continue
                row = candidate
                break
            if row is None:
                db.commit()
                return None

            job_input = json.loads(row["input_json"])
            size_bytes = job_input.get("size", len(str(job_input.get("text", "")).encode("utf-8")))
            throughput = max(float(capabilities.get("sha256_mbps", 1.0)), 1.0)
            predicted_seconds = (float(size_bytes) / (1024 * 1024)) / throughput
            lease_seconds = max(30.0, min(300.0, 30.0 + predicted_seconds * 3.0))
            lease_expires = (now_dt + timedelta(seconds=lease_seconds)).isoformat()
            speculate_after = (now_dt + timedelta(seconds=max(5.0, lease_seconds * 0.5))).isoformat()
            updated = db.execute(
                """UPDATE jobs SET status = 'running', claimed_by = ?, claimed_at = ?,
                   attempts = attempts + 1, error = NULL, lease_expires_at = ?,
                   speculate_after_at = ?
                   WHERE id = ? AND status = 'queued'""",
                (node_id, now, lease_expires, speculate_after, row["id"]),
            ).rowcount
            if updated:
                db.execute(
                    """INSERT INTO job_attempts
                       (job_id, node_id, attempt_number, started_at)
                       VALUES (?, ?, ?, ?)""",
                    (row["id"], node_id, row["attempts"] + 1, now),
                )
            db.commit()
            if not updated:
                return None
            job = self.get_job(row["id"])
            job["lease_seconds"] = round(lease_seconds, 3)
            return job

    def complete_job(self, node_id: str, job_id: str, result: Dict[str, Any]) -> bool:
        with self.connect() as db:
            job = db.execute(
                "SELECT parent_job_id, chunk_index, replication_factor FROM jobs WHERE id = ?",
                (job_id,),
            ).fetchone()
            changed = db.execute(
                """UPDATE jobs SET status = 'completed', result_json = ?, completed_at = ?
                   WHERE id = ? AND claimed_by = ? AND status = 'running'""",
                (json.dumps(result), utc_now(), job_id, node_id),
            ).rowcount
            if changed == 1:
                db.execute(
                    """UPDATE nodes SET completed_tasks = completed_tasks + 1,
                       consecutive_failures = 0, paused_until = NULL WHERE id = ?""",
                    (node_id,),
                )
                db.execute(
                    """UPDATE job_attempts SET ended_at = ?, outcome = 'completed'
                       WHERE id = (
                           SELECT id FROM job_attempts WHERE job_id = ? AND node_id = ?
                           AND ended_at IS NULL ORDER BY id DESC LIMIT 1
                       )""",
                    (utc_now(), job_id, node_id),
                )
                if job and job["parent_job_id"] and job["replication_factor"] == 1:
                    db.execute(
                        """UPDATE jobs SET status = 'cancelled', completed_at = ?,
                           error = 'cancelled after faster replica completed'
                           WHERE parent_job_id = ? AND chunk_index = ? AND id != ?
                           AND status = 'queued'""",
                        (utc_now(), job["parent_job_id"], job["chunk_index"], job_id),
                    )
            return changed == 1

    @staticmethod
    def _spawn_speculative_jobs(db: sqlite3.Connection, now: str) -> None:
        """Queue one duplicate for a straggling non-replicated chunk."""
        rows = db.execute(
            """SELECT child.* FROM jobs AS child JOIN jobs AS parent
               ON parent.id = child.parent_job_id
               WHERE child.status = 'running' AND child.replication_factor = 1
               AND child.speculate_after_at IS NOT NULL AND child.speculate_after_at < ?
               AND parent.status = 'waiting' AND NOT EXISTS (
                   SELECT 1 FROM jobs AS sibling
                   WHERE sibling.parent_job_id = child.parent_job_id
                   AND sibling.chunk_index = child.chunk_index AND sibling.id != child.id
               )""",
            (now,),
        ).fetchall()
        for row in rows:
            db.execute(
                """INSERT INTO jobs
                   (id, task_type, input_json, status, priority, created_by, created_at,
                    parent_job_id, chunk_index, chunk_count, replica_index,
                    replication_factor, is_speculative)
                   VALUES (?, ?, ?, 'queued', ?, ?, ?, ?, ?, ?, 1, 1, 1)""",
                (
                    secrets.token_hex(12),
                    row["task_type"],
                    row["input_json"],
                    row["priority"] + 1,
                    row["created_by"],
                    now,
                    row["parent_job_id"],
                    row["chunk_index"],
                    row["chunk_count"],
                ),
            )

    def fail_job(
        self, node_id: str, job_id: str, error: str, failure_type: str = "worker_error"
    ) -> bool:
        with self.connect() as db:
            row = db.execute(
                "SELECT attempts FROM jobs WHERE id = ? AND claimed_by = ? AND status = 'running'",
                (job_id, node_id),
            ).fetchone()
            if not row:
                return False
            retryable = failure_type not in {"invalid_input", "cancelled"}
            status = "queued" if retryable and row["attempts"] < MAX_JOB_ATTEMPTS else "failed"
            now_dt = datetime.now(timezone.utc)
            now = now_dt.isoformat()
            db.execute(
                """UPDATE jobs SET status = ?, error = ?, claimed_by = NULL, claimed_at = NULL,
                   lease_expires_at = NULL, speculate_after_at = NULL,
                   completed_at = CASE WHEN ? = 'failed' THEN ? ELSE NULL END
                   WHERE id = ?""",
                (status, error[:1000], status, now, job_id),
            )
            db.execute(
                """UPDATE job_attempts SET ended_at = ?, outcome = 'failed',
                   failure_type = ?, error = ? WHERE id = (
                       SELECT id FROM job_attempts WHERE job_id = ? AND node_id = ?
                       AND ended_at IS NULL ORDER BY id DESC LIMIT 1
                   )""",
                (now, failure_type, error[:1000], job_id, node_id),
            )
            penalty = 0 if failure_type in {"invalid_input", "resource_exhausted"} else 1
            if failure_type == "incorrect_result":
                penalty = 2
            if penalty:
                self._record_node_failure(db, node_id, penalty, now_dt)
            self._fail_unrecoverable_parents(db)
            return True

    @classmethod
    def _fail_unrecoverable_parents(cls, db: sqlite3.Connection) -> None:
        parents = db.execute(
            """SELECT id, chunk_count, replication_factor FROM jobs
               WHERE parent_job_id IS NULL AND status = 'waiting'"""
        ).fetchall()
        for parent in parents:
            quorum = 1 if parent["replication_factor"] == 1 else parent["replication_factor"] // 2 + 1
            unrecoverable = False
            for index in range(parent["chunk_count"]):
                rows = db.execute(
                    """SELECT status, result_json FROM jobs
                       WHERE parent_job_id = ? AND chunk_index = ?
                       AND status != 'superseded'""",
                    (parent["id"], index),
                ).fetchall()
                votes: Dict[str, int] = {}
                active = 0
                for row in rows:
                    if row["status"] in {"queued", "running"}:
                        active += 1
                    elif row["status"] == "completed":
                        result = json.loads(row["result_json"] or "{}")
                        fingerprint = result.get("output_sha256") or result.get("digest")
                        if isinstance(fingerprint, str):
                            votes[fingerprint] = votes.get(fingerprint, 0) + 1
                if max(votes.values(), default=0) + active < quorum:
                    unrecoverable = True
                    break
            if unrecoverable:
                db.execute(
                    """UPDATE jobs SET status = 'failed', completed_at = ?,
                       error = 'not enough healthy replicas remain to reach consensus'
                       WHERE id = ? AND status = 'waiting'""",
                    (utc_now(), parent["id"]),
                )

    @staticmethod
    def _record_node_failure(
        db: sqlite3.Connection, node_id: Optional[str], penalty: int, now: datetime
    ) -> None:
        if not node_id:
            return
        row = db.execute(
            "SELECT consecutive_failures FROM nodes WHERE id = ?", (node_id,)
        ).fetchone()
        if not row:
            return
        consecutive = row["consecutive_failures"] + 1
        paused_until = None
        if consecutive >= CIRCUIT_BREAKER_FAILURES:
            paused_until = (now + timedelta(minutes=CIRCUIT_BREAKER_MINUTES)).isoformat()
        db.execute(
            """UPDATE nodes SET failed_tasks = failed_tasks + ?,
               consecutive_failures = ?, paused_until = COALESCE(?, paused_until)
               WHERE id = ?""",
            (penalty, consecutive, paused_until, node_id),
        )

    @staticmethod
    def _add_chunk_progress(db: sqlite3.Connection, job: Dict[str, Any]) -> None:
        if not job.get("chunk_count") or job.get("parent_job_id"):
            return
        rows = db.execute(
            """SELECT chunk_index, status, result_json, attempts, is_speculative FROM jobs
               WHERE parent_job_id = ?""",
            (job["id"],),
        ).fetchall()
        quorum = 1 if job["replication_factor"] == 1 else job["replication_factor"] // 2 + 1
        chunks: Dict[int, List[sqlite3.Row]] = {}
        for row in rows:
            chunks.setdefault(row["chunk_index"], []).append(row)
        counts = {"completed": 0, "running": 0, "queued": 0, "failed": 0}
        for index in range(job["chunk_count"]):
            replicas = chunks.get(index, [])
            votes: Dict[str, int] = {}
            for replica in replicas:
                if replica["status"] != "completed":
                    continue
                result = json.loads(replica["result_json"] or "{}")
                fingerprint = result.get("output_sha256") or result.get("digest")
                if isinstance(fingerprint, str):
                    votes[fingerprint] = votes.get(fingerprint, 0) + 1
            if max(votes.values(), default=0) >= quorum:
                counts["completed"] += 1
            elif any(replica["status"] == "running" for replica in replicas):
                counts["running"] += 1
            elif any(replica["status"] == "queued" for replica in replicas):
                counts["queued"] += 1
            else:
                counts["failed"] += 1
        job["chunk_progress"] = {
            "total": job["chunk_count"],
            "completed": counts["completed"],
            "checkpointed": counts["completed"],
            "running": counts["running"],
            "queued": counts["queued"],
            "failed": counts["failed"],
            "replication_factor": job["replication_factor"],
            "attempts": sum(row["attempts"] for row in rows),
            "speculative_copies": sum(row["is_speculative"] for row in rows),
            "parity_protected": bool(job["input"].get("parity_artifact_id")),
        }

    @staticmethod
    def _job_dict(row: sqlite3.Row) -> Dict[str, Any]:
        return {
            "id": row["id"],
            "task_type": row["task_type"],
            "input": json.loads(row["input_json"]),
            "status": row["status"],
            "priority": row["priority"],
            "attempts": row["attempts"],
            "created_at": row["created_at"],
            "claimed_by": row["claimed_by"],
            "claimed_at": row["claimed_at"],
            "completed_at": row["completed_at"],
            "result": json.loads(row["result_json"]) if row["result_json"] else None,
            "error": row["error"],
            "parent_job_id": row["parent_job_id"],
            "chunk_index": row["chunk_index"],
            "chunk_count": row["chunk_count"],
            "replica_index": row["replica_index"],
            "replication_factor": row["replication_factor"],
            "lease_expires_at": row["lease_expires_at"],
            "speculate_after_at": row["speculate_after_at"],
            "is_speculative": bool(row["is_speculative"]),
        }
