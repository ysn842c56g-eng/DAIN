import hashlib
import json
import re
import secrets
from urllib.parse import quote, unquote
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any, Dict, Optional

from .db import Database
from .tasks import (
    InvalidTask,
    validate_job,
    verify_csv_summary_result,
    verify_file_result,
    verify_gzip_result,
    verify_result,
)


MAX_REQUEST_BYTES = 1_000_000
MAX_UPLOAD_BYTES = 25 * 1024 * 1024
MAX_RESULT_BYTES = 30 * 1024 * 1024
GZIP_CHUNK_THRESHOLD_BYTES = 8 * 1024 * 1024
GZIP_CHUNK_SIZE_BYTES = 4 * 1024 * 1024
MIN_ADAPTIVE_CHUNK_BYTES = 512 * 1024
JOB_RESULT_ROUTE = re.compile(r"^/api/worker/jobs/([a-f0-9]{24})/(complete|fail)$")
WORKER_RESULT_FILE_ROUTE = re.compile(r"^/api/worker/jobs/([a-f0-9]{24})/result-file$")
ADMIN_JOB_ROUTE = re.compile(r"^/api/jobs/([a-f0-9]{24})$")
WORKER_FILE_ROUTE = re.compile(r"^/api/worker/files/([a-f0-9]{24})$")
RESULT_FILE_ROUTE = re.compile(r"^/api/jobs/([a-f0-9]{24})/result-file$")


class DainHTTPServer(ThreadingHTTPServer):
    daemon_threads = True

    def __init__(self, address, database: Database, join_token: str):
        super().__init__(address, DainHandler)
        self.database = database
        self.join_token = join_token


class DainHandler(BaseHTTPRequestHandler):
    server_version = "DAIN/0.1"

    @property
    def database(self) -> Database:
        return self.server.database  # type: ignore[attr-defined]

    def log_message(self, fmt: str, *args: Any) -> None:
        print("%s - %s" % (self.address_string(), fmt % args))

    def do_GET(self) -> None:
        if self.path == "/":
            self._serve_dashboard()
            return
        if self.path == "/api/health":
            self._json(HTTPStatus.OK, {"status": "ok"})
            return
        worker_file = WORKER_FILE_ROUTE.match(self.path)
        if worker_file:
            if self._require_node() is None:
                return
            self._serve_artifact(worker_file.group(1), attachment=False)
            return
        result_file = RESULT_FILE_ROUTE.match(self.path)
        if result_file:
            if self._require_admin() is None:
                return
            self._serve_result_file(result_file.group(1))
            return
        admin_id = self._require_admin()
        if admin_id is None:
            return
        if self.path == "/api/jobs":
            self._json(HTTPStatus.OK, {"jobs": self.database.list_jobs()})
        elif self.path == "/api/nodes":
            self._json(HTTPStatus.OK, {"nodes": self.database.list_nodes()})
        else:
            self._error(HTTPStatus.NOT_FOUND, "not found")

    def do_POST(self) -> None:
        if self.path == "/api/files":
            self._upload_file()
            return
        worker_result_file = WORKER_RESULT_FILE_ROUTE.match(self.path)
        if worker_result_file:
            self._upload_worker_result(worker_result_file.group(1))
            return
        try:
            body = self._read_json()
        except ValueError as exc:
            self._error(HTTPStatus.BAD_REQUEST, str(exc))
            return

        if self.path == "/api/login":
            self._login(body)
            return
        if self.path == "/api/nodes/register":
            self._register_node(body)
            return
        if self.path == "/api/worker/claim":
            self._claim_job()
            return
        if self.path == "/api/worker/heartbeat":
            self._heartbeat(body)
            return
        match = JOB_RESULT_ROUTE.match(self.path)
        if match:
            self._finish_job(match.group(1), match.group(2), body)
            return
        if self.path == "/api/jobs":
            self._create_job(body)
            return
        self._error(HTTPStatus.NOT_FOUND, "not found")

    def do_DELETE(self) -> None:
        match = ADMIN_JOB_ROUTE.match(self.path)
        if not match:
            self._error(HTTPStatus.NOT_FOUND, "not found")
            return
        if self._require_admin() is None:
            return
        outcome = self.database.delete_job(match.group(1))
        if outcome == "not_found":
            self._error(HTTPStatus.NOT_FOUND, "job not found")
        elif outcome == "running":
            self._error(HTTPStatus.CONFLICT, "running jobs cannot be deleted")
        else:
            self._json(HTTPStatus.OK, {"ok": True})

    def _login(self, body: Dict[str, Any]) -> None:
        username = body.get("username")
        password = body.get("password")
        if not isinstance(username, str) or not isinstance(password, str):
            self._error(HTTPStatus.BAD_REQUEST, "username and password are required")
            return
        token = self.database.login(username, password)
        if not token:
            self._error(HTTPStatus.UNAUTHORIZED, "invalid username or password")
            return
        self._json(HTTPStatus.OK, {"token": token, "expires_in_hours": 12})

    def _create_job(self, body: Dict[str, Any]) -> None:
        admin_id = self._require_admin()
        if admin_id is None:
            return
        try:
            clean_input = validate_job(body.get("task_type"), body.get("input"))
        except InvalidTask as exc:
            self._error(HTTPStatus.BAD_REQUEST, str(exc))
            return
        if body.get("task_type") in {"file_sha256", "gzip_compress", "csv_summary"}:
            try:
                artifact = self.database.get_artifact(clean_input["artifact_id"])
            except KeyError:
                self._error(HTTPStatus.BAD_REQUEST, "uploaded artifact does not exist")
                return
            clean_input["filename"] = artifact["filename"]
            clean_input["size"] = artifact["size"]
            clean_input["sha256"] = artifact["sha256"]
            if body.get("task_type") == "csv_summary" and not artifact["filename"].lower().endswith(".csv"):
                self._error(
                    HTTPStatus.BAD_REQUEST,
                    "CSV analysis requires a .csv file; use gzip_compress for binary files",
                )
                return
            high_resilience = body.get("resilience") == "high" or body.get("important") is True
            if body.get("task_type") == "gzip_compress" and (
                artifact["size"] > GZIP_CHUNK_THRESHOLD_BYTES or high_resilience
            ):
                try:
                    data = self.database.read_artifact(artifact["id"])
                except (OSError, ValueError):
                    self._error(HTTPStatus.CONFLICT, "uploaded artifact is unavailable")
                    return
                chunk_artifacts = []
                if len(data) > GZIP_CHUNK_THRESHOLD_BYTES:
                    chunk_count = (
                        len(data) + GZIP_CHUNK_SIZE_BYTES - 1
                    ) // GZIP_CHUNK_SIZE_BYTES
                    for index in range(chunk_count):
                        offset = index * GZIP_CHUNK_SIZE_BYTES
                        chunk = data[offset : offset + GZIP_CHUNK_SIZE_BYTES]
                        chunk_name = "%s.part-%04d-of-%04d" % (
                            artifact["filename"][:220],
                            index + 1,
                            chunk_count,
                        )
                        chunk_artifacts.append(
                            self.database.save_artifact(
                                chunk,
                                chunk_name,
                                "application/octet-stream",
                                kind="chunk-input",
                            )
                        )
                else:
                    chunk_artifacts.append(artifact)
                clean_input["resilience"] = "high" if high_resilience else "standard"
                self._set_parity_metadata(clean_input, chunk_artifacts)
                job = self.database.create_chunked_gzip_job(
                    admin_id,
                    clean_input,
                    chunk_artifacts,
                    replication_factor=3 if high_resilience else 1,
                )
                self._json(HTTPStatus.CREATED, {"job": job})
                return
        job = self.database.create_job(admin_id, body["task_type"], clean_input)
        self._json(HTTPStatus.CREATED, {"job": job})

    def _upload_worker_result(self, job_id: str) -> None:
        node_id = self._require_node()
        if node_id is None:
            return
        try:
            job = self.database.get_job(job_id)
        except KeyError:
            self._error(HTTPStatus.NOT_FOUND, "job not found")
            return
        if (
            job["status"] != "running"
            or job["claimed_by"] != node_id
            or job["task_type"] not in {"gzip_compress", "csv_summary"}
        ):
            self._error(HTTPStatus.CONFLICT, "job cannot accept a result file from this node")
            return
        try:
            length = self._content_length(MAX_RESULT_BYTES)
        except ValueError as exc:
            self._error(HTTPStatus.BAD_REQUEST, str(exc))
            return
        data = self.rfile.read(length)
        if len(data) != length:
            self._error(HTTPStatus.BAD_REQUEST, "incomplete result upload")
            return
        if job["task_type"] == "gzip_compress":
            result_filename = job["input"]["filename"] + ".gz"
            content_type = "application/gzip"
        else:
            result_filename = job["input"]["filename"] + ".summary.json"
            content_type = "application/json"
        artifact = self.database.save_artifact(
            data, result_filename, content_type, kind="result"
        )
        artifact.pop("storage_path", None)
        self._json(HTTPStatus.CREATED, {"artifact": artifact})

    def _upload_file(self) -> None:
        if self._require_admin() is None:
            return
        try:
            length = self._content_length(MAX_UPLOAD_BYTES)
        except ValueError as exc:
            self._error(HTTPStatus.BAD_REQUEST, str(exc))
            return
        raw_filename = unquote(self.headers.get("X-Filename", "upload.bin"))
        filename = Path(raw_filename).name.strip()
        if not filename or len(filename) > 255:
            self._error(HTTPStatus.BAD_REQUEST, "filename must be 1-255 characters")
            return
        data = self.rfile.read(length)
        if len(data) != length:
            self._error(HTTPStatus.BAD_REQUEST, "incomplete upload")
            return
        content_type = self.headers.get("Content-Type", "application/octet-stream")[:100]
        artifact = self.database.save_artifact(data, filename, content_type, kind="input")
        artifact.pop("storage_path", None)
        self._json(HTTPStatus.CREATED, {"artifact": artifact})

    def _register_node(self, body: Dict[str, Any]) -> None:
        supplied = self.headers.get("X-Join-Token", "")
        expected = self.server.join_token  # type: ignore[attr-defined]
        if not supplied or not secrets.compare_digest(supplied, expected):
            self._error(HTTPStatus.UNAUTHORIZED, "invalid worker join token")
            return
        name = body.get("name")
        capabilities = body.get("capabilities", {})
        if not isinstance(name, str) or not name.strip() or len(name) > 100:
            self._error(HTTPStatus.BAD_REQUEST, "node name must be 1-100 characters")
            return
        if not isinstance(capabilities, dict):
            self._error(HTTPStatus.BAD_REQUEST, "capabilities must be an object")
            return
        node_id, token = self.database.register_node(name.strip(), capabilities)
        self._json(HTTPStatus.CREATED, {"node_id": node_id, "token": token})

    def _claim_job(self) -> None:
        node_id = self._require_node()
        if node_id is None:
            return
        job = self.database.claim_job(node_id)
        self._json(HTTPStatus.OK, {"job": job})

    def _heartbeat(self, body: Dict[str, Any]) -> None:
        node_id = self._require_node()
        if node_id is None:
            return
        capabilities = body.get("capabilities")
        if not isinstance(capabilities, dict):
            self._error(HTTPStatus.BAD_REQUEST, "capabilities must be an object")
            return
        self.database.update_node_capabilities(node_id, capabilities)
        self._json(HTTPStatus.OK, {"ok": True})

    def _finish_job(self, job_id: str, action: str, body: Dict[str, Any]) -> None:
        node_id = self._require_node()
        if node_id is None:
            return
        try:
            job = self.database.get_job(job_id)
        except KeyError:
            self._error(HTTPStatus.NOT_FOUND, "job not found")
            return
        if action == "complete":
            result = body.get("result")
            if not isinstance(result, dict):
                self._error(HTTPStatus.BAD_REQUEST, "result must be an object")
                return
            if job["task_type"] in {"file_sha256", "gzip_compress", "csv_summary"}:
                try:
                    input_data = self.database.read_artifact(job["input"]["artifact_id"])
                except (KeyError, OSError, ValueError):
                    self._error(HTTPStatus.CONFLICT, "job input artifact is unavailable")
                    return
                if job["task_type"] in {"gzip_compress", "csv_summary"}:
                    result_artifact_id = result.get("result_artifact_id")
                    try:
                        result_artifact = self.database.get_artifact(result_artifact_id)
                        output_data = self.database.read_artifact(result_artifact_id)
                    except (KeyError, OSError, ValueError, TypeError):
                        self._error(HTTPStatus.BAD_REQUEST, "worker result artifact is unavailable")
                        return
                    if job["task_type"] == "gzip_compress":
                        valid = (
                            result_artifact["kind"] == "result"
                            and verify_gzip_result(input_data, output_data, result)
                        )
                    else:
                        valid = (
                            result_artifact["kind"] == "result"
                            and verify_csv_summary_result(input_data, output_data, result)
                        )
                else:
                    valid = verify_file_result(input_data, result)
            else:
                valid = verify_result(job["task_type"], job["input"], result)
            if not valid:
                changed = self.database.fail_job(
                    node_id,
                    job_id,
                    "worker result failed independent verification",
                    "incorrect_result",
                )
                if not changed:
                    self._error(HTTPStatus.CONFLICT, "job is not running on this node")
                    return
                self._json(
                    HTTPStatus.OK,
                    {
                        "ok": False,
                        "requeued": True,
                        "error": "worker result failed verification",
                    },
                )
                return
            if job["task_type"] == "file_sha256":
                report = {
                    "dain_job_id": job_id,
                    "input_filename": job["input"]["filename"],
                    "input_bytes": len(input_data),
                    "algorithm": "sha256",
                    "sha256": result["digest"],
                    "worker_duration_ms": result.get("duration_ms"),
                    "completed_by": node_id,
                }
                report_data = (json.dumps(report, indent=2) + "\n").encode("utf-8")
                result_artifact = self.database.save_artifact(
                    report_data,
                    job["input"]["filename"] + ".dain-result.json",
                    "application/json",
                    kind="result",
                )
                result = dict(result)
                result["result_artifact_id"] = result_artifact["id"]
                result["result_filename"] = result_artifact["filename"]
            elif job["task_type"] in {"gzip_compress", "csv_summary"}:
                result = dict(result)
                result["result_filename"] = result_artifact["filename"]
            changed = self.database.complete_job(node_id, job_id, result)
        else:
            error = body.get("error")
            if not isinstance(error, str) or not error:
                self._error(HTTPStatus.BAD_REQUEST, "error must be a non-empty string")
                return
            failure_type = body.get("failure_type", "worker_error")
            allowed_failure_types = {
                "network_timeout",
                "worker_error",
                "worker_crash",
                "resource_exhausted",
                "invalid_input",
                "data_corruption",
                "incorrect_result",
                "cancelled",
            }
            if failure_type not in allowed_failure_types:
                failure_type = "worker_error"
            changed = self.database.fail_job(node_id, job_id, error, failure_type)
            if (
                changed
                and failure_type == "resource_exhausted"
                and job.get("parent_job_id")
            ):
                self._split_resource_exhausted_chunk(job)
        if not changed:
            self._error(HTTPStatus.CONFLICT, "job is not running on this node")
            return
        if action == "complete" and job.get("parent_job_id"):
            self._finalize_chunked_gzip(job["parent_job_id"])
        self._json(HTTPStatus.OK, {"ok": True})

    def _finalize_chunked_gzip(self, parent_job_id: str) -> None:
        """Combine verified GZIP members after the final chunk completes."""
        if not self.database.begin_parent_assembly(parent_job_id):
            return
        try:
            parent = self.database.get_job(parent_job_id)
            children = self.database.chunk_jobs(parent_job_id)
            merged = bytearray()
            duration_ms = 0.0
            workers = []
            accepted_children = []
            for chunk_index in range(parent["chunk_count"]):
                replicas = [
                    child
                    for child in children
                    if child["chunk_index"] == chunk_index
                    and child["status"] == "completed"
                ]
                votes: Dict[str, list] = {}
                for replica in replicas:
                    fingerprint = (replica.get("result") or {}).get("output_sha256")
                    if isinstance(fingerprint, str):
                        votes.setdefault(fingerprint, []).append(replica)
                if not votes:
                    raise ValueError("chunk %d has no verified result" % chunk_index)
                winning_replicas = max(votes.values(), key=len)
                accepted_children.append(winning_replicas[0])
                for voter in winning_replicas:
                    if voter.get("claimed_by") and voter["claimed_by"] not in workers:
                        workers.append(voter["claimed_by"])

            for child in accepted_children:
                child_result = child["result"]
                merged.extend(
                    self.database.read_artifact(child_result["result_artifact_id"])
                )
                duration_ms += float(child_result.get("duration_ms", 0.0))

            input_data = self.database.read_artifact(parent["input"]["artifact_id"])
            output_data = bytes(merged)
            result = {
                "algorithm": "gzip",
                "chunked": True,
                "chunk_count": parent["chunk_count"],
                "replication_factor": parent["replication_factor"],
                "consensus": "majority" if parent["replication_factor"] > 1 else "verified-first",
                "input_bytes": len(input_data),
                "output_bytes": len(output_data),
                "input_sha256": hashlib.sha256(input_data).hexdigest(),
                "output_sha256": hashlib.sha256(output_data).hexdigest(),
                "duration_ms": round(duration_ms, 3),
                "completed_by": workers,
            }
            if not verify_gzip_result(input_data, output_data, result):
                raise ValueError("combined GZIP result failed verification")
            artifact = self.database.save_artifact(
                output_data,
                parent["input"]["filename"] + ".gz",
                "application/gzip",
                kind="result",
            )
            result["result_artifact_id"] = artifact["id"]
            result["result_filename"] = artifact["filename"]
            if not self.database.complete_parent(parent_job_id, result):
                raise RuntimeError("parent job was not awaiting assembly")
        except Exception as exc:
            self.database.fail_parent(
                parent_job_id, "assembly failed: %s: %s" % (type(exc).__name__, exc)
            )

    def _split_resource_exhausted_chunk(self, job: Dict[str, Any]) -> bool:
        """Replace one oversized failed chunk with two independently schedulable halves."""
        if job["input"]["size"] < MIN_ADAPTIVE_CHUNK_BYTES * 2:
            return False
        try:
            data = self.database.read_artifact(job["input"]["artifact_id"])
            midpoint = len(data) // 2
            pieces = [data[:midpoint], data[midpoint:]]
            artifacts = []
            for index, piece in enumerate(pieces, start=1):
                artifacts.append(
                    self.database.save_artifact(
                        piece,
                        "%s.retry-part-%d" % (job["input"]["filename"][:230], index),
                        "application/octet-stream",
                        kind="chunk-input",
                    )
                )
            replaced = self.database.replace_chunk_with_smaller_jobs(
                job["parent_job_id"], job["chunk_index"], artifacts
            )
            if replaced:
                parent = self.database.get_job(job["parent_job_id"])
                current_artifacts = self.database.canonical_chunk_artifacts(
                    job["parent_job_id"]
                )
                parent_input = dict(parent["input"])
                self._set_parity_metadata(parent_input, current_artifacts)
                self.database.update_parent_input(job["parent_job_id"], parent_input)
            return replaced
        except (KeyError, OSError, ValueError):
            return False

    def _set_parity_metadata(
        self, job_input: Dict[str, Any], chunk_artifacts: list
    ) -> None:
        """Store one XOR parity block capable of rebuilding any one input chunk."""
        job_input.pop("parity_artifact_id", None)
        job_input.pop("parity_chunk_sizes", None)
        if len(chunk_artifacts) < 2:
            return
        chunks = [self.database.read_artifact(artifact["id"]) for artifact in chunk_artifacts]
        width = max(len(chunk) for chunk in chunks)
        parity = bytearray(width)
        for chunk in chunks:
            for offset, value in enumerate(chunk):
                parity[offset] ^= value
        parity_artifact = self.database.save_artifact(
            bytes(parity),
            "dain-parity-%s.bin" % hashlib.sha256(bytes(parity)).hexdigest()[:12],
            "application/octet-stream",
            kind="parity",
        )
        job_input["parity_artifact_id"] = parity_artifact["id"]
        job_input["parity_chunk_sizes"] = [len(chunk) for chunk in chunks]

    def _read_json(self) -> Dict[str, Any]:
        length = self._content_length(MAX_REQUEST_BYTES)
        raw = self.rfile.read(length)
        try:
            body = json.loads(raw.decode("utf-8") or "{}")
        except (UnicodeDecodeError, json.JSONDecodeError):
            raise ValueError("request body must be valid JSON")
        if not isinstance(body, dict):
            raise ValueError("request body must be a JSON object")
        return body

    def _content_length(self, maximum: int) -> int:
        raw_length = self.headers.get("Content-Length", "0")
        try:
            length = int(raw_length)
        except ValueError:
            raise ValueError("invalid Content-Length")
        if length < 0 or length > maximum:
            raise ValueError("request body is too large (maximum %d bytes)" % maximum)
        return length

    def _bearer(self) -> str:
        value = self.headers.get("Authorization", "")
        return value[7:] if value.startswith("Bearer ") else ""

    def _require_admin(self) -> Optional[int]:
        admin_id = self.database.admin_for_token(self._bearer())
        if admin_id is None:
            self._error(HTTPStatus.UNAUTHORIZED, "admin authentication required")
        return admin_id

    def _require_node(self) -> Optional[str]:
        node_id = self.database.node_for_token(self._bearer())
        if node_id is None:
            self._error(HTTPStatus.UNAUTHORIZED, "node authentication required")
        return node_id

    def _serve_dashboard(self) -> None:
        path = Path(__file__).with_name("dashboard.html")
        data = path.read_bytes()
        self.send_response(HTTPStatus.OK)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(data)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Content-Security-Policy", "default-src 'self'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; connect-src 'self'")
        self.end_headers()
        self.wfile.write(data)

    def _serve_result_file(self, job_id: str) -> None:
        try:
            job = self.database.get_job(job_id)
        except KeyError:
            self._error(HTTPStatus.NOT_FOUND, "job not found")
            return
        artifact_id = (job.get("result") or {}).get("result_artifact_id")
        if job["status"] != "completed" or not artifact_id:
            self._error(HTTPStatus.CONFLICT, "result file is not available")
            return
        self._serve_artifact(artifact_id, attachment=True)

    def _serve_artifact(self, artifact_id: str, attachment: bool) -> None:
        try:
            artifact = self.database.get_artifact(artifact_id)
            data = self.database.read_artifact(artifact_id)
        except (KeyError, OSError, ValueError):
            self._error(HTTPStatus.NOT_FOUND, "file not found")
            return
        self.send_response(HTTPStatus.OK)
        self.send_header("Content-Type", artifact["content_type"])
        self.send_header("Content-Length", str(len(data)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        if attachment:
            safe_name = artifact["filename"].replace('"', "_")
            self.send_header(
                "Content-Disposition",
                "attachment; filename=\"%s\"; filename*=UTF-8''%s" % (safe_name, quote(artifact["filename"])),
            )
        self.end_headers()
        self.wfile.write(data)

    def _json(self, status: HTTPStatus, body: Dict[str, Any]) -> None:
        data = json.dumps(body).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.end_headers()
        self.wfile.write(data)

    def _error(self, status: HTTPStatus, message: str) -> None:
        self._json(status, {"error": message})


def serve(database: Database, join_token: str, host: str, port: int) -> None:
    server = DainHTTPServer((host, port), database, join_token)
    print("DAIN coordinator listening at http://%s:%d" % (host, server.server_port))
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\nStopping coordinator")
    finally:
        server.server_close()
