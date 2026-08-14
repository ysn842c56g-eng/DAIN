import json
import hashlib
import os
import platform
import random
import socket
import subprocess
import time
from pathlib import Path
from typing import Any, Dict, Optional
from urllib.error import HTTPError, URLError
from urllib.request import Request, urlopen

from .tasks import InvalidTask, execute, execute_csv_summary, execute_file, execute_gzip


class APIError(RuntimeError):
    pass


class Worker:
    def __init__(
        self,
        coordinator: str,
        config_path: str,
        join_token: Optional[str] = None,
        name: Optional[str] = None,
        poll_seconds: float = 2.0,
        capability_override: Optional[Dict[str, Any]] = None,
        simulated_delay_seconds: float = 0.0,
        simulated_failure_rate: float = 0.0,
    ):
        self.coordinator = coordinator.rstrip("/")
        self.config_path = Path(config_path)
        self.join_token = join_token
        self.name = name or socket.gethostname()
        self.poll_seconds = poll_seconds
        self.node_id: Optional[str] = None
        self.node_token: Optional[str] = None
        self._capabilities: Optional[Dict[str, Any]] = None
        self.capability_override = capability_override
        self.simulated_delay_seconds = simulated_delay_seconds
        if not 0.0 <= simulated_failure_rate <= 1.0:
            raise ValueError("simulated failure rate must be between 0 and 1")
        self.simulated_failure_rate = simulated_failure_rate

    def load_or_register(self) -> None:
        if self.config_path.exists():
            config = json.loads(self.config_path.read_text(encoding="utf-8"))
            if config.get("coordinator") != self.coordinator:
                raise APIError("worker config belongs to a different coordinator")
            self.node_id = config["node_id"]
            self.node_token = config["token"]
            self.request(
                "/api/worker/heartbeat",
                {"capabilities": self.capabilities()},
                token=self.node_token,
            )
            return
        if not self.join_token:
            raise APIError("--join-token is required for first registration")
        response = self.request(
            "/api/nodes/register",
            {"name": self.name, "capabilities": self.capabilities()},
            extra_headers={"X-Join-Token": self.join_token},
        )
        self.node_id = response["node_id"]
        self.node_token = response["token"]
        self.config_path.parent.mkdir(parents=True, exist_ok=True)
        self.config_path.write_text(
            json.dumps(
                {"coordinator": self.coordinator, "node_id": self.node_id, "token": self.node_token},
                indent=2,
            ) + "\n",
            encoding="utf-8",
        )
        os.chmod(str(self.config_path), 0o600)
        print("Registered node %s and saved its credential to %s" % (self.node_id, self.config_path))

    def capabilities(self) -> Dict[str, Any]:
        if self._capabilities is not None:
            return self._capabilities
        if self.capability_override is not None:
            self._capabilities = dict(self.capability_override)
            return self._capabilities
        hardware = self.detect_hardware()
        self._capabilities = {
            "platform": platform.system(),
            "architecture": platform.machine(),
            "python": platform.python_version(),
            "cpu_count": os.cpu_count(),
            "allowed_tasks": ["sha256", "file_sha256", "gzip_compress", "csv_summary"],
            "sha256_mbps": self.benchmark_sha256(),
            **hardware,
        }
        return self._capabilities

    @staticmethod
    def detect_hardware() -> Dict[str, Any]:
        """Return non-sensitive hardware labels without serial numbers or device IDs."""
        if platform.system() == "Darwin":
            try:
                process = subprocess.run(
                    ["system_profiler", "SPHardwareDataType", "SPDisplaysDataType", "-json"],
                    stdout=subprocess.PIPE,
                    stderr=subprocess.DEVNULL,
                    check=True,
                    timeout=10,
                )
                profile = json.loads(process.stdout.decode("utf-8"))
                hardware = (profile.get("SPHardwareDataType") or [{}])[0]
                display = (profile.get("SPDisplaysDataType") or [{}])[0]
                gpu_cores = display.get("sppci_cores")
                return {
                    "machine_model": hardware.get("machine_name") or platform.node(),
                    "chip": hardware.get("chip_type") or platform.processor() or "Unknown",
                    "gpu": display.get("sppci_model") or display.get("_name") or "Unknown",
                    "gpu_cores": int(gpu_cores) if str(gpu_cores).isdigit() else None,
                    "memory": hardware.get("physical_memory") or "Unknown",
                }
            except (OSError, subprocess.SubprocessError, ValueError, TypeError, json.JSONDecodeError):
                pass
        return {
            "machine_model": platform.node() or "Unknown",
            "chip": platform.processor() or platform.machine() or "Unknown",
            "gpu": "Unknown",
            "gpu_cores": None,
            "memory": "Unknown",
        }

    @staticmethod
    def benchmark_sha256() -> float:
        """Measure a small, repeatable local throughput sample at worker startup."""
        block = b"DAIN-benchmark" * 262_144  # 3.5 MiB
        rounds = 16
        started = time.monotonic()
        for _ in range(rounds):
            hashlib.sha256(block).digest()
        elapsed = max(time.monotonic() - started, 0.000001)
        total_mib = (len(block) * rounds) / (1024 * 1024)
        return round(total_mib / elapsed, 1)

    def _should_simulate_failure(self) -> bool:
        return (
            self.simulated_failure_rate > 0.0
            and random.random() < self.simulated_failure_rate
        )

    def run_once(self) -> bool:
        if not self.node_token:
            raise APIError("worker is not registered")
        response = self.request("/api/worker/claim", {}, token=self.node_token)
        job = response.get("job")
        if not job:
            return False
        job_id = job["id"]
        print("Running %s job %s" % (job["task_type"], job_id))
        try:
            if self.simulated_delay_seconds:
                time.sleep(self.simulated_delay_seconds)
            if self._should_simulate_failure():
                raise RuntimeError(
                    "simulated random failure (%.1f%% probability)"
                    % (self.simulated_failure_rate * 100.0)
                )
            if job["task_type"] in {"file_sha256", "gzip_compress", "csv_summary"}:
                data = self.download(
                    "/api/worker/files/%s" % job["input"]["artifact_id"],
                    token=self.node_token,
                )
                if len(data) != job["input"]["size"]:
                    raise APIError("downloaded file size does not match the job")
                expected_sha256 = job["input"].get("sha256")
                if expected_sha256 and hashlib.sha256(data).hexdigest() != expected_sha256:
                    raise APIError("downloaded file checksum does not match the job")
                if job["task_type"] in {"gzip_compress", "csv_summary"}:
                    if job["task_type"] == "gzip_compress":
                        output, result = execute_gzip(data)
                        content_type = "application/gzip"
                    else:
                        output, result = execute_csv_summary(data)
                        content_type = "application/json"
                    artifact = self.upload(
                        "/api/worker/jobs/%s/result-file" % job_id,
                        output,
                        token=self.node_token,
                        content_type=content_type,
                    )["artifact"]
                    result["result_artifact_id"] = artifact["id"]
                    result["result_filename"] = artifact["filename"]
                else:
                    result = execute_file(data)
            else:
                result = execute(job["task_type"], job["input"])
            completion = self.request(
                "/api/worker/jobs/%s/complete" % job_id,
                {"result": result},
                token=self.node_token,
            )
            if not completion.get("ok"):
                print("Job %s result was rejected and requeued" % job_id)
                return True
            result_hash = result.get("digest") or result.get("output_sha256")
            print("Completed job %s: %s" % (job_id, result_hash))
        except Exception as exc:
            if isinstance(exc, InvalidTask):
                failure_type = "invalid_input"
            elif isinstance(exc, MemoryError):
                failure_type = "resource_exhausted"
            elif isinstance(exc, APIError) and "checksum" in str(exc):
                failure_type = "data_corruption"
            elif isinstance(exc, APIError) and "cannot reach" in str(exc):
                failure_type = "network_timeout"
            else:
                failure_type = "worker_error"
            self.request(
                "/api/worker/jobs/%s/fail" % job_id,
                {
                    "error": "%s: %s" % (type(exc).__name__, exc),
                    "failure_type": failure_type,
                },
                token=self.node_token,
            )
            print("Job %s failed: %s" % (job_id, exc))
        return True

    def run_forever(self) -> None:
        print("Worker %s is polling %s (Ctrl-C to stop)" % (self.node_id, self.coordinator))
        try:
            while True:
                did_work = self.run_once()
                if not did_work:
                    time.sleep(self.poll_seconds)
        except KeyboardInterrupt:
            print("\nStopping worker")

    def request(
        self,
        path: str,
        body: Dict[str, Any],
        token: Optional[str] = None,
        extra_headers: Optional[Dict[str, str]] = None,
    ) -> Dict[str, Any]:
        headers = {"Content-Type": "application/json"}
        if token:
            headers["Authorization"] = "Bearer " + token
        if extra_headers:
            headers.update(extra_headers)
        request = Request(
            self.coordinator + path,
            data=json.dumps(body).encode("utf-8"),
            headers=headers,
            method="POST",
        )
        try:
            with urlopen(request, timeout=15) as response:
                return json.loads(response.read().decode("utf-8"))
        except HTTPError as exc:
            try:
                detail = json.loads(exc.read().decode("utf-8")).get("error", str(exc))
            except Exception:
                detail = str(exc)
            raise APIError(detail)
        except URLError as exc:
            raise APIError("cannot reach coordinator: %s" % exc.reason)

    def download(self, path: str, token: str) -> bytes:
        request = Request(
            self.coordinator + path,
            headers={"Authorization": "Bearer " + token},
            method="GET",
        )
        try:
            with urlopen(request, timeout=60) as response:
                return response.read()
        except HTTPError as exc:
            try:
                detail = json.loads(exc.read().decode("utf-8")).get("error", str(exc))
            except Exception:
                detail = str(exc)
            raise APIError(detail)
        except URLError as exc:
            raise APIError("cannot reach coordinator: %s" % exc.reason)

    def upload(self, path: str, data: bytes, token: str, content_type: str) -> Dict[str, Any]:
        request = Request(
            self.coordinator + path,
            data=data,
            headers={
                "Authorization": "Bearer " + token,
                "Content-Type": content_type,
            },
            method="POST",
        )
        try:
            with urlopen(request, timeout=60) as response:
                return json.loads(response.read().decode("utf-8"))
        except HTTPError as exc:
            try:
                detail = json.loads(exc.read().decode("utf-8")).get("error", str(exc))
            except Exception:
                detail = str(exc)
            raise APIError(detail)
        except URLError as exc:
            raise APIError("cannot reach coordinator: %s" % exc.reason)
