import hashlib
import gzip
import json
import tempfile
import threading
import unittest
from unittest.mock import patch
from pathlib import Path
from urllib.error import HTTPError
from urllib.request import Request, urlopen

from dain.db import Database
from dain.server import DainHTTPServer
from dain.simulator import PROFILES, simulated_capabilities
from dain.tasks import (
    InvalidTask,
    execute,
    execute_csv_summary,
    execute_file,
    execute_gzip,
    validate_job,
    verify_gzip_result,
    verify_csv_summary_result,
    verify_result,
)
from dain.worker import Worker


class TaskTests(unittest.TestCase):
    def test_sha256(self):
        result = execute("sha256", {"text": "hello"})
        self.assertEqual(result["digest"], hashlib.sha256(b"hello").hexdigest())
        self.assertEqual(result["input_bytes"], 5)

    def test_rejects_arbitrary_task(self):
        with self.assertRaises(InvalidTask):
            validate_job("shell", {"command": "whoami"})

    def test_verifies_worker_result(self):
        good = execute("sha256", {"text": "hello"})
        self.assertTrue(verify_result("sha256", {"text": "hello"}, good))
        self.assertFalse(verify_result("sha256", {"text": "hello"}, {"digest": "0" * 64}))

    def test_gzip_round_trip_and_verification(self):
        original = b"DAIN actual workload\n" * 100
        output, result = execute_gzip(original)
        self.assertEqual(gzip.decompress(output), original)
        self.assertTrue(verify_gzip_result(original, output, result))
        self.assertFalse(verify_gzip_result(original + b"changed", output, result))

    def test_csv_summary_computation_and_verification(self):
        source = b"name,units,revenue\nA,2,10.5\nB,4,20.5\nC,,30\n"
        output, result = execute_csv_summary(source)
        report = json.loads(output)
        self.assertEqual(report["row_count"], 3)
        self.assertEqual(report["columns"]["units"]["mean"], 3.0)
        self.assertEqual(report["columns"]["units"]["empty"], 1)
        self.assertEqual(report["columns"]["revenue"]["sum"], 61.0)
        self.assertTrue(verify_csv_summary_result(source, output, result))
        self.assertFalse(verify_csv_summary_result(source, output + b" ", result))


class WorkerHardwareTests(unittest.TestCase):
    @patch("dain.worker.platform.system", return_value="Darwin")
    @patch("dain.worker.subprocess.run")
    def test_macos_hardware_profile_excludes_identifiers(self, run, _system):
        run.return_value.stdout = json.dumps(
            {
                "SPHardwareDataType": [
                    {
                        "machine_name": "MacBook Air",
                        "chip_type": "Apple M4",
                        "physical_memory": "16 GB",
                        "serial_number": "must-not-leak",
                        "platform_UUID": "must-not-leak-either",
                    }
                ],
                "SPDisplaysDataType": [{"sppci_model": "Apple M4", "sppci_cores": "8"}],
            }
        ).encode("utf-8")
        hardware = Worker.detect_hardware()
        self.assertEqual(hardware["chip"], "Apple M4")
        self.assertEqual(hardware["gpu"], "Apple M4")
        self.assertEqual(hardware["gpu_cores"], 8)
        self.assertEqual(hardware["memory"], "16 GB")
        self.assertNotIn("serial_number", hardware)
        self.assertNotIn("platform_UUID", hardware)

    def test_simulated_profile_is_unambiguously_labeled(self):
        capabilities = simulated_capabilities(PROFILES[0], 1)
        self.assertTrue(capabilities["simulated"])
        self.assertEqual(capabilities["platform"], "Simulated")
        self.assertEqual(capabilities["machine_model"], "Gaming PC")
        self.assertIn("csv_summary", capabilities["allowed_tasks"])
        self.assertEqual(capabilities["simulated_failure_rate"], 0.02)

    @patch("dain.worker.random.random", side_effect=[0.04, 0.06])
    def test_simulated_failures_are_random_per_job(self, random_value):
        worker = Worker(
            "http://127.0.0.1:8787",
            "unused.json",
            simulated_failure_rate=0.05,
        )
        self.assertTrue(worker._should_simulate_failure())
        self.assertFalse(worker._should_simulate_failure())
        self.assertEqual(random_value.call_count, 2)


class APITests(unittest.TestCase):
    def setUp(self):
        self.tempdir = tempfile.TemporaryDirectory()
        self.database = Database(str(Path(self.tempdir.name) / "test.db"))
        self.database.initialize("admin", "correct horse battery staple")
        self.server = DainHTTPServer(("127.0.0.1", 0), self.database, "join-secret")
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()
        self.base = "http://127.0.0.1:%d" % self.server.server_port

    def tearDown(self):
        self.server.shutdown()
        self.server.server_close()
        self.thread.join(timeout=2)
        self.tempdir.cleanup()

    def post(self, path, body, headers=None, expected=200):
        request = Request(
            self.base + path,
            data=json.dumps(body).encode("utf-8"),
            headers={"Content-Type": "application/json", **(headers or {})},
            method="POST",
        )
        try:
            with urlopen(request) as response:
                self.assertEqual(response.status, expected)
                return json.loads(response.read())
        except HTTPError as exc:
            self.assertEqual(exc.code, expected)
            return json.loads(exc.read())

    def delete(self, path, headers=None, expected=200):
        request = Request(self.base + path, headers=headers or {}, method="DELETE")
        try:
            with urlopen(request) as response:
                self.assertEqual(response.status, expected)
                return json.loads(response.read())
        except HTTPError as exc:
            self.assertEqual(exc.code, expected)
            return json.loads(exc.read())

    def raw_request(self, path, data=None, headers=None, method="GET", expected=200):
        request = Request(self.base + path, data=data, headers=headers or {}, method=method)
        try:
            with urlopen(request) as response:
                self.assertEqual(response.status, expected)
                return response.read(), dict(response.headers)
        except HTTPError as exc:
            self.assertEqual(exc.code, expected)
            return exc.read(), dict(exc.headers)

    def test_admin_to_worker_job_flow(self):
        login = self.post(
            "/api/login", {"username": "admin", "password": "correct horse battery staple"}
        )
        admin_headers = {"Authorization": "Bearer " + login["token"]}
        created = self.post(
            "/api/jobs",
            {"task_type": "sha256", "input": {"text": "distributed"}},
            admin_headers,
            expected=201,
        )["job"]

        registered = self.post(
            "/api/nodes/register",
            {"name": "test-node", "capabilities": {"allowed_tasks": ["sha256"], "sha256_mbps": 500}},
            {"X-Join-Token": "join-secret"},
            expected=201,
        )
        node_headers = {"Authorization": "Bearer " + registered["token"]}
        claimed = self.post("/api/worker/claim", {}, node_headers)["job"]
        self.assertEqual(claimed["id"], created["id"])

        result = execute(claimed["task_type"], claimed["input"])
        self.post(
            "/api/worker/jobs/%s/complete" % claimed["id"],
            {"result": result},
            node_headers,
        )
        completed = self.database.get_job(created["id"])
        self.assertEqual(completed["status"], "completed")
        self.assertEqual(completed["result"]["digest"], hashlib.sha256(b"distributed").hexdigest())
        ranked_node = self.database.list_nodes()[0]
        self.assertEqual(ranked_node["rank"], 1)
        self.assertEqual(ranked_node["completed_tasks"], 1)
        self.assertEqual(ranked_node["compute_score"], 100.0)
        self.assertGreater(ranked_node["overall_score"], 80)

    def test_job_submission_requires_admin(self):
        body = self.post(
            "/api/jobs", {"task_type": "sha256", "input": {"text": "nope"}}, expected=401
        )
        self.assertIn("authentication", body["error"])

    def test_arbitrary_code_is_rejected(self):
        login = self.post(
            "/api/login", {"username": "admin", "password": "correct horse battery staple"}
        )
        body = self.post(
            "/api/jobs",
            {"task_type": "shell", "input": {"command": "whoami"}},
            {"Authorization": "Bearer " + login["token"]},
            expected=400,
        )
        self.assertIn("sha256", body["error"])

    def test_invalid_worker_result_is_rejected(self):
        login = self.post(
            "/api/login", {"username": "admin", "password": "correct horse battery staple"}
        )
        created = self.post(
            "/api/jobs",
            {"task_type": "sha256", "input": {"text": "verify me"}},
            {"Authorization": "Bearer " + login["token"]},
            expected=201,
        )["job"]
        registered = self.post(
            "/api/nodes/register",
            {"name": "bad-node"},
            {"X-Join-Token": "join-secret"},
            expected=201,
        )
        node_headers = {"Authorization": "Bearer " + registered["token"]}
        self.post("/api/worker/claim", {}, node_headers)
        body = self.post(
            "/api/worker/jobs/%s/complete" % created["id"],
            {"result": {"digest": "0" * 64}},
            node_headers,
            expected=200,
        )
        self.assertIn("verification", body["error"])
        self.assertFalse(body["ok"])
        self.assertEqual(self.database.get_job(created["id"])["status"], "queued")

    def test_retry_prefers_a_different_node(self):
        login = self.post(
            "/api/login", {"username": "admin", "password": "correct horse battery staple"}
        )
        admin_headers = {"Authorization": "Bearer " + login["token"]}
        created = self.post(
            "/api/jobs",
            {"task_type": "sha256", "input": {"text": "retry elsewhere"}},
            admin_headers,
            expected=201,
        )["job"]
        nodes = []
        for name in ("first-node", "second-node"):
            registered = self.post(
                "/api/nodes/register",
                {"name": name, "capabilities": {"allowed_tasks": ["sha256"]}},
                {"X-Join-Token": "join-secret"},
                expected=201,
            )
            nodes.append({"Authorization": "Bearer " + registered["token"]})
        first = self.post("/api/worker/claim", {}, nodes[0])["job"]
        self.assertEqual(first["id"], created["id"])
        self.post(
            "/api/worker/jobs/%s/fail" % created["id"],
            {"error": "simulated crash", "failure_type": "worker_crash"},
            nodes[0],
        )
        self.assertIsNone(self.post("/api/worker/claim", {}, nodes[0])["job"])
        retried = self.post("/api/worker/claim", {}, nodes[1])["job"]
        self.assertEqual(retried["id"], created["id"])
        self.assertEqual(retried["attempts"], 2)

    def test_circuit_breaker_pauses_repeatedly_failing_node(self):
        login = self.post(
            "/api/login", {"username": "admin", "password": "correct horse battery staple"}
        )
        admin_headers = {"Authorization": "Bearer " + login["token"]}
        registered = self.post(
            "/api/nodes/register",
            {"name": "unstable-node", "capabilities": {"allowed_tasks": ["sha256"]}},
            {"X-Join-Token": "join-secret"},
            expected=201,
        )
        node_headers = {"Authorization": "Bearer " + registered["token"]}
        created = self.post(
            "/api/jobs",
            {"task_type": "sha256", "input": {"text": "repeated failure"}},
            admin_headers,
            expected=201,
        )["job"]
        for _ in range(3):
            self.assertEqual(
                self.post("/api/worker/claim", {}, node_headers)["job"]["id"], created["id"]
            )
            self.post(
                "/api/worker/jobs/%s/fail" % created["id"],
                {"error": "crashed", "failure_type": "worker_crash"},
                node_headers,
            )
        ranked = self.database.list_nodes()[0]
        self.assertTrue(ranked["circuit_open"])
        self.assertEqual(ranked["consecutive_failures"], 3)
        self.assertIsNone(self.post("/api/worker/claim", {}, node_headers)["job"])

    def test_admin_can_delete_completed_job(self):
        login = self.post(
            "/api/login", {"username": "admin", "password": "correct horse battery staple"}
        )
        admin_headers = {"Authorization": "Bearer " + login["token"]}
        created = self.post(
            "/api/jobs",
            {"task_type": "sha256", "input": {"text": "temporary"}},
            admin_headers,
            expected=201,
        )["job"]
        self.assertEqual(self.delete("/api/jobs/" + created["id"], admin_headers), {"ok": True})
        with self.assertRaises(KeyError):
            self.database.get_job(created["id"])

    def test_delete_requires_admin_and_protects_running_job(self):
        login = self.post(
            "/api/login", {"username": "admin", "password": "correct horse battery staple"}
        )
        admin_headers = {"Authorization": "Bearer " + login["token"]}
        created = self.post(
            "/api/jobs",
            {"task_type": "sha256", "input": {"text": "active"}},
            admin_headers,
            expected=201,
        )["job"]
        self.assertEqual(
            self.delete("/api/jobs/" + created["id"], expected=401)["error"],
            "admin authentication required",
        )
        registered = self.post(
            "/api/nodes/register",
            {"name": "active-node"},
            {"X-Join-Token": "join-secret"},
            expected=201,
        )
        self.post(
            "/api/worker/claim",
            {},
            {"Authorization": "Bearer " + registered["token"]},
        )
        body = self.delete("/api/jobs/" + created["id"], admin_headers, expected=409)
        self.assertIn("running", body["error"])

    def test_file_upload_worker_processing_and_result_download(self):
        login = self.post(
            "/api/login", {"username": "admin", "password": "correct horse battery staple"}
        )
        admin_headers = {"Authorization": "Bearer " + login["token"]}
        file_data = b"real attached file\x00with binary bytes\xff"
        uploaded_data, _ = self.raw_request(
            "/api/files",
            data=file_data,
            headers={
                **admin_headers,
                "Content-Type": "application/octet-stream",
                "X-Filename": "sample.bin",
            },
            method="POST",
            expected=201,
        )
        artifact = json.loads(uploaded_data)["artifact"]
        self.assertEqual(artifact["filename"], "sample.bin")
        self.assertEqual(artifact["size"], len(file_data))

        created = self.post(
            "/api/jobs",
            {
                "task_type": "file_sha256",
                "input": {
                    "artifact_id": artifact["id"],
                    "filename": artifact["filename"],
                    "size": artifact["size"],
                },
            },
            admin_headers,
            expected=201,
        )["job"]
        registered = self.post(
            "/api/nodes/register",
            {"name": "file-node", "capabilities": {"allowed_tasks": ["file_sha256"]}},
            {"X-Join-Token": "join-secret"},
            expected=201,
        )
        node_headers = {"Authorization": "Bearer " + registered["token"]}
        claimed = self.post("/api/worker/claim", {}, node_headers)["job"]
        downloaded, _ = self.raw_request(
            "/api/worker/files/" + claimed["input"]["artifact_id"], headers=node_headers
        )
        self.assertEqual(downloaded, file_data)
        result = execute_file(downloaded)
        self.post(
            "/api/worker/jobs/%s/complete" % claimed["id"],
            {"result": result},
            node_headers,
        )

        completed = self.database.get_job(created["id"])
        self.assertEqual(completed["status"], "completed")
        self.assertIn("result_artifact_id", completed["result"])
        report_data, headers = self.raw_request(
            "/api/jobs/%s/result-file" % created["id"], headers=admin_headers
        )
        report = json.loads(report_data)
        self.assertEqual(report["input_filename"], "sample.bin")
        self.assertEqual(report["sha256"], hashlib.sha256(file_data).hexdigest())
        self.assertIn("attachment", headers["Content-Disposition"])

    def test_file_upload_requires_admin(self):
        data, _ = self.raw_request(
            "/api/files", data=b"secret", method="POST", expected=401
        )
        self.assertIn("authentication", json.loads(data)["error"])

    def test_binary_file_cannot_be_queued_as_csv(self):
        login = self.post(
            "/api/login", {"username": "admin", "password": "correct horse battery staple"}
        )
        admin_headers = {"Authorization": "Bearer " + login["token"]}
        uploaded_data, _ = self.raw_request(
            "/api/files",
            data=b"\x00\xff\x10binary",
            headers={
                **admin_headers,
                "Content-Type": "application/octet-stream",
                "X-Filename": "load.bin",
            },
            method="POST",
            expected=201,
        )
        artifact = json.loads(uploaded_data)["artifact"]
        body = self.post(
            "/api/jobs",
            {
                "task_type": "csv_summary",
                "input": {
                    "artifact_id": artifact["id"],
                    "filename": artifact["filename"],
                    "size": artifact["size"],
                },
            },
            admin_headers,
            expected=400,
        )
        self.assertIn("gzip_compress", body["error"])

    def test_gzip_job_returns_verified_compressed_file(self):
        login = self.post(
            "/api/login", {"username": "admin", "password": "correct horse battery staple"}
        )
        admin_headers = {"Authorization": "Bearer " + login["token"]}
        original = (b"A useful distributed compression job.\n" * 2000) + b"end"
        uploaded_data, _ = self.raw_request(
            "/api/files",
            data=original,
            headers={
                **admin_headers,
                "Content-Type": "text/plain",
                "X-Filename": "actual-job.txt",
            },
            method="POST",
            expected=201,
        )
        artifact = json.loads(uploaded_data)["artifact"]
        created = self.post(
            "/api/jobs",
            {
                "task_type": "gzip_compress",
                "input": {
                    "artifact_id": artifact["id"],
                    "filename": artifact["filename"],
                    "size": artifact["size"],
                },
            },
            admin_headers,
            expected=201,
        )["job"]
        registered = self.post(
            "/api/nodes/register",
            {"name": "gzip-node", "capabilities": {"allowed_tasks": ["gzip_compress"]}},
            {"X-Join-Token": "join-secret"},
            expected=201,
        )
        node_headers = {"Authorization": "Bearer " + registered["token"]}
        claimed = self.post("/api/worker/claim", {}, node_headers)["job"]
        output, result = execute_gzip(original)
        uploaded_result, _ = self.raw_request(
            "/api/worker/jobs/%s/result-file" % claimed["id"],
            data=output,
            headers={**node_headers, "Content-Type": "application/gzip"},
            method="POST",
            expected=201,
        )
        result_artifact = json.loads(uploaded_result)["artifact"]
        result["result_artifact_id"] = result_artifact["id"]
        result["result_filename"] = result_artifact["filename"]
        self.post(
            "/api/worker/jobs/%s/complete" % claimed["id"],
            {"result": result},
            node_headers,
        )
        completed = self.database.get_job(created["id"])
        self.assertEqual(completed["status"], "completed")
        self.assertEqual(completed["result"]["result_filename"], "actual-job.txt.gz")
        downloaded, headers = self.raw_request(
            "/api/jobs/%s/result-file" % created["id"], headers=admin_headers
        )
        self.assertEqual(gzip.decompress(downloaded), original)
        self.assertEqual(headers["Content-Type"], "application/gzip")

    def test_large_gzip_job_is_split_and_combined(self):
        login = self.post(
            "/api/login", {"username": "admin", "password": "correct horse battery staple"}
        )
        admin_headers = {"Authorization": "Bearer " + login["token"]}
        original = b"abcdefghijklmnopqrstuvwxyz0123456789"
        uploaded_data, _ = self.raw_request(
            "/api/files",
            data=original,
            headers={
                **admin_headers,
                "Content-Type": "application/octet-stream",
                "X-Filename": "large.bin",
            },
            method="POST",
            expected=201,
        )
        artifact = json.loads(uploaded_data)["artifact"]
        with patch("dain.server.GZIP_CHUNK_THRESHOLD_BYTES", 10), patch(
            "dain.server.GZIP_CHUNK_SIZE_BYTES", 8
        ):
            parent = self.post(
                "/api/jobs",
                {
                    "task_type": "gzip_compress",
                    "input": {
                        "artifact_id": artifact["id"],
                        "filename": artifact["filename"],
                        "size": artifact["size"],
                    },
                },
                admin_headers,
                expected=201,
            )["job"]
        self.assertEqual(parent["status"], "waiting")
        self.assertEqual(parent["chunk_progress"]["total"], 5)
        self.assertTrue(parent["chunk_progress"]["parity_protected"])
        first_child = self.database.chunk_jobs(parent["id"])[0]
        first_artifact = self.database.get_artifact(first_child["input"]["artifact_id"])
        Path(first_artifact["storage_path"]).unlink()
        self.assertEqual(
            self.database.read_artifact(first_artifact["id"]), original[:8]
        )

        registered = self.post(
            "/api/nodes/register",
            {"name": "chunk-node", "capabilities": {"allowed_tasks": ["gzip_compress"]}},
            {"X-Join-Token": "join-secret"},
            expected=201,
        )
        node_headers = {"Authorization": "Bearer " + registered["token"]}
        for _ in range(5):
            child = self.post("/api/worker/claim", {}, node_headers)["job"]
            self.assertEqual(child["parent_job_id"], parent["id"])
            chunk, _ = self.raw_request(
                "/api/worker/files/" + child["input"]["artifact_id"], headers=node_headers
            )
            output, result = execute_gzip(chunk)
            uploaded_result, _ = self.raw_request(
                "/api/worker/jobs/%s/result-file" % child["id"],
                data=output,
                headers={**node_headers, "Content-Type": "application/gzip"},
                method="POST",
                expected=201,
            )
            result_artifact = json.loads(uploaded_result)["artifact"]
            result["result_artifact_id"] = result_artifact["id"]
            result["result_filename"] = result_artifact["filename"]
            self.post(
                "/api/worker/jobs/%s/complete" % child["id"],
                {"result": result},
                node_headers,
            )

        completed = self.database.get_job(parent["id"])
        self.assertEqual(completed["status"], "completed")
        self.assertTrue(completed["result"]["chunked"])
        self.assertEqual(completed["result"]["chunk_count"], 5)
        downloaded, _ = self.raw_request(
            "/api/jobs/%s/result-file" % parent["id"], headers=admin_headers
        )
        self.assertEqual(gzip.decompress(downloaded), original)

    def test_high_resilience_gzip_uses_majority(self):
        login = self.post(
            "/api/login", {"username": "admin", "password": "correct horse battery staple"}
        )
        admin_headers = {"Authorization": "Bearer " + login["token"]}
        original = b"important deterministic input" * 20
        uploaded_data, _ = self.raw_request(
            "/api/files",
            data=original,
            headers={
                **admin_headers,
                "Content-Type": "application/octet-stream",
                "X-Filename": "important.bin",
            },
            method="POST",
            expected=201,
        )
        artifact = json.loads(uploaded_data)["artifact"]
        parent = self.post(
            "/api/jobs",
            {
                "task_type": "gzip_compress",
                "resilience": "high",
                "input": {
                    "artifact_id": artifact["id"],
                    "filename": artifact["filename"],
                    "size": artifact["size"],
                },
            },
            admin_headers,
            expected=201,
        )["job"]
        self.assertEqual(parent["replication_factor"], 3)
        node_headers = []
        for index in range(2):
            registered = self.post(
                "/api/nodes/register",
                {
                    "name": "majority-node-%d" % index,
                    "capabilities": {"allowed_tasks": ["gzip_compress"]},
                },
                {"X-Join-Token": "join-secret"},
                expected=201,
            )
            node_headers.append({"Authorization": "Bearer " + registered["token"]})
        for headers in node_headers:
            child = self.post("/api/worker/claim", {}, headers)["job"]
            output, result = execute_gzip(original)
            uploaded_result, _ = self.raw_request(
                "/api/worker/jobs/%s/result-file" % child["id"],
                data=output,
                headers={**headers, "Content-Type": "application/gzip"},
                method="POST",
                expected=201,
            )
            result["result_artifact_id"] = json.loads(uploaded_result)["artifact"]["id"]
            self.post(
                "/api/worker/jobs/%s/complete" % child["id"],
                {"result": result},
                headers,
            )
        completed = self.database.get_job(parent["id"])
        self.assertEqual(completed["status"], "completed")
        self.assertEqual(completed["result"]["consensus"], "majority")
        self.assertEqual(len(completed["result"]["completed_by"]), 2)
        self.assertEqual(completed["chunk_progress"]["completed"], 1)

    def test_resource_exhaustion_splits_failed_chunk_into_smaller_jobs(self):
        login = self.post(
            "/api/login", {"username": "admin", "password": "correct horse battery staple"}
        )
        admin_headers = {"Authorization": "Bearer " + login["token"]}
        source = b"0123456789abcdefghijklmnopqrstuvwxyz"
        uploaded_data, _ = self.raw_request(
            "/api/files",
            data=source,
            headers={
                **admin_headers,
                "Content-Type": "application/octet-stream",
                "X-Filename": "memory-heavy.bin",
            },
            method="POST",
            expected=201,
        )
        artifact = json.loads(uploaded_data)["artifact"]
        with patch("dain.server.GZIP_CHUNK_THRESHOLD_BYTES", 10), patch(
            "dain.server.GZIP_CHUNK_SIZE_BYTES", 16
        ):
            parent = self.post(
                "/api/jobs",
                {
                    "task_type": "gzip_compress",
                    "input": {
                        "artifact_id": artifact["id"],
                        "filename": artifact["filename"],
                        "size": artifact["size"],
                    },
                },
                admin_headers,
                expected=201,
            )["job"]
        registered = self.post(
            "/api/nodes/register",
            {"name": "small-memory-node", "capabilities": {"allowed_tasks": ["gzip_compress"]}},
            {"X-Join-Token": "join-secret"},
            expected=201,
        )
        node_headers = {"Authorization": "Bearer " + registered["token"]}
        child = self.post("/api/worker/claim", {}, node_headers)["job"]
        with patch("dain.server.MIN_ADAPTIVE_CHUNK_BYTES", 4):
            self.post(
                "/api/worker/jobs/%s/fail" % child["id"],
                {"error": "out of memory", "failure_type": "resource_exhausted"},
                node_headers,
            )
        updated = self.database.get_job(parent["id"])
        self.assertEqual(updated["chunk_count"], 4)
        self.assertTrue(updated["chunk_progress"]["parity_protected"])
        active_sizes = [
            item["input"]["size"]
            for item in self.database.chunk_jobs(parent["id"])
            if item["status"] != "superseded"
        ]
        self.assertEqual(active_sizes[:2], [8, 8])

    def test_straggler_gets_speculative_copy_on_another_node(self):
        login = self.post(
            "/api/login", {"username": "admin", "password": "correct horse battery staple"}
        )
        admin_headers = {"Authorization": "Bearer " + login["token"]}
        source = b"speculative execution input" * 3
        uploaded_data, _ = self.raw_request(
            "/api/files",
            data=source,
            headers={
                **admin_headers,
                "Content-Type": "application/octet-stream",
                "X-Filename": "straggler.bin",
            },
            method="POST",
            expected=201,
        )
        artifact = json.loads(uploaded_data)["artifact"]
        with patch("dain.server.GZIP_CHUNK_THRESHOLD_BYTES", 10), patch(
            "dain.server.GZIP_CHUNK_SIZE_BYTES", 32
        ):
            parent = self.post(
                "/api/jobs",
                {
                    "task_type": "gzip_compress",
                    "input": {
                        "artifact_id": artifact["id"],
                        "filename": artifact["filename"],
                        "size": artifact["size"],
                    },
                },
                admin_headers,
                expected=201,
            )["job"]
        headers = []
        for index in range(2):
            registered = self.post(
                "/api/nodes/register",
                {
                    "name": "spec-node-%d" % index,
                    "capabilities": {"allowed_tasks": ["gzip_compress"]},
                },
                {"X-Join-Token": "join-secret"},
                expected=201,
            )
            headers.append({"Authorization": "Bearer " + registered["token"]})
        original_claim = self.post("/api/worker/claim", {}, headers[0])["job"]
        with self.database.connect() as db:
            db.execute(
                "UPDATE jobs SET speculate_after_at = '2000-01-01T00:00:00+00:00' WHERE id = ?",
                (original_claim["id"],),
            )
        speculative = self.post("/api/worker/claim", {}, headers[1])["job"]
        self.assertTrue(speculative["is_speculative"])
        self.assertEqual(speculative["parent_job_id"], parent["id"])
        self.assertEqual(speculative["chunk_index"], original_claim["chunk_index"])
        self.assertGreater(speculative["lease_seconds"], 0)

    def test_csv_compute_job_returns_verified_summary_file(self):
        login = self.post(
            "/api/login", {"username": "admin", "password": "correct horse battery staple"}
        )
        admin_headers = {"Authorization": "Bearer " + login["token"]}
        source = b"team,units,revenue\nNorth,10,125.5\nSouth,20,250.5\nWest,30,375\n"
        uploaded_data, _ = self.raw_request(
            "/api/files",
            data=source,
            headers={
                **admin_headers,
                "Content-Type": "text/csv",
                "X-Filename": "sales.csv",
            },
            method="POST",
            expected=201,
        )
        artifact = json.loads(uploaded_data)["artifact"]
        created = self.post(
            "/api/jobs",
            {
                "task_type": "csv_summary",
                "input": {
                    "artifact_id": artifact["id"],
                    "filename": artifact["filename"],
                    "size": artifact["size"],
                },
            },
            admin_headers,
            expected=201,
        )["job"]
        registered = self.post(
            "/api/nodes/register",
            {"name": "csv-node", "capabilities": {"allowed_tasks": ["csv_summary"]}},
            {"X-Join-Token": "join-secret"},
            expected=201,
        )
        node_headers = {"Authorization": "Bearer " + registered["token"]}
        claimed = self.post("/api/worker/claim", {}, node_headers)["job"]
        output, result = execute_csv_summary(source)
        uploaded_result, _ = self.raw_request(
            "/api/worker/jobs/%s/result-file" % claimed["id"],
            data=output,
            headers={**node_headers, "Content-Type": "application/json"},
            method="POST",
            expected=201,
        )
        result_artifact = json.loads(uploaded_result)["artifact"]
        result["result_artifact_id"] = result_artifact["id"]
        result["result_filename"] = result_artifact["filename"]
        self.post(
            "/api/worker/jobs/%s/complete" % claimed["id"],
            {"result": result},
            node_headers,
        )
        completed = self.database.get_job(created["id"])
        self.assertEqual(completed["status"], "completed")
        self.assertEqual(completed["result"]["rows_analyzed"], 3)
        downloaded, headers = self.raw_request(
            "/api/jobs/%s/result-file" % created["id"], headers=admin_headers
        )
        report = json.loads(downloaded)
        self.assertEqual(report["columns"]["revenue"]["mean"], 250.33333333333334)
        self.assertEqual(headers["Content-Type"], "application/json")


if __name__ == "__main__":
    unittest.main()
