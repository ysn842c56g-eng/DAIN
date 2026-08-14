import threading
import time
from pathlib import Path
from typing import Any, Dict, List, Optional

from .worker import APIError, Worker


PROFILES: List[Dict[str, Any]] = [
    {
        "label": "Gaming PC",
        "chip": "AMD Ryzen 7 7800X3D",
        "gpu": "NVIDIA GeForce RTX 4070",
        "gpu_cores": 5888,
        "cpu_count": 16,
        "memory": "32 GB",
        "sha256_mbps": 1850.0,
        "delay": 0.05,
        "failure_rate": 0.02,
    },
    {
        "label": "Office Laptop",
        "chip": "Intel Core i5-1235U",
        "gpu": "Intel Iris Xe",
        "gpu_cores": 80,
        "cpu_count": 12,
        "memory": "16 GB",
        "sha256_mbps": 720.0,
        "delay": 0.25,
        "failure_rate": 0.05,
    },
    {
        "label": "Old Desktop",
        "chip": "Intel Core i5-6500",
        "gpu": "Intel HD Graphics 530",
        "gpu_cores": 24,
        "cpu_count": 4,
        "memory": "8 GB",
        "sha256_mbps": 240.0,
        "delay": 0.75,
        "failure_rate": 0.10,
    },
]


def simulated_capabilities(profile: Dict[str, Any], index: int) -> Dict[str, Any]:
    return {
        "platform": "Simulated",
        "architecture": "simulated-%d" % index,
        "python": "simulation",
        "cpu_count": profile["cpu_count"],
        "allowed_tasks": ["sha256", "file_sha256", "gzip_compress", "csv_summary"],
        "sha256_mbps": profile["sha256_mbps"],
        "machine_model": profile["label"],
        "chip": profile["chip"],
        "gpu": profile["gpu"],
        "gpu_cores": profile["gpu_cores"],
        "memory": profile["memory"],
        "simulated": True,
        "simulation_profile": profile["label"],
        "simulated_failure_rate": profile["failure_rate"],
    }


def run_simulators(
    coordinator: str,
    join_token: Optional[str],
    count: int,
    config_dir: str,
    poll_seconds: float,
    failure_rate: Optional[float] = None,
) -> None:
    if count < 1 or count > 20:
        raise ValueError("simulator count must be between 1 and 20")
    if failure_rate is not None and not 0.0 <= failure_rate <= 1.0:
        raise ValueError("failure rate must be between 0 and 1")
    workers = []
    for offset in range(count):
        index = offset + 1
        profile = PROFILES[offset % len(PROFILES)]
        worker_failure_rate = profile["failure_rate"] if failure_rate is None else failure_rate
        capabilities = simulated_capabilities(profile, index)
        capabilities["simulated_failure_rate"] = worker_failure_rate
        worker = Worker(
            coordinator=coordinator,
            config_path=str(Path(config_dir) / ("sim-%02d.json" % index)),
            join_token=join_token,
            name="SIM-%02d %s" % (index, profile["label"]),
            poll_seconds=poll_seconds,
            capability_override=capabilities,
            simulated_delay_seconds=profile["delay"],
            simulated_failure_rate=worker_failure_rate,
        )
        worker.load_or_register()
        workers.append(worker)

    stop = threading.Event()

    def loop(worker: Worker) -> None:
        while not stop.is_set():
            try:
                did_work = worker.run_once()
            except APIError as exc:
                print("Simulator %s error: %s" % (worker.name, exc))
                stop.wait(max(poll_seconds, 1.0))
                continue
            if not did_work:
                stop.wait(poll_seconds)

    threads = [threading.Thread(target=loop, args=(worker,), daemon=True) for worker in workers]
    for thread in threads:
        thread.start()
    print("Running %d simulated computers (Ctrl-C to stop)" % count)
    try:
        while any(thread.is_alive() for thread in threads):
            time.sleep(0.25)
    except KeyboardInterrupt:
        print("\nStopping simulated computers")
    finally:
        stop.set()
        for thread in threads:
            thread.join(timeout=max(poll_seconds + 1.0, 2.0))
