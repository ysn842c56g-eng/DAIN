# DAIN

DAIN turns a handful of ordinary computers into one small "datacenter": a coordinator hands out
work, and any number of worker machines pick it up, run it, and return verified results.

It is deliberately small — the Python standard library only, no dependencies, SQLite for state —
and deliberately narrow: workers can only execute an **allowlisted** set of task types, never
arbitrary code.

## How it works

```
  admin browser ──▶ coordinator ──▶ SQLite (jobs, nodes, artifacts)
                        ▲
                        │ poll / claim / heartbeat / report
              ┌─────────┼─────────┐
           worker    worker     worker        (your PCs, laptops, spare boxes)
```

- **Coordinator** (`dain coordinator`) — HTTP server that owns the job queue, node registry,
  file artifacts, and the admin dashboard at `/`.
- **Worker** (`dain worker`) — long-running agent that registers with a join token, reports its
  hardware capabilities, then claims and executes jobs in a loop.
- **Simulator** (`dain simulate`) — spins up clearly labeled virtual machines locally so you can
  watch the whole system behave without owning a fleet.

## Quick start

Requires Python 3.9+ and nothing else.

```bash
# terminal 1 — start the coordinator (prints the admin password and worker join token)
python3 -m dain coordinator

# terminal 2 — attach 3 simulated computers to it
python3 -m dain simulate --join-token <token printed above>
```

Open <http://127.0.0.1:8787>, sign in as `admin`, and you should see the nodes come online.
Submit a job and watch it get claimed and completed.

To attach a **real** machine instead, run this on that machine:

```bash
python3 -m dain worker --coordinator http://<coordinator-host>:8787 --join-token <token>
```

The join token is only needed the first time; the worker saves its own credential to
`.dain/worker.json` afterwards.

## Task types

Workers refuse anything not on this list.

| Task type | Input | What it does |
| --- | --- | --- |
| `sha256` | `{"text": "..."}` | Hashes a short text payload |
| `file_sha256` | `{"artifact_id": "..."}` | Hashes an uploaded file |
| `gzip_compress` | `{"artifact_id": "..."}` | Compresses an uploaded file |
| `csv_summary` | `{"artifact_id": "..."}` | Per-column stats for an uploaded `.csv` |

`examples/example-compute-job.csv` is a small regional sales file you can upload to try
`csv_summary`.

## Reliability behavior

The coordinator does not trust workers to succeed, so it defends the queue on several fronts:

- **Leases and retries** — a claimed job has a lease; if the worker dies the job returns to the
  queue, up to 3 attempts.
- **Speculative execution** — a job that runs unusually long gets a second worker racing it.
- **Replication and consensus** — submit with `"resilience": "high"` to run a job on multiple
  workers and accept the majority result.
- **Chunking** — large `gzip_compress` inputs are split into ~4 MB chunks, spread across the
  fleet, and reassembled by the coordinator.
- **Circuit breaker** — a node that fails 3 times is benched for 5 minutes.
- **Result verification** — the coordinator independently re-checks returned results before
  marking a job complete.

## Testing

```bash
python3 -m unittest discover -s tests -t .
```

25 tests, no dependencies. They cover the task allowlist and result verification, the full
admin-to-worker job flow over real HTTP, and the failure paths: retries preferring a different
node, straggler speculation, the circuit breaker, majority consensus on high-resilience jobs,
chunk splitting and reassembly, and rejection of arbitrary task types.

For load testing, generate the deterministic 24 MiB fixture (just under the 25 MiB upload cap) and
submit it as a `gzip_compress` job to exercise the chunking and reassembly path:

```bash
python3 scripts/generate_high_load_file.py   # writes high-load-24mb.bin to the repo root
```

The file is byte-identical on every run and is not checked into git.

## Security model

- Admin access uses PBKDF2-hashed passwords (310k iterations) and 12-hour bearer sessions.
- Workers authenticate with per-node tokens; only the initial registration uses the shared join
  token. Tokens are stored hashed.
- Task allowlisting means a compromised coordinator still cannot make workers run arbitrary code.
- Request and upload sizes are capped; the dashboard is served with a restrictive CSP.

Defaults bind to `127.0.0.1`. Before exposing a coordinator beyond your own machine, put it behind
TLS and set `DAIN_ADMIN_PASSWORD` / `DAIN_JOIN_TOKEN` explicitly.

## HTTP API

| Method | Path | Auth | Purpose |
| --- | --- | --- | --- |
| `GET` | `/api/health` | none | Liveness check |
| `POST` | `/api/login` | none | Exchange credentials for a session token |
| `GET` | `/api/nodes` | admin | List nodes and capabilities |
| `GET` | `/api/jobs` | admin | List jobs |
| `POST` | `/api/jobs` | admin | Submit a job |
| `POST` | `/api/files` | admin | Upload an artifact |
| `GET` | `/api/jobs/<id>/result-file` | admin | Download a result artifact |
| `POST` | `/api/nodes/register` | join token | Register a worker |
| `POST` | `/api/worker/claim` | node | Claim the next job |
| `POST` | `/api/worker/heartbeat` | node | Renew lease / liveness |

## Configuration

State lives under `.dain/` by default (`dain.db` plus an `artifacts/` directory).

| Variable | Purpose |
| --- | --- |
| `DAIN_ADMIN_PASSWORD` | Initial admin password; generated if unset |
| `DAIN_JOIN_TOKEN` | Worker registration secret; generated per run if unset |

Run `python3 -m dain <command> --help` for all flags.

## Status

Early MVP (v0.1.0). The scheduling, replication, and verification paths work end to end; expect
rough edges in operational tooling.
