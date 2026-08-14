import hashlib
import gzip
import hmac
import csv
import io
import json
import math
import time
from typing import Any, Dict


MAX_TEXT_BYTES = 100_000
ALLOWED_TASKS = {"sha256", "file_sha256", "gzip_compress", "csv_summary"}
MAX_CSV_ROWS = 100_000
MAX_CSV_COLUMNS = 100


class InvalidTask(ValueError):
    pass


def validate_job(task_type: Any, job_input: Any) -> Dict[str, Any]:
    if task_type not in ALLOWED_TASKS:
        raise InvalidTask(
            "task_type must be one of: sha256, file_sha256, gzip_compress, csv_summary"
        )
    if not isinstance(job_input, dict):
        raise InvalidTask("input must be an object")
    if task_type in {"file_sha256", "gzip_compress", "csv_summary"}:
        artifact_id = job_input.get("artifact_id")
        if (
            not isinstance(artifact_id, str)
            or len(artifact_id) != 24
            or any(character not in "0123456789abcdef" for character in artifact_id)
        ):
            raise InvalidTask("input.artifact_id must be a valid artifact identifier")
        filename = job_input.get("filename")
        size = job_input.get("size")
        if not isinstance(filename, str) or not filename or len(filename) > 255:
            raise InvalidTask("input.filename must be 1-255 characters")
        if not isinstance(size, int) or size < 0:
            raise InvalidTask("input.size must be a non-negative integer")
        return {"artifact_id": artifact_id, "filename": filename, "size": size}
    text = job_input.get("text")
    if not isinstance(text, str):
        raise InvalidTask("input.text must be a string")
    size = len(text.encode("utf-8"))
    if size > MAX_TEXT_BYTES:
        raise InvalidTask("input.text is too large (maximum 100,000 UTF-8 bytes)")
    return {"text": text}


def execute(task_type: str, job_input: Dict[str, Any]) -> Dict[str, Any]:
    clean_input = validate_job(task_type, job_input)
    started = time.monotonic()
    data = clean_input["text"].encode("utf-8")
    digest = hashlib.sha256(data).hexdigest()
    return {
        "algorithm": "sha256",
        "digest": digest,
        "input_bytes": len(data),
        "duration_ms": round((time.monotonic() - started) * 1000, 3),
    }


def execute_file(data: bytes) -> Dict[str, Any]:
    started = time.monotonic()
    digest = hashlib.sha256(data).hexdigest()
    return {
        "algorithm": "sha256",
        "digest": digest,
        "input_bytes": len(data),
        "duration_ms": round((time.monotonic() - started) * 1000, 3),
    }


def execute_gzip(data: bytes) -> tuple:
    started = time.monotonic()
    output = gzip.compress(data, compresslevel=6, mtime=0)
    return output, {
        "algorithm": "gzip",
        "input_bytes": len(data),
        "output_bytes": len(output),
        "input_sha256": hashlib.sha256(data).hexdigest(),
        "output_sha256": hashlib.sha256(output).hexdigest(),
        "duration_ms": round((time.monotonic() - started) * 1000, 3),
    }


def execute_csv_summary(data: bytes) -> tuple:
    """Compute deterministic descriptive statistics for an uploaded CSV file."""
    started = time.monotonic()
    try:
        text = data.decode("utf-8-sig")
    except UnicodeDecodeError as exc:
        raise InvalidTask("CSV must be UTF-8 encoded") from exc
    reader = csv.DictReader(io.StringIO(text, newline=""))
    if not reader.fieldnames or any(not name for name in reader.fieldnames):
        raise InvalidTask("CSV must have a non-empty header row")
    if len(reader.fieldnames) > MAX_CSV_COLUMNS:
        raise InvalidTask("CSV has too many columns (maximum %d)" % MAX_CSV_COLUMNS)

    fields = list(reader.fieldnames)
    accumulators = {
        field: {"non_empty": 0, "numeric_count": 0, "sum": 0.0, "min": None, "max": None}
        for field in fields
    }
    row_count = 0
    for row in reader:
        row_count += 1
        if row_count > MAX_CSV_ROWS:
            raise InvalidTask("CSV has too many rows (maximum %d)" % MAX_CSV_ROWS)
        if None in row:
            raise InvalidTask("CSV row has more values than the header")
        for field in fields:
            raw = (row.get(field) or "").strip()
            if not raw:
                continue
            accumulator = accumulators[field]
            accumulator["non_empty"] += 1
            try:
                number = float(raw)
            except ValueError:
                continue
            if not math.isfinite(number):
                continue
            accumulator["numeric_count"] += 1
            accumulator["sum"] += number
            accumulator["min"] = number if accumulator["min"] is None else min(accumulator["min"], number)
            accumulator["max"] = number if accumulator["max"] is None else max(accumulator["max"], number)

    columns = {}
    for field in fields:
        accumulator = accumulators[field]
        numeric_count = accumulator["numeric_count"]
        column = {
            "non_empty": accumulator["non_empty"],
            "empty": row_count - accumulator["non_empty"],
            "numeric_count": numeric_count,
        }
        if numeric_count:
            column.update(
                {
                    "min": accumulator["min"],
                    "max": accumulator["max"],
                    "mean": accumulator["sum"] / numeric_count,
                    "sum": accumulator["sum"],
                }
            )
        columns[field] = column

    report = {
        "format": "dain.csv-summary.v1",
        "row_count": row_count,
        "column_count": len(fields),
        "columns": columns,
        "source_sha256": hashlib.sha256(data).hexdigest(),
    }
    output = (json.dumps(report, indent=2, sort_keys=True, allow_nan=False) + "\n").encode("utf-8")
    return output, {
        "algorithm": "csv_summary",
        "input_bytes": len(data),
        "output_bytes": len(output),
        "input_sha256": hashlib.sha256(data).hexdigest(),
        "output_sha256": hashlib.sha256(output).hexdigest(),
        "rows_analyzed": row_count,
        "columns_analyzed": len(fields),
        "duration_ms": round((time.monotonic() - started) * 1000, 3),
    }


def verify_result(task_type: str, job_input: Dict[str, Any], result: Any) -> bool:
    """Verify security-sensitive output without trusting the worker's metadata."""
    clean_input = validate_job(task_type, job_input)
    if not isinstance(result, dict) or task_type != "sha256":
        return False
    digest = result.get("digest")
    if not isinstance(digest, str):
        return False
    expected = hashlib.sha256(clean_input["text"].encode("utf-8")).hexdigest()
    return hmac.compare_digest(digest, expected)


def verify_file_result(data: bytes, result: Any) -> bool:
    if not isinstance(result, dict):
        return False
    digest = result.get("digest")
    if not isinstance(digest, str) or result.get("algorithm") != "sha256":
        return False
    expected = hashlib.sha256(data).hexdigest()
    return hmac.compare_digest(digest, expected)


def verify_gzip_result(input_data: bytes, output_data: bytes, result: Any) -> bool:
    if not isinstance(result, dict) or result.get("algorithm") != "gzip":
        return False
    try:
        restored = gzip.decompress(output_data)
    except (OSError, EOFError):
        return False
    if not hmac.compare_digest(restored, input_data):
        return False
    expected_input = hashlib.sha256(input_data).hexdigest()
    expected_output = hashlib.sha256(output_data).hexdigest()
    return (
        result.get("input_bytes") == len(input_data)
        and result.get("output_bytes") == len(output_data)
        and isinstance(result.get("input_sha256"), str)
        and isinstance(result.get("output_sha256"), str)
        and hmac.compare_digest(result["input_sha256"], expected_input)
        and hmac.compare_digest(result["output_sha256"], expected_output)
    )


def verify_csv_summary_result(input_data: bytes, output_data: bytes, result: Any) -> bool:
    if not isinstance(result, dict) or result.get("algorithm") != "csv_summary":
        return False
    try:
        expected_output, expected_result = execute_csv_summary(input_data)
    except InvalidTask:
        return False
    return (
        hmac.compare_digest(output_data, expected_output)
        and result.get("input_bytes") == expected_result["input_bytes"]
        and result.get("output_bytes") == expected_result["output_bytes"]
        and result.get("rows_analyzed") == expected_result["rows_analyzed"]
        and result.get("columns_analyzed") == expected_result["columns_analyzed"]
        and isinstance(result.get("input_sha256"), str)
        and isinstance(result.get("output_sha256"), str)
        and hmac.compare_digest(result["input_sha256"], expected_result["input_sha256"])
        and hmac.compare_digest(result["output_sha256"], expected_result["output_sha256"])
    )
