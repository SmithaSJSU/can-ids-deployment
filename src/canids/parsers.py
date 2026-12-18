"""Strict parsers for CAN log files.

Design rules:
- Every malformed row raises ``ParseError`` (a ``ValueError``); nothing else escapes.
- No eval, no pickle, no shell: rows are parsed field by field.
- Row and field sizes are capped so a hostile file cannot exhaust memory.

Column layouts are set per dataset in ``SCHEMAS``.
TODO(verify on download): confirm each layout against the real files.
"""

from __future__ import annotations

import csv
import io
from collections.abc import Iterable, Iterator
from dataclasses import dataclass
from pathlib import Path

from canids.frames import CANFrame, FrameError

MAX_LINE_CHARS = 512
MAX_FIELD_CHARS = 64


class ParseError(ValueError):
    """Raised for any row that cannot be turned into a valid CANFrame."""


@dataclass(frozen=True)
class Schema:
    """Column names for one dataset's CSV layout."""
    timestamp: str
    can_id: str
    data: str
    label: str | None = None


SCHEMAS: dict[str, Schema] = {
    # can-train-and-test, Lampe & Meng 2024 (layout to verify on download)
    "can_train_and_test": Schema(
        timestamp="timestamp", can_id="arbitration_id", data="data_field", label="attack"
    ),
}


def parse_hex_id(text: str) -> int:
    text = text.strip()
    if not text or len(text) > MAX_FIELD_CHARS:
        raise ParseError("empty or oversized CAN ID field")
    if text.lower().startswith("0x"):
        text = text[2:]
    if not text or any(c not in "0123456789abcdefABCDEF" for c in text):
        raise ParseError(f"CAN ID is not hex: {text[:16]!r}")
    return int(text, 16)


def parse_hex_payload(text: str) -> bytes:
    text = text.strip().replace(" ", "")
    if len(text) > MAX_FIELD_CHARS:
        raise ParseError("oversized payload field")
    if len(text) % 2 != 0:
        raise ParseError("payload has an odd number of hex digits")
    try:
        return bytes.fromhex(text)
    except ValueError as exc:
        raise ParseError(f"payload is not hex: {text[:16]!r}") from exc


def parse_timestamp(text: str) -> float:
    text = text.strip()
    if not text or len(text) > MAX_FIELD_CHARS:
        raise ParseError("empty or oversized timestamp field")
    try:
        return float(text)
    except ValueError as exc:
        raise ParseError(f"timestamp is not a number: {text[:16]!r}") from exc


def parse_label(text: str) -> int:
    text = text.strip().lower()
    if text in ("0", "0.0", "false", "r", "benign", "normal"):
        return 0
    if text in ("1", "1.0", "true", "t", "attack"):
        return 1
    raise ParseError(f"unrecognised label: {text[:16]!r}")


def row_to_frame(row: dict[str, str], schema: Schema) -> CANFrame:
    try:
        label = parse_label(row[schema.label]) if schema.label else None
        return CANFrame(
            timestamp=parse_timestamp(row[schema.timestamp]),
            can_id=parse_hex_id(row[schema.can_id]),
            data=parse_hex_payload(row[schema.data]),
            label=label,
        )
    except KeyError as exc:
        raise ParseError(f"missing column: {exc}") from exc
    except FrameError as exc:
        raise ParseError(str(exc)) from exc
    except AttributeError as exc:   # csv gives None for missing trailing fields
        raise ParseError("row has too few fields") from exc


def parse_lines(
    lines: Iterable[str], schema: Schema, skip_invalid: bool = False
) -> tuple[list[CANFrame], int]:
    """Return (frames, number_of_rejected_rows)."""
    capped = _cap_lines(lines)
    try:
        reader = csv.DictReader(capped)
        frames: list[CANFrame] = []
        rejected = 0
        for row in reader:
            if None in row:      # more fields than header columns
                if skip_invalid:
                    rejected += 1
                    continue
                raise ParseError("row has more fields than the header")
            try:
                frames.append(row_to_frame(row, schema))
            except ParseError:
                if not skip_invalid:
                    raise
                rejected += 1
    except csv.Error as exc:
        raise ParseError(f"malformed CSV: {exc}") from exc
    return frames, rejected


def parse_file(path: str | Path, dataset: str, skip_invalid: bool = False) -> tuple[list[CANFrame], int]:
    schema = SCHEMAS[dataset]
    with open(path, newline="", encoding="utf-8", errors="strict") as fh:
        return parse_lines(fh, schema, skip_invalid)


def parse_text(text: str, schema: Schema, skip_invalid: bool = False) -> tuple[list[CANFrame], int]:
    return parse_lines(io.StringIO(text), schema, skip_invalid)


def _cap_lines(lines: Iterable[str]) -> Iterator[str]:
    for line in lines:
        if len(line) > MAX_LINE_CHARS:
            raise ParseError(f"line longer than {MAX_LINE_CHARS} characters")
        yield line
