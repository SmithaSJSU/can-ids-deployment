"""Atheris fuzz target for the CSV parser.

Contract under test: for ANY input bytes, the parser either returns frames or
raises ParseError. Any other exception is a bug.

Run locally:  python fuzz/fuzz_parser.py -max_total_time=60
"""

import sys

import atheris

with atheris.instrument_imports():
    from canids.parsers import SCHEMAS, ParseError, parse_text

SCHEMA = SCHEMAS["can_train_and_test"]
HEADER = "timestamp,arbitration_id,data_field,attack\n"


def test_one_input(data: bytes) -> None:
    fdp = atheris.FuzzedDataProvider(data)
    body = fdp.ConsumeUnicodeNoSurrogates(fdp.remaining_bytes())
    for skip in (False, True):
        try:
            parse_text(HEADER + body, SCHEMA, skip_invalid=skip)
        except ParseError:
            pass


def main() -> None:
    atheris.Setup(sys.argv, test_one_input)
    atheris.Fuzz()


if __name__ == "__main__":
    main()
