import pytest

from canids.parsers import SCHEMAS, ParseError, parse_text

SCHEMA = SCHEMAS["can_train_and_test"]
HEADER = "timestamp,arbitration_id,data_field,attack\n"


def test_valid_rows_parse():
    text = HEADER + "0.000100,0C9,8016000000000000,0\n0.010200,0x1A0,DEADBEEF,1\n"
    frames, rejected = parse_text(text, SCHEMA)
    assert rejected == 0
    assert frames[0].can_id == 0x0C9 and frames[0].dlc == 8 and frames[0].label == 0
    assert frames[1].can_id == 0x1A0 and frames[1].data == bytes.fromhex("DEADBEEF")
    assert frames[1].label == 1


def test_empty_payload_is_allowed():
    frames, _ = parse_text(HEADER + "1.0,123,,0\n", SCHEMA)
    assert frames[0].dlc == 0


@pytest.mark.parametrize(
    "row",
    [
        "abc,0C9,00,0",              # timestamp not a number
        "nan,0C9,00,0",              # non-finite timestamp
        "-1.0,0C9,00,0",             # negative timestamp
        "1.0,XYZ,00,0",              # CAN ID not hex
        "1.0,FFFFFFFF,00,0",         # CAN ID beyond 29 bits
        "1.0,0C9,0,0",               # odd number of payload hex digits
        "1.0,0C9,ZZ,0",              # payload not hex
        "1.0,0C9,000000000000000000,0",  # 9-byte payload
        "1.0,0C9,00,maybe",          # unknown label
        "1.0,0C9",                   # too few fields
        "1.0,0C9,00,0,extra",        # too many fields
    ],
)
def test_malformed_rows_raise_parse_error(row):
    with pytest.raises(ParseError):
        parse_text(HEADER + row + "\n", SCHEMA)


def test_skip_invalid_counts_rejects():
    text = HEADER + "1.0,0C9,00,0\nbad,row,here,0\n2.0,0C9,01,0\n"
    frames, rejected = parse_text(text, SCHEMA, skip_invalid=True)
    assert len(frames) == 2 and rejected == 1


def test_oversized_line_rejected():
    with pytest.raises(ParseError):
        parse_text(HEADER + "1.0,0C9," + "A" * 1000 + ",0\n", SCHEMA)
