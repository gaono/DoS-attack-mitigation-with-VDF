"""F-01 verification (Wave 2): Phase B framing rejects every non-canonical or
out-of-range y/pi encoding before any reservation or verification.

Gap G6 of the Wave 1 analysis: malformed serializations ('+', spaces, '_', hex,
non-ASCII decimal digits, CR, empty, extra/trailing fields) were untested.
Python int() accepts several of these, so the parsers must reject them by
their own digit check. Leading zeros and values >= N within the digit budget
pass framing by design (documented residual: the library verifier rejects
y/pi >= N; see test_f01_split_layers.py).

From the P1 remediation session's F-01 verification (2026-10-04); added to the suite in
the 2026-10 repository cleanup.
"""
import os
import secrets
import sys

import pytest


PROJECT_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "..", ".."))
sys.path.insert(0, PROJECT_ROOT)

from src.dos.split_framing import (  # noqa: E402
    STATEFUL_HANDLE_LENGTH,
    TOKEN_V1_B64URL_LENGTH,
    parse_phase_b_stateful,
    parse_phase_b_stateless,
    validate_startup_framing,
)
from src.vdf import wesolowski_library as vdf_lib  # noqa: E402

T = 400


def _modulus():
    while True:
        n = vdf_lib.generate_rsa_modulus_for_setup(32)
        if len(str(2 * n)) == len(str(n - 1)):
            return n


N = _modulus()
SIZES = validate_startup_framing(N)
HANDLE = secrets.token_urlsafe(16)
TOKEN = "A" * TOKEN_V1_B64URL_LENGTH
assert len(HANDLE) == STATEFUL_HANDLE_LENGTH


def _stateful(y_field, pi_field, extra=""):
    line = f"B{HANDLE}|{N},2,{T},{y_field},{pi_field}{extra}"
    return parse_phase_b_stateful(line.encode("utf-8"), SIZES["max_group_digits"], SIZES["max_t_digits"])


def _stateless(y_field, pi_field, extra=""):
    line = f"B{TOKEN}|{TOKEN},{y_field},{pi_field}{extra}"
    return parse_phase_b_stateless(line.encode("utf-8"), SIZES["max_group_digits"])


# Each entry: (case id, y field, pi field, extra suffix). All must be rejected (None).
MALFORMED = [
    ("y_zero", "0", "5", ""),
    ("pi_zero", "5", "0", ""),
    ("both_zero", "0", "0", ""),
    ("y_all_zeros", "000", "5", ""),
    ("pi_all_zeros", "5", "000", ""),
    ("y_negative", "-1", "5", ""),
    ("pi_negative", "5", "-5", ""),
    ("y_negative_zero", "-0", "5", ""),
    ("y_plus_sign", "+5", "5", ""),
    ("pi_plus_sign", "5", "+5", ""),
    ("y_leading_space", " 5", "5", ""),
    ("y_trailing_space", "5 ", "5", ""),
    ("pi_underscore", "5", "5_000", ""),
    ("y_hex", "0x5", "5", ""),
    ("y_exponent", "1e3", "5", ""),
    ("y_fullwidth_digit", "５", "5", ""),
    ("pi_arabic_indic_digit", "5", "٥", ""),
    ("y_devanagari_digit", "५", "5", ""),
    ("y_superscript_two", "²", "5", ""),
    ("pi_carriage_return", "5", "5\r", ""),
    ("y_empty", "", "5", ""),
    ("pi_empty", "5", "", ""),
    ("extra_field", "5", "5", ",5"),
    ("trailing_comma", "5", "5", ","),
    ("y_too_many_digits", "1" * (SIZES["max_group_digits"] + 1), "5", ""),
]


@pytest.mark.parametrize("case_id,y_field,pi_field,extra", MALFORMED, ids=[c[0] for c in MALFORMED])
@pytest.mark.parametrize("parser", ["stateful", "stateless"])
def test_malformed_y_pi_rejected_by_framing(parser, case_id, y_field, pi_field, extra):
    parse = _stateful if parser == "stateful" else _stateless
    assert parse(y_field, pi_field, extra) is None


@pytest.mark.parametrize("parser", ["stateful", "stateless"])
def test_canonical_in_range_passes_framing(parser):
    parse = _stateful if parser == "stateful" else _stateless
    parsed = parse("5", "7")
    assert parsed is not None and parsed["y"] == 5 and parsed["pi"] == 7


@pytest.mark.parametrize("parser", ["stateful", "stateless"])
def test_documented_residual_values_ge_n_within_digit_budget_pass_framing(parser):
    """Residual by design: framing knows only N's digit count. These values are
    rejected later (library verifier / stateless range check); see
    test_f01_split_layers.py."""
    parse = _stateful if parser == "stateful" else _stateless
    for y_val, pi_val in ((N, 5), (5, N), (2 * N, 5), (10 ** SIZES["max_group_digits"] - 1, 5)):
        if len(str(y_val)) > SIZES["max_group_digits"]:
            continue
        parsed = parse(str(y_val), str(pi_val))
        assert parsed is not None and parsed["y"] == y_val and parsed["pi"] == pi_val


@pytest.mark.parametrize("parser", ["stateful", "stateless"])
def test_leading_zeros_are_an_encoding_of_the_same_value(parser):
    parse = _stateful if parser == "stateful" else _stateless
    parsed = parse("0005", "007")
    assert parsed is not None and parsed["y"] == 5 and parsed["pi"] == 7
