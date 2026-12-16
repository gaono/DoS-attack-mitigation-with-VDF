"""Phase 1 cases: token, registry/backend contract, calibration, framing.

(Phase 2 appends the selector and canonical-growth-reuse cases to this file.)
"""

import ast
import importlib
import importlib.util
import inspect
import json
import os
import secrets
import subprocess
import sys

import pytest

from src.pow import token as tokmod
from src.pow.token import (
    MAX_TOKEN_BYTES,
    MIN_TOKEN_BYTES,
    POW_TOKEN_MAGIC,
    PoWToken,
    TokenError,
    build_token,
    parse_unverified,
    verify_and_parse,
)
from src.pow import framing as framing
from src.pow.backends import (
    BACKEND_CLI_NAMES,
    BackendOptionError,
    NO_OPTIONS,
    PoWBackend,
    UnknownBackendError,
    UnsupportedBackendError,
    ensure_json_safe,
    get_backend,
    parse_backend_options,
)
from src.pow.backends.base import (
    CancellationToken,
    ChallengeContext,
    SolveResult,
    VerifyResult,
)
from src.pow.backends.hashcash.backend import HashcashBackend, HashcashWork, target_from_expected_hashes
from src.pow.calibration import (
    CalibrationError,
    CalibrationRecord,
    calibration_digest,
    load_calibration,
)
from src.vdf_selector.crypto_utils import derive_epoch_key
from src.vdf_selector.constants import MASTER_KEY_SIZE

from tests.pow.conftest import make_hashcash_record_dict, write_record, FakeBackend

_MASTER_KEY = b"\x00" * MASTER_KEY_SIZE


def _epoch_key(ts_bucket=100):
    return derive_epoch_key(_MASTER_KEY, ts_bucket)


def _build(**over):
    params = dict(
        backend_id=1, ts_bucket=100, policy_version=1,
        scope_hash=b"\x01" * 16, client_binding=b"\x02" * 16,
        challenge_id=b"\x03" * 16, work_param=5000,
        calibration_digest=b"\x04" * 16, challenge_payload=b"",
        epoch_key=_epoch_key(),
    )
    params.update(over)
    return build_token(**params)


# --- token -------------------------------------------------------------------

def test_build_parse_roundtrip_and_hmac():
    tok = _build()
    assert MIN_TOKEN_BYTES <= len(tok) == 124
    unv = parse_unverified(tok)
    assert unv.authenticated is False
    assert unv.backend_id == 1 and unv.work_param == 5000 and unv.ts_bucket == 100
    ver = verify_and_parse(tok, _epoch_key())
    assert ver.authenticated is True and ver.work_param == 5000


def test_flipped_byte_fails_hmac():
    tok = bytearray(_build())
    tok[-1] ^= 0x01
    with pytest.raises(TokenError):
        verify_and_parse(bytes(tok), _epoch_key())


def test_edited_header_field_rejected():
    tok = bytearray(_build())
    tok[66] ^= 0x01  # work_param byte
    with pytest.raises(TokenError):
        verify_and_parse(bytes(tok), _epoch_key())


def test_cross_rejection_vdf_and_pow():
    # A VDF-style token starts with version byte 0x01 (no POWT magic).
    vdf_like = b"\x01" + secrets.token_bytes(150)
    with pytest.raises(TokenError):
        parse_unverified(vdf_like)
    # A PoW token fed to the VDF parser fails its version check (first byte 0x50).
    from src.vdf_selector.stateless_token import TokenParser as VdfParser
    with pytest.raises(ValueError):
        VdfParser.parse_unverified(_build())


def test_backend_id_zero_rejected_and_nonzero_parses():
    with pytest.raises(TokenError):
        _build(backend_id=0)
    for bid in (2, 3, 255):
        tok = _build(backend_id=bid)
        assert parse_unverified(tok).backend_id == bid


def test_payload_len_inconsistent_rejected():
    tok = bytearray(_build())
    tok[90] = 0xFF  # payload_len high byte -> inconsistent with length
    with pytest.raises(TokenError):
        parse_unverified(bytes(tok))


def test_oversized_and_undersized_rejected():
    with pytest.raises(TokenError):
        parse_unverified(b"POWT" + b"\x00" * (MAX_TOKEN_BYTES + 10))
    with pytest.raises(TokenError):
        parse_unverified(b"POWT" + b"\x00" * 10)


def test_payload_roundtrips():
    tok = _build(backend_id=200, challenge_payload=b"\x09" * 100, epoch_key=_epoch_key())
    ver = verify_and_parse(tok, _epoch_key())
    assert ver.challenge_payload == b"\x09" * 100


def test_token_module_holds_no_backend_id_table():
    with open(tokmod.__file__, encoding="utf-8") as fh:
        src = fh.read()
    tree = ast.parse(src)
    # The only integer comparison against a wire id is `!= 0` / `== 0`; there is
    # no dict/tuple literal enumerating backend ids. Assert no dict literal maps
    # int keys to anything (a wire-id table would).
    for node in ast.walk(tree):
        if isinstance(node, ast.Dict):
            assert not any(isinstance(k, ast.Constant) and isinstance(k.value, int)
                           for k in node.keys if k is not None), "no wire-id table allowed"


# --- registry + backend contract ---------------------------------------------

def test_registry_resolves_hashcash():
    b = get_backend("hashcash")
    assert b.name == "hashcash-sha256" and b.wire_id == 1


def test_registry_unknown_and_canonical_name():
    with pytest.raises(UnknownBackendError):
        get_backend("hashcash-sha256")  # canonical name is not a CLI name
    with pytest.raises(UnknownBackendError):
        get_backend("nope")


def test_registry_bad_option():
    with pytest.raises(BackendOptionError):
        get_backend("hashcash", bogus="1")


# Registry tier of the Equi-X backend (Equi-X plan 8.3a / 21.10). The native-available
# case (a real libequix.so returning a real backend) needs the E5 library and is owed to E5.
_EQUIX_MISSING_LIBRARY = "/nonexistent-equix-registry/lib/libequix.so"


def _registry_subprocess(code):
    prologue = f"import sys, json\nsys.path.insert(0, {PROJECT_ROOT!r})\n"
    r = subprocess.run([sys.executable, "-c", prologue + code], capture_output=True, text=True,
                       timeout=60)
    assert r.returncode == 0, r.stderr
    return json.loads(r.stdout.strip().splitlines()[-1])


class _EquixStandIn:
    """A Protocol-complete stand-in for EquixBackend used only by registry-path tests."""

    name = "equix-hashx"
    wire_id = 2
    challenge_payload_max_bytes = 0
    solution_max_bytes = 32
    instances = []

    def __init__(self, **options):
        type(self).instances.append(options)

    def validate_calibration(self, payload):
        return None

    def work_params(self, work_param, backend_calibration):
        return None

    def build_challenge_payload(self, challenge_id, backend_work):
        return b""

    def decode_solution(self, solution_payload):
        return None

    def solve(self, ctx, backend_work, *, workers, deadline_monotonic, cancel=None,
              options=NO_OPTIONS):
        return None

    def verify(self, ctx, backend_work, solution_payload):
        return None

    def start(self):
        return None

    def close(self):
        return None

    def lifecycle_summary(self):
        return {}


def test_registry_equix_names():
    assert "equix" in BACKEND_CLI_NAMES
    for name in ("equix-hashx", "Equix"):
        with pytest.raises(UnknownBackendError):
            get_backend(name)


def test_registry_equix_package_absent_is_unsupported():
    out = _registry_subprocess(
        "sys.modules['src.pow.backends.equix'] = None  # simulate an absent package\n"
        "from src.pow.backends import get_backend, UnsupportedBackendError\n"
        "try:\n"
        "    get_backend('equix', hashx_mode='interpreted')\n"
        "    kind = 'returned'\n"
        "except UnsupportedBackendError as exc:\n"
        "    kind = type(exc).__name__\n"
        "loaded = sorted(k for k, v in sys.modules.items()\n"
        "                if k.startswith('src.pow.backends.equix') and v is not None)\n"
        "hashcash = sorted(k for k in sys.modules if k.startswith('src.pow.backends.hashcash'))\n"
        "print(json.dumps({'kind': kind, 'loaded': loaded, 'hashcash': hashcash}))\n")
    assert out == {"kind": "UnsupportedBackendError", "loaded": [], "hashcash": []}


@pytest.mark.parametrize("mode", ["interpreted", "compiled"])
def test_registry_equix_native_unavailable_is_the_subclass(mode, monkeypatch):
    from src.pow.backends.equix.errors import NativeLibraryUnavailableError
    monkeypatch.delenv("POW_EQUIX_LIBRARY", raising=False)
    assert not os.path.exists(_EQUIX_MISSING_LIBRARY)
    with pytest.raises(UnsupportedBackendError) as exc:
        get_backend("equix", hashx_mode=mode, library_path=_EQUIX_MISSING_LIBRARY)
    assert type(exc.value) is NativeLibraryUnavailableError
    assert _EQUIX_MISSING_LIBRARY in str(exc.value)


def test_registry_equix_validates_attributes_on_the_registry_path(monkeypatch):
    import src.pow.backends.equix.backend as equix_backend

    class _WireZero(_EquixStandIn):
        wire_id = 0
        instances = []

    monkeypatch.setattr(equix_backend, "EquixBackend", _WireZero)
    with pytest.raises(ValueError, match="wire_id"):
        get_backend("equix", hashx_mode="interpreted")
    assert len(_WireZero.instances) == 1  # constructed, then rejected by the validation


def test_registry_equix_constructs_exactly_one_instance(monkeypatch):
    import src.pow.backends.equix.backend as equix_backend

    class _Spy(_EquixStandIn):
        instances = []

    monkeypatch.setattr(equix_backend, "EquixBackend", _Spy)
    backend = get_backend("equix", hashx_mode="compiled", workers="2")
    assert isinstance(backend, _Spy) and backend.wire_id == 2
    assert _Spy.instances == [{"hashx_mode": "compiled", "workers": "2"}]


def test_registry_equix_missing_hashx_mode_before_any_load(monkeypatch):
    from src.pow.backends.equix import native
    loads = []
    monkeypatch.setattr(native.NativeAdapter, "load", lambda self, path: loads.append(path))
    with pytest.raises(BackendOptionError) as exc:
        get_backend("equix")
    assert type(exc.value) is BackendOptionError and "hashx_mode" in str(exc.value)
    with pytest.raises(BackendOptionError):
        get_backend("equix", library_path=_EQUIX_MISSING_LIBRARY)
    assert loads == []


def test_selector_rejects_backend_over_raw_solution_byte_cap(tmp_path):
    """The selector caps solution_max_bytes by the RAW byte cap (1024), never by
    the encoded length (1366)."""
    from src.pow.framing import MAX_SOLUTION_BYTES, MAX_SOLUTION_B64_LEN
    from src.pow.selector import StatelessPoWSelector as _Sel
    import logging as _lg
    lg = _lg.getLogger("cap-test"); lg.addHandler(_lg.NullHandler())
    key = b"\x00" * MASTER_KEY_SIZE
    ok = FakeBackend(solution_max_bytes=MAX_SOLUTION_BYTES)
    rec = make_hashcash_record_dict(backend_name=ok.name)
    cal = load_calibration(write_record(tmp_path, rec, name="cap.json"), backend=ok,
                           allow_non_experimental=True)
    _Sel(ok, cal, key, lg, min_work_param=5000, max_work_param=5_000_000)
    for over in (MAX_SOLUTION_BYTES + 1, MAX_SOLUTION_B64_LEN):
        bad = FakeBackend(solution_max_bytes=over)
        with pytest.raises(ValueError):
            _Sel(bad, cal, key, lg, min_work_param=5000, max_work_param=5_000_000)


def test_isinstance_protocol():
    assert isinstance(HashcashBackend(), PoWBackend)
    assert isinstance(FakeBackend(), PoWBackend)


_NINE_MEMBERS = ("validate_calibration", "work_params", "build_challenge_payload",
                 "decode_solution", "solve", "verify", "start", "close",
                 "lifecycle_summary")


def test_nine_member_signatures_and_no_options_default():
    for cls in (HashcashBackend, FakeBackend):
        for member in _NINE_MEMBERS:
            assert callable(getattr(cls, member)), member
        sig = inspect.signature(cls.solve)
        opt = sig.parameters["options"]
        assert opt.default is NO_OPTIONS
        assert opt.kind == inspect.Parameter.KEYWORD_ONLY
        assert sig.parameters["workers"].kind == inspect.Parameter.KEYWORD_ONLY
        assert sig.parameters["deadline_monotonic"].kind == inspect.Parameter.KEYWORD_ONLY
        assert sig.parameters["cancel"].kind == inspect.Parameter.KEYWORD_ONLY
        # start/close take only self
        assert list(inspect.signature(cls.start).parameters) == ["self"]
        assert list(inspect.signature(cls.close).parameters) == ["self"]


def _behavioral_contract(backend, calibration_obj):
    ctx = ChallengeContext(handle="A" * 166, challenge_id=b"\x03" * 16,
                           work_param=5000, challenge_payload=b"")
    # pre-start verify: valid False, no exception, JSON-safe, not_started
    vr = backend.verify(ctx, None, b"\x00" * 8)
    assert isinstance(vr, VerifyResult) and vr.valid is False
    ensure_json_safe(vr.backend_metrics, where="pre_start")
    assert vr.backend_metrics.get("error_class") == "not_started"
    # pre-start solve
    sr = backend.solve(ctx, None, workers=1, deadline_monotonic=None)
    assert isinstance(sr, SolveResult) and sr.outcome == "error"
    assert sr.backend_metrics.get("error_class") == "not_started"
    # constructor retains nothing
    assert backend.lifecycle_summary()["resources_owned"] == 0
    backend.start()
    work = backend.work_params(5000, calibration_obj)
    # solve never raises; verify never raises
    ensure_json_safe(backend.lifecycle_summary(), where="summary")
    backend.close()
    # post-close classification
    sr2 = backend.solve(ctx, work, workers=1, deadline_monotonic=None)
    assert sr2.backend_metrics.get("error_class") == "closed"


def test_behavioral_contract_hashcash(hashcash_calibration):
    _behavioral_contract(HashcashBackend(), hashcash_calibration.backend_obj)


def test_behavioral_contract_fake():
    fb = FakeBackend()
    _behavioral_contract(fb, object())


def test_backend_does_not_mutate_options():
    b = HashcashBackend(workers=1)
    b.start()
    work = HashcashWork(4, target_from_expected_hashes(4))
    import types
    inner = {"k": "v"}
    proxy = types.MappingProxyType(inner)
    res = b.solve(ChallengeContext("A" * 166, b"\x03" * 16, 5000, b""), work,
                  workers=1, deadline_monotonic=__import__("time").monotonic() + 5,
                  options=proxy)
    b.close()
    assert res.outcome == "solved"
    assert inner == {"k": "v"}  # a read-only view of an unchanged mapping
    assert dict(proxy) == {"k": "v"}


# --- parse_backend_options ---------------------------------------------------

def test_parse_backend_options():
    assert parse_backend_options([]) == {}
    assert parse_backend_options(["a=1", "b=2"]) == {"a": "1", "b": "2"}
    assert parse_backend_options(["x="]) == {"x": ""}  # empty value ok
    assert parse_backend_options(["x= y "]) == {"x": " y "}  # whitespace preserved
    for bad in (["noeq"], ["=v"], ["1bad=v"], ["a=1", "a=2"]):
        with pytest.raises(ValueError):
            parse_backend_options(bad)


# --- recorded backend options (plan section 14.6a: sorted, redacted, no seams) --

def test_record_backend_options_sorted_redacted_canonical():
    from src.pow.backends import record_backend_options, REDACTED_VALUE
    rec = record_backend_options({"workers": "2", "Api_Key": "k", "x_secret": "s",
                                  "TOKEN_path": "/t", "passWORD": "p", "role": "client",
                                  "hash_fn": lambda: None, "flag": False, "n": 7, "z": None})
    assert list(rec) == sorted(rec)
    assert rec == {"Api_Key": REDACTED_VALUE, "TOKEN_path": REDACTED_VALUE,
                   "flag": "false", "n": "7", "passWORD": REDACTED_VALUE, "role": "client",
                   "workers": "2", "x_secret": REDACTED_VALUE, "z": "none"}
    assert record_backend_options(None) == {} and record_backend_options({}) == {}
    # the CLI dict (all str) is recorded verbatim apart from ordering
    cli = parse_backend_options(["nonce_start=5", "batch_size=8"])
    assert record_backend_options(cli) == {"batch_size": "8", "nonce_start": "5"}
    json.dumps(rec)


# --- calibration -------------------------------------------------------------

def test_calibration_accepts_canonical_rejects_cli_name(tmp_path):
    good = make_hashcash_record_dict(backend_name="hashcash-sha256")
    rec = load_calibration(write_record(tmp_path, good), backend=HashcashBackend(),
                           allow_non_experimental=True)
    assert isinstance(rec, CalibrationRecord) and rec.backend == "hashcash-sha256"
    bad = make_hashcash_record_dict(backend_name="hashcash")
    with pytest.raises(CalibrationError):
        load_calibration(write_record(tmp_path, bad, name="bad.json"),
                         backend=HashcashBackend(), allow_non_experimental=True)


def test_validate_calibration_called_once(tmp_path):
    fb = FakeBackend()
    calls = []
    orig = fb.validate_calibration
    fb.validate_calibration = lambda payload: calls.append(1) or orig(payload)
    rec = make_hashcash_record_dict(backend_name="fake-backend")
    load_calibration(write_record(tmp_path, rec), backend=fb, allow_non_experimental=True)
    assert len(calls) == 1


def test_validate_not_called_on_identity_failure(tmp_path):
    fb = FakeBackend()
    calls = []
    orig = fb.validate_calibration
    fb.validate_calibration = lambda payload: calls.append(1) or orig(payload)
    rec = make_hashcash_record_dict(backend_name="hashcash-sha256")  # wrong for fake
    with pytest.raises(CalibrationError):
        load_calibration(write_record(tmp_path, rec), backend=fb, allow_non_experimental=True)
    assert calls == []


def test_backend_exception_wrapped(tmp_path):
    fb = FakeBackend(validate_raises=KeyError("boom"))
    rec = make_hashcash_record_dict(backend_name="fake-backend")
    with pytest.raises(CalibrationError):
        load_calibration(write_record(tmp_path, rec), backend=fb, allow_non_experimental=True)


def test_mutable_backend_obj_rejected(tmp_path):
    fb = FakeBackend(validate_returns_mutable=True)
    rec = make_hashcash_record_dict(backend_name="fake-backend")
    with pytest.raises(CalibrationError):
        load_calibration(write_record(tmp_path, rec), backend=fb, allow_non_experimental=True)


def test_edited_content_integrity_mismatch(tmp_path):
    rec = make_hashcash_record_dict()
    path = write_record(tmp_path, rec)
    data = path
    import json
    with open(data) as fh:
        obj = json.loads(fh.read())
    obj["label"] = "tampered"  # integrity no longer matches
    with open(data, "w") as fh:
        fh.write(json.dumps(obj))
    with pytest.raises(CalibrationError):
        load_calibration(data, backend=HashcashBackend(), allow_non_experimental=True)


def test_malformed_json_and_unknown_keys(tmp_path):
    p = tmp_path / "m.json"
    p.write_text("{not json")
    with pytest.raises(CalibrationError):
        load_calibration(str(p), backend=HashcashBackend(), allow_non_experimental=True)
    rec = make_hashcash_record_dict()
    rec["surprise"] = 1  # unknown key -> integrity recomputed below
    import hashlib
    from src.pow.calibration import canonical_json
    without = {k: v for k, v in rec.items() if k != "integrity_sha256"}
    rec["integrity_sha256"] = hashlib.sha256(canonical_json(without)).hexdigest()
    with pytest.raises(CalibrationError):
        load_calibration(write_record(tmp_path, rec, name="u.json"),
                         backend=HashcashBackend(), allow_non_experimental=True)


def test_oversized_calibration_file_refused_before_parsing(tmp_path, monkeypatch):
    from src.pow import calibration as calmod
    rec = make_hashcash_record_dict()
    path = tmp_path / "big.json"
    # a syntactically valid record padded past the bound with trailing whitespace
    path.write_text(json.dumps(rec) + " " * (calmod.MAX_CALIBRATION_FILE_BYTES + 1), encoding="utf-8")
    parsed = []
    orig_loads = calmod.json.loads
    monkeypatch.setattr(calmod.json, "loads", lambda *a, **k: parsed.append(1) or orig_loads(*a, **k))
    with pytest.raises(CalibrationError, match="exceeds"):
        load_calibration(str(path), backend=HashcashBackend(), allow_non_experimental=True)
    assert parsed == []  # refused before any JSON parsing
    # exactly at the bound: accepted
    body = json.dumps(rec)
    path2 = tmp_path / "edge.json"
    path2.write_text(body + " " * (calmod.MAX_CALIBRATION_FILE_BYTES - len(body.encode())), encoding="utf-8")
    assert os.path.getsize(path2) == calmod.MAX_CALIBRATION_FILE_BYTES
    rec_loaded = load_calibration(str(path2), backend=HashcashBackend(), allow_non_experimental=True)
    assert rec_loaded.calibration_id == rec["calibration_id"]


def test_experimental_false_refused_without_flag(tmp_path):
    rec = make_hashcash_record_dict(experimental=False)
    with pytest.raises(CalibrationError):
        load_calibration(write_record(tmp_path, rec), backend=HashcashBackend())


def test_bad_payload_numbers_rejected(tmp_path):
    for bad_field, value in (("r_hash_per_s", "0"), ("c_vdf_s_per_squaring", "0"),
                             ("inner_hash_preimage_bytes", 32)):
        rec = make_hashcash_record_dict()
        rec["backend_payload"][bad_field] = value
        import hashlib
        from src.pow.calibration import canonical_json
        without = {k: v for k, v in rec.items() if k != "integrity_sha256"}
        rec["integrity_sha256"] = hashlib.sha256(canonical_json(without)).hexdigest()
        with pytest.raises(CalibrationError):
            load_calibration(write_record(tmp_path, rec, name=f"{bad_field}.json"),
                             backend=HashcashBackend(), allow_non_experimental=True)


def test_digest_properties(tmp_path):
    rec_dict = make_hashcash_record_dict(calibration_id="id-one")
    r1 = load_calibration(write_record(tmp_path, rec_dict), backend=HashcashBackend(),
                          allow_non_experimental=True)
    assert len(r1.digest) == 16
    assert len(r1.integrity) == 32
    assert r1.digest != r1.integrity[:16]
    assert r1.digest == calibration_digest(r1)
    # two loads with two backend instances -> equal backend_obj and digest
    r2 = load_calibration(write_record(tmp_path, rec_dict, name="again.json"),
                          backend=HashcashBackend(), allow_non_experimental=True)
    assert r1.backend_obj == r2.backend_obj
    assert r1.digest == r2.digest
    # different calibration_id -> different digest
    rec_dict2 = make_hashcash_record_dict(calibration_id="id-two")
    r3 = load_calibration(write_record(tmp_path, rec_dict2, name="two.json"),
                          backend=HashcashBackend(), allow_non_experimental=True)
    assert r3.digest != r1.digest


# --- framing -----------------------------------------------------------------

def _sample_token_b64():
    from src.vdf_selector.crypto_utils import base64url_encode_nopad
    return base64url_encode_nopad(_build())


def test_framing_phase_a_build_and_parse():
    tb = _sample_token_b64()
    resp = framing.build_pow_challenge_response(tb)
    assert resp == f"{tb}|{tb}\n".encode("ascii")
    assert framing.parse_phase_a_body(tb) == tb
    assert framing.parse_phase_a_body("!" * 200) is None


def test_framing_phase_b_parse():
    tb = _sample_token_b64()
    line = f"B{tb}|{tb},AAAAAAAAAAA\n".encode("ascii").rstrip(b"\n")
    parsed = framing.parse_phase_b_pow(line)
    assert parsed["handle"] == tb and parsed["token"] == tb
    assert parsed["solution_b64"] == "AAAAAAAAAAA"


def test_framing_token_mismatch():
    from src.vdf_selector.crypto_utils import base64url_encode_nopad
    tb = _sample_token_b64()
    other = base64url_encode_nopad(_build(challenge_id=b"\x99" * 16))
    assert other != tb
    line = f"B{tb}|{other},AAAA".encode("ascii")
    parsed = framing.parse_phase_b_pow(line)
    assert parsed == {"handle": tb, "token_mismatch": True}


def test_framing_malformed_returns_none():
    tb = _sample_token_b64()
    assert framing.parse_phase_b_pow(b"X" + tb.encode()) is None  # no B prefix
    assert framing.parse_phase_b_pow(f"B{tb}".encode()) is None  # no pipe
    assert framing.parse_phase_b_pow(f"B{tb}|{tb}".encode()) is None  # no comma
    assert framing.parse_phase_b_pow(b"B" + b"\xff" * 200) is None  # non-ascii
    assert framing.parse_phase_b_pow(f"B{tb}|{tb},".encode()) is None  # empty solution
    big = "A" * (framing.MAX_SOLUTION_B64_LEN + 1)
    assert framing.parse_phase_b_pow(f"B{tb}|{tb},{big}".encode()) is None


def test_framing_startup_bounds():
    sizes = framing.validate_startup_framing_pow(HashcashBackend())
    assert sizes["max_any"] < framing.MAX_LINE


def test_framing_verdict_constants_are_split_framing():
    import src.dos.split_framing as sf
    assert framing.VERDICT_WELCOME is sf.VERDICT_WELCOME
    assert framing.VERDICT_INVALID is sf.VERDICT_INVALID
    assert framing.read_framed_line is sf.read_framed_line


# ============================================================================
# Phase 2: StatelessPoWSelector, canonical-growth reuse, concurrency.
# ============================================================================

import logging
import os
import threading as _threading
import time as _time

from src.vdf_selector import growth
from src.vdf_selector.crypto_utils import base64url_decode_nopad, base64url_encode_nopad
from src.pow.framing import MAX_SOLUTION_B64_LEN, MAX_TOKEN_B64_LEN, MIN_TOKEN_B64_LEN
from src.pow.selector import IssueResult, StatelessPoWSelector, VerifyOutcome
from src.pow.backends.base import ChallengeContext as _CC

PROJECT_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "..", ".."))


def _fast_hashcash_record(tmp_path, name="fast.json", cal_id="fast-cal"):
    """A synthetic record whose H(5000) == 1 so solving is instant."""
    import hashlib as _h
    from src.pow.calibration import canonical_json
    rec = make_hashcash_record_dict(calibration_id=cal_id, r_hash="1000000",
                                    c_vdf="0.0000000002")  # 5000*2e-10*1e6 = 1
    without = {k: v for k, v in rec.items() if k != "integrity_sha256"}
    rec["integrity_sha256"] = _h.sha256(canonical_json(without)).hexdigest()
    return write_record(tmp_path, rec, name=name)


def _logger():
    lg = logging.getLogger("pow-selector-test")
    lg.addHandler(logging.NullHandler())
    return lg


def _make_selector(tmp_path, backend=None, **over):
    backend = backend or HashcashBackend(role="server")
    if backend.lifecycle_summary()["state"] == "constructed":
        backend.start()
    path = _fast_hashcash_record(tmp_path)
    cal = load_calibration(path, backend=backend, allow_non_experimental=True)
    kwargs = dict(min_work_param=5000, max_work_param=5_000_000,
                  epoch_duration=1200, policy_version=1)
    kwargs.update(over)
    sel = StatelessPoWSelector(backend, cal, _MASTER_KEY, _logger(), **kwargs)
    return sel, cal


def _solve_for(issue: IssueResult, cal, workers=1):
    cb = HashcashBackend(role="client", workers=workers)
    cb.start()
    ccal_backend = cb
    tb = issue.token_b64
    tok = parse_unverified(base64url_decode_nopad(tb))
    work = ccal_backend.work_params(tok.work_param, cal.backend_obj)
    ctx = _CC(handle=tb, challenge_id=tok.challenge_id, work_param=tok.work_param,
              challenge_payload=tok.challenge_payload)
    res = cb.solve(ctx, work, workers=workers, deadline_monotonic=_time.monotonic() + 15)
    cb.close()
    assert res.outcome == "solved"
    return (tb + "," + base64url_encode_nopad(res.solution_payload)).encode("ascii")


def _failing_solution(issue: IssueResult, cal):
    """HC-3: a nonce whose hash misses this challenge's target, found by a deterministic
    search (as test_pow_client_server.py's _failing_nonce). A fixed nonce meets a target of
    H expected hashes with probability 1/H, whatever its value: at escalation 10 the fast
    record gives H = 500, so 2^63 made the test below fail about one run in 500."""
    import hashlib
    from src.pow.backends.hashcash.backend import derive_seed
    tok = parse_unverified(base64url_decode_nopad(issue.token_b64))
    work = HashcashBackend(role="client").work_params(tok.work_param, cal.backend_obj)
    seed = derive_seed(hashlib.sha256, issue.token_b64, tok.challenge_id)
    nonce = next(n for n in range(1 << 16) if int.from_bytes(
        hashlib.sha256(seed + n.to_bytes(8, "big")).digest(), "big") >= work.target)
    return base64url_encode_nopad(nonce.to_bytes(8, "big"))


# --- growth reuse ------------------------------------------------------------

def test_selector_uses_growth_module_object():
    import src.pow.selector as sel_mod
    assert sel_mod.growth is growth


def test_no_growth_copy_on_disk():
    root = PROJECT_ROOT
    assert not os.path.exists(os.path.join(root, "src", "pow", "growth.py"))
    assert not os.path.isdir(os.path.join(root, "src", "pow_selector"))


def test_growth_called_once_with_exact_bindings(tmp_path, monkeypatch):
    sel, cal = _make_selector(tmp_path)
    recorded = {}
    orig = growth.draw_challenge_t

    def spy(model, escalation, **kw):
        recorded["model"] = model
        recorded["escalation"] = escalation
        recorded["kw"] = kw
        recorded["count"] = recorded.get("count", 0) + 1
        return orig(model, escalation, **kw)

    monkeypatch.setattr(growth, "draw_challenge_t", spy)
    sel.issue_challenge("127.0.0.1", 7)
    assert recorded["count"] == 1
    assert recorded["escalation"] == 7
    kw = recorded["kw"]
    assert kw["scale_t"] == 5000 and kw["step_base_t"] == 5000
    assert kw["logistic_floor_t"] == 5000 and kw["min_t"] == 5000
    assert kw["logistic_ceiling_t"] == 5_000_000 and kw["max_t"] == 5_000_000
    assert kw["alpha"] == 0.0


def test_backend_receives_work_param_not_escalation(tmp_path):
    backend = HashcashBackend(role="server")
    backend.start()
    seen = {}
    orig = backend.work_params
    backend.work_params = lambda w, c: seen.setdefault("w", w) or orig(w, c)
    sel, cal = _make_selector(tmp_path, backend=backend)
    issue = sel.issue_challenge("127.0.0.1", 12)
    expected_w = growth.draw_challenge_t(
        growth.DEFAULT_GROWTH_MODEL, 12, scale_t=5000, step_base_t=5000,
        logistic_floor_t=5000, logistic_ceiling_t=5_000_000,
        min_t=5000, max_t=5_000_000, alpha=0.0)
    assert issue.work_param == expected_w
    assert seen["w"] == expected_w


def test_backend_obj_passed_by_identity(tmp_path):
    backend = HashcashBackend(role="server")
    backend.start()
    seen = []
    orig = backend.work_params
    backend.work_params = lambda w, c: seen.append(c) or orig(w, c)
    sel, cal = _make_selector(tmp_path, backend=backend)
    sel.issue_challenge("127.0.0.1", 5)
    assert seen and seen[0] is cal.backend_obj


def test_calibration_cli_name_rejected_by_selector(tmp_path):
    # a record with the canonical name loads, but a selector built from a
    # backend whose name differs raises ValueError (defensive re-check)
    backend = HashcashBackend(role="server")
    backend.start()
    path = _fast_hashcash_record(tmp_path)
    cal = load_calibration(path, backend=backend, allow_non_experimental=True)

    class _Other(HashcashBackend):
        name = "other-backend"

    other = _Other(role="server")
    other.start()
    with pytest.raises(ValueError):
        StatelessPoWSelector(other, cal, _MASTER_KEY, _logger(),
                             min_work_param=5000, max_work_param=5_000_000)


# --- issue/verify success and metrics ----------------------------------------

def test_issue_verify_success(tmp_path):
    sel, cal = _make_selector(tmp_path)
    issue = sel.issue_challenge("10.0.0.1", 10)
    redemption = _solve_for(issue, cal)
    out = sel.verify_challenge(redemption, "10.0.0.1")
    assert out.accepted and out.reason == "ok"
    assert out.work_param == issue.work_param
    snap = sel.get_metrics_snapshot()
    assert snap["solutions_accepted_total"] == 1
    assert snap["tokens_issued_total"] == 1
    assert snap["backend"] == "hashcash-sha256"


# --- cheap rejection order ---------------------------------------------------

def test_cheap_rejection_steps(tmp_path):
    sel, cal = _make_selector(tmp_path)
    issue = sel.issue_challenge("10.0.0.1", 10)
    tb = issue.token_b64
    # 1 too large
    assert sel.verify_challenge(b"x" * 5000, "10.0.0.1").reason == "solution_too_large"
    # 2 bad format (no comma)
    assert sel.verify_challenge(b"abc", "10.0.0.1").reason == "bad_format"
    # 3 token b64 length
    assert sel.verify_challenge(b"short,AAAA", "10.0.0.1").reason == "bad_token_b64_length"
    # 4 bad base64 (right length, illegal char '=')
    bad64 = ("=" * MIN_TOKEN_B64_LEN)
    assert sel.verify_challenge((bad64 + ",AAAA").encode(), "10.0.0.1").reason == "bad_base64"
    # 6 magic: valid b64 length but wrong content -> decodes to bad magic/length
    goodlen = "A" * MIN_TOKEN_B64_LEN
    r = sel.verify_challenge((goodlen + ",AAAA").encode(), "10.0.0.1").reason
    assert r in ("bad_token_length", "bad_token_magic_or_version")
    # 15 wrong binding: solve legitimately but verify from a different /24
    redemption = _solve_for(issue, cal)
    assert sel.verify_challenge(redemption, "10.9.0.1").reason == "wrong_binding"


def test_wrong_backend_and_calibration(tmp_path):
    sel, cal = _make_selector(tmp_path)
    # build a token with backend_id 2 (equix) using the selector's own epoch key
    ts = int(_time.time()) // 1200
    from src.vdf_selector.crypto_utils import derive_epoch_key, compute_client_binding
    from src.pow.token import build_token
    k = derive_epoch_key(_MASTER_KEY, ts)
    binding = compute_client_binding("10.0.0.1", "ip-prefix")
    tokb = build_token(2, ts, 1, sel._scope_hash, binding, b"\x05" * 16, 5000,
                       sel._calibration_digest, b"", k)
    tb = base64url_encode_nopad(tokb)
    out = sel.verify_challenge((tb + ",AAAA").encode(), "10.0.0.1")
    assert out.reason == "wrong_backend"
    # wrong calibration digest
    tokc = build_token(1, ts, 1, sel._scope_hash, binding, b"\x06" * 16, 5000,
                       b"\xAA" * 16, b"", k)
    tbc = base64url_encode_nopad(tokc)
    assert sel.verify_challenge((tbc + ",AAAA").encode(), "10.0.0.1").reason == "wrong_calibration"


# --- native failure (20n) and verify exception (20x) via FakeBackend ---------

def _fake_selector(tmp_path, fake):
    fake.start()
    rec = make_hashcash_record_dict(backend_name=fake.name)
    cal = load_calibration(write_record(tmp_path, rec, name="fake_sel.json"),
                           backend=fake, allow_non_experimental=True)
    return StatelessPoWSelector(fake, cal, _MASTER_KEY, _logger(),
                                min_work_param=5000, max_work_param=5_000_000,
                                epoch_duration=1200, policy_version=1), cal


def _issue_and_build_redemption(sel, ip="10.0.0.1", escalation=10):
    issue = sel.issue_challenge(ip, escalation)
    # any 8-byte-ish solution; the fake backend ignores it
    sol = base64url_encode_nopad(b"\x01" * 8)
    return (issue.token_b64 + "," + sol).encode("ascii"), issue


def test_native_failure_step_20n(tmp_path):
    fake = FakeBackend(native_failure_class="native_unavailable")
    sel, cal = _fake_selector(tmp_path, fake)
    redemption, issue = _issue_and_build_redemption(sel)
    out = sel.verify_challenge(redemption, "10.0.0.1")
    assert out.accepted is False
    assert out.reason == "native_unavailable"
    snap = sel.get_metrics_snapshot()
    assert snap["backend_native_failure_total"] == 1
    assert snap["reject_invalid_solution_total"] == 0
    assert snap["backend_verify_exception_total"] == 0


def test_verify_exception_step_20x(tmp_path):
    fake = FakeBackend(raise_in_verify=True)
    sel, cal = _fake_selector(tmp_path, fake)
    redemption, issue = _issue_and_build_redemption(sel)
    out = sel.verify_challenge(redemption, "10.0.0.1")
    assert out.accepted is False
    assert out.reason == "backend_verify_exception"
    snap = sel.get_metrics_snapshot()
    assert snap["backend_verify_exception_total"] == 1
    assert snap["reject_invalid_solution_total"] == 0
    assert snap["backend_native_failure_total"] == 0


def test_hashcash_native_failure_stays_zero(tmp_path):
    sel, cal = _make_selector(tmp_path)
    issue = sel.issue_challenge("10.0.0.1", 10)
    # wrong solution -> invalid, not native failure
    sol = _failing_solution(issue, cal)
    out = sel.verify_challenge((issue.token_b64 + "," + sol).encode(), "10.0.0.1")
    assert out.accepted is False and out.reason == "target_not_met"
    snap = sel.get_metrics_snapshot()
    assert snap["backend_native_failure_total"] == 0
    assert snap["reject_invalid_solution_total"] == 1


# --- counter conservation ----------------------------------------------------

def test_counter_conservation(tmp_path):
    sel, cal = _make_selector(tmp_path)
    # one accept, one replay, one bad format, one wrong binding, one invalid
    issue = sel.issue_challenge("10.0.0.1", 10)
    redemption = _solve_for(issue, cal)
    sel.verify_challenge(redemption, "10.0.0.1")           # accept
    sel.verify_challenge(redemption, "10.0.0.1")           # replay
    sel.verify_challenge(b"bad", "10.0.0.1")               # bad_format
    issue2 = sel.issue_challenge("10.0.0.1", 10)
    red2 = _solve_for(issue2, cal)
    sel.verify_challenge(red2, "10.9.0.1")                 # wrong_binding
    issue3 = sel.issue_challenge("10.0.0.1", 10)
    badsol = base64url_encode_nopad((2 ** 63).to_bytes(8, "big"))
    sel.verify_challenge((issue3.token_b64 + "," + badsol).encode(), "10.0.0.1")  # invalid
    snap = sel.get_metrics_snapshot()
    total_reject = sum(v for k, v in snap.items()
                       if k.startswith("reject_") and k.endswith("_total"))
    lhs = (snap["solutions_accepted_total"] + total_reject
           + snap["backend_native_failure_total"] + snap["backend_verify_exception_total"])
    assert lhs == snap["solutions_received_total"]
    assert snap["tokens_issued_total"] == 3


# --- concurrency A: request correlation ---------------------------------------

def test_request_correlation_concurrent(tmp_path):
    sel, cal = _make_selector(tmp_path)
    n = 16
    issues = [sel.issue_challenge("10.0.0.1", 10) for _ in range(n)]
    redemptions = [_solve_for(iss, cal) for iss in issues]
    results = [None] * n
    barrier = _threading.Barrier(n)

    def worker(i):
        barrier.wait()
        results[i] = sel.verify_challenge(redemptions[i], "10.0.0.1")

    threads = [_threading.Thread(target=worker, args=(i,)) for i in range(n)]
    for t in threads:
        t.start()
    for t in threads:
        t.join(timeout=30)
        assert not t.is_alive()
    for i in range(n):
        assert results[i].accepted
        assert results[i].work_param == issues[i].work_param
    assert sel.get_metrics_snapshot()["solutions_accepted_total"] == n


def test_no_shared_last_challenge_attribute(tmp_path):
    sel, cal = _make_selector(tmp_path)
    assert not hasattr(sel, "last_challenge_t")


# --- concurrency B: replay race ----------------------------------------------

def test_replay_race_single_winner(tmp_path):
    sel, cal = _make_selector(tmp_path)
    issue = sel.issue_challenge("10.0.0.1", 10)
    redemption = _solve_for(issue, cal)
    n = 16
    results = [None] * n
    barrier = _threading.Barrier(n)

    def worker(i):
        barrier.wait()
        results[i] = sel.verify_challenge(redemption, "10.0.0.1")

    threads = [_threading.Thread(target=worker, args=(i,)) for i in range(n)]
    for t in threads:
        t.start()
    for t in threads:
        t.join(timeout=30)
        assert not t.is_alive()
    accepts = sum(1 for r in results if r.accepted)
    assert accepts == 1
    snap = sel.get_metrics_snapshot()
    assert snap["solutions_accepted_total"] == 1
    assert snap["reject_replay_total"] + snap["reject_consumed_race_total"] == n - 1


# --- selector HMAC enforcement (F-02) -----------------------------------------

def _redemption_with_tampered_token(sel, byte_index, ip="10.0.0.1"):
    issue = sel.issue_challenge(ip, 10)
    raw = bytearray(base64url_decode_nopad(issue.token_b64))
    raw[byte_index] ^= 0x01
    tampered = base64url_encode_nopad(bytes(raw))
    sol = base64url_encode_nopad(b"\x01" * 8)
    return (tampered + "," + sol).encode("ascii")


@pytest.mark.parametrize("byte_index", [123, 66, 74, 50])  # tag, work_param, calibration_digest, challenge_id
def test_selector_rejects_tampered_token_before_any_backend_call(tmp_path, byte_index):
    fake = FakeBackend()
    sel, cal = _fake_selector(tmp_path, fake)
    redemption = _redemption_with_tampered_token(sel, byte_index)
    fake.calls = {k: 0 for k in fake.calls}
    out = sel.verify_challenge(redemption, "10.0.0.1")
    assert out.accepted is False
    assert out.reason == "bad_hmac"
    assert out.work_param is None  # nothing authenticated
    snap = sel.get_metrics_snapshot()
    assert snap["reject_bad_hmac_total"] == 1
    assert snap["solutions_received_total"] == 1
    assert fake.calls == {"decode_solution": 0, "work_params": 0, "verify": 0, "solve": 0}
    assert snap["backend_verify_count"] == 0
    assert sel._replay_cache.entry_count() == 0


def test_selector_hmac_rejects_token_under_wrong_master_key(tmp_path):
    fake = FakeBackend()
    sel, cal = _fake_selector(tmp_path, fake)
    other = StatelessPoWSelector(fake, cal, b"\x07" * MASTER_KEY_SIZE, _logger(),
                                 min_work_param=5000, max_work_param=5_000_000,
                                 epoch_duration=1200, policy_version=1)
    issue = other.issue_challenge("10.0.0.1", 10)
    redemption = (issue.token_b64 + "," + base64url_encode_nopad(b"\x01" * 8)).encode()
    fake.calls = {k: 0 for k in fake.calls}
    out = sel.verify_challenge(redemption, "10.0.0.1")
    assert out.reason == "bad_hmac"
    assert sel.get_metrics_snapshot()["reject_bad_hmac_total"] == 1
    assert fake.calls["verify"] == 0 and fake.calls["decode_solution"] == 0


# --- epoch checks with an injected time_fn (F-02) ----------------------------

class _Clock:
    def __init__(self, t):
        self.t = float(t)

    def __call__(self):
        return self.t


def _epoch_selector(tmp_path, clock, accepted=3):
    fake = FakeBackend()
    fake.start()
    rec = make_hashcash_record_dict(backend_name=fake.name)
    cal = load_calibration(write_record(tmp_path, rec, name="epoch.json"),
                           backend=fake, allow_non_experimental=True)
    sel = StatelessPoWSelector(fake, cal, _MASTER_KEY, _logger(),
                               min_work_param=5000, max_work_param=5_000_000,
                               epoch_duration=10, accepted_epoch_count=accepted,
                               policy_version=1, time_fn=clock)
    return sel, fake


def _redemption(sel, ip="10.0.0.1"):
    issue = sel.issue_challenge(ip, 10)
    return (issue.token_b64 + "," + base64url_encode_nopad(b"\x01" * 8)).encode("ascii")


def test_epoch_current_and_previous_accepted_stale_rejected(tmp_path, monkeypatch):
    clock = _Clock(1000.0)  # epoch 100
    sel, fake = _epoch_selector(tmp_path, clock, accepted=3)
    derivations = []
    import src.pow.selector as selmod
    orig = selmod.derive_epoch_key
    monkeypatch.setattr(selmod, "derive_epoch_key",
                        lambda key, bucket: derivations.append(bucket) or orig(key, bucket))
    # token issued at epoch 100, redeemed in the same epoch: accepted
    r = _redemption(sel)
    assert sel.verify_challenge(r, "10.0.0.1").reason == "ok"
    # issued at 100, redeemed at epoch 102 (= current - (accepted-1)): still accepted
    r = _redemption(sel)
    clock.t = 1029.0
    assert sel.verify_challenge(r, "10.0.0.1").reason == "ok"
    # issued at 102, redeemed at 105 (exactly one epoch too old): stale
    r = _redemption(sel)
    clock.t = 1050.0
    derivations.clear()
    fake.calls = {k: 0 for k in fake.calls}
    out = sel.verify_challenge(r, "10.0.0.1")
    assert out.reason == "stale_epoch"
    assert derivations == []  # no key derivation for the cheap pre-filter rejection
    assert fake.calls["verify"] == 0
    snap = sel.get_metrics_snapshot()
    assert snap["reject_stale_epoch_total"] == 1
    assert snap["reject_future_epoch_total"] == 0
    assert snap["solutions_accepted_total"] == 2


def test_epoch_boundary_exact(tmp_path):
    clock = _Clock(1000.0)  # epoch 100
    sel, fake = _epoch_selector(tmp_path, clock, accepted=3)
    r = _redemption(sel)
    clock.t = 1029.999  # still epoch 102 -> accepted
    assert sel.verify_challenge(r, "10.0.0.1").reason == "ok"
    clock.t = 1000.0
    r = _redemption(sel)
    clock.t = 1030.0  # epoch 103 -> 100 < 103-2 -> stale
    assert sel.verify_challenge(r, "10.0.0.1").reason == "stale_epoch"


def test_epoch_future_rejected_without_key_derivation(tmp_path, monkeypatch):
    clock = _Clock(1000.0)
    sel, fake = _epoch_selector(tmp_path, clock, accepted=3)
    clock.t = 1010.0  # issue at epoch 101
    r = _redemption(sel)
    clock.t = 1000.0  # verify at epoch 100 -> token from the future
    derivations = []
    import src.pow.selector as selmod
    orig = selmod.derive_epoch_key
    monkeypatch.setattr(selmod, "derive_epoch_key",
                        lambda key, bucket: derivations.append(bucket) or orig(key, bucket))
    fake.calls = {k: 0 for k in fake.calls}
    out = sel.verify_challenge(r, "10.0.0.1")
    assert out.reason == "future_epoch"
    assert derivations == []
    assert fake.calls["verify"] == 0 and fake.calls["decode_solution"] == 0
    snap = sel.get_metrics_snapshot()
    assert snap["reject_future_epoch_total"] == 1
    assert snap["reject_stale_epoch_total"] == 0
    assert (snap["solutions_accepted_total"] + snap["reject_future_epoch_total"]
            == snap["solutions_received_total"])


# --- decode_solution boundary (F-06) -----------------------------------------

def test_decode_solution_unexpected_exception_is_bounded(tmp_path):
    fake = FakeBackend(decode_raises=RuntimeError("decoder crashed"))
    sel, cal = _fake_selector(tmp_path, fake)
    redemption, issue = _issue_and_build_redemption(sel)
    out = sel.verify_challenge(redemption, "10.0.0.1")  # must not raise
    assert out.accepted is False
    assert out.reason == "backend_verify_exception"
    assert out.backend_metrics["error_class"] == "backend_verify_exception"
    assert out.backend_metrics["exception"] == "RuntimeError"
    snap = sel.get_metrics_snapshot()
    assert snap["backend_verify_exception_total"] == 1
    assert snap["reject_bad_solution_format_total"] == 0
    assert snap["reject_invalid_solution_total"] == 0
    total_reject = sum(v for k, v in snap.items() if k.startswith("reject_") and k.endswith("_total"))
    assert (snap["solutions_accepted_total"] + total_reject + snap["backend_native_failure_total"]
            + snap["backend_verify_exception_total"] == snap["solutions_received_total"] == 1)
    assert fake.calls["verify"] == 0
    assert sel._replay_cache.entry_count() == 0  # challenge not consumed


def test_decode_solution_value_error_is_bad_solution_format(tmp_path):
    fake = FakeBackend(decode_raises=ValueError("malformed"))
    sel, cal = _fake_selector(tmp_path, fake)
    redemption, issue = _issue_and_build_redemption(sel)
    out = sel.verify_challenge(redemption, "10.0.0.1")
    assert out.reason == "bad_solution_format"
    snap = sel.get_metrics_snapshot()
    assert snap["reject_bad_solution_format_total"] == 1
    assert snap["backend_verify_exception_total"] == 0


# --- metrics snapshot under concurrency (F-17) --------------------------------

def test_metrics_snapshot_consistent_under_concurrency(tmp_path):
    sel, cal = _make_selector(tmp_path)
    stop = _threading.Event()
    errors = []
    snapshots = []

    def issuer():
        i = 0
        while not stop.is_set():
            try:
                iss = sel.issue_challenge("10.0.0.1", 10)
                sel.verify_challenge((iss.token_b64 + ",AAAA").encode(), "10.0.0.1")
                if i % 3 == 0:
                    sel.verify_challenge(b"bad", "10.0.0.1")
                i += 1
            except Exception as exc:  # pragma: no cover
                errors.append(exc)

    def sampler():
        while not stop.is_set():
            try:
                snapshots.append(sel.get_metrics_snapshot())
            except Exception as exc:  # pragma: no cover
                errors.append(exc)

    threads = [_threading.Thread(target=issuer) for _ in range(4)] + \
              [_threading.Thread(target=sampler) for _ in range(2)]
    for t in threads:
        t.start()
    _time.sleep(0.5)
    stop.set()
    for t in threads:
        t.join(timeout=10)
        assert not t.is_alive()
    assert errors == []
    assert snapshots
    prev_received = -1
    for snap in snapshots:
        assert all(isinstance(snap[k], int) and snap[k] >= 0
                   for k in snap if k.endswith("_total"))
        assert snap["replay_cache_entries"] >= 0
        total_reject = sum(v for k, v in snap.items() if k.startswith("reject_") and k.endswith("_total"))
        # every terminal counter is <= received (a call increments received first)
        assert (snap["solutions_accepted_total"] + total_reject
                + snap["backend_native_failure_total"]
                + snap["backend_verify_exception_total"]) <= snap["solutions_received_total"]
    final = sel.get_metrics_snapshot()
    total_reject = sum(v for k, v in final.items() if k.startswith("reject_") and k.endswith("_total"))
    assert (final["solutions_accepted_total"] + total_reject + final["backend_native_failure_total"]
            + final["backend_verify_exception_total"]) == final["solutions_received_total"]
