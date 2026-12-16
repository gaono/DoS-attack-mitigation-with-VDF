"""Campaign fixes, stage 4 (F-28): the validator flags a run in which a legitimate client's Phase B
proofs fail verification (invalid_vdf). An honest client never produces an invalid proof, so such
verdicts are a client defect, not the defense denying a legitimate user (FPR-B). The owner's
choice is a flag (LEGIT_INVALID_VDF), never a VOID; a legit host record carries its count when
there is one (absent otherwise, so runs without them report exactly as before)."""

import json
import pathlib
import sys

import pytest

HERE = pathlib.Path(__file__).resolve().parent
PROJECT_ROOT = HERE.parents[1]
for _path in (PROJECT_ROOT, PROJECT_ROOT / "tests" / "experiments"):
    if str(_path) not in sys.path:
        sys.path.insert(0, str(_path))

import test_seed_validator as tsv  # noqa: E402

vsr = tsv.vsr
_restore_validator_paths = tsv._restore_validator_paths     # make_run repoints the validator
LEGIT_IP = "10.151.0.101"
ATTACKER_IP = "10.152.0.101"


def run_with_invalid(tmp_path, *, legit_denied=0, attacker_denied=0, reason="invalid_vdf"):
    legit = [tsv.row("vdf", "completed_denied" if i < legit_denied else "completed_redeemed", i=i)
             for i in range(tsv.LEGIT_N)]
    kwargs = {"legit": legit}
    if attacker_denied:
        kwargs["attackers"] = {"attacker-1-w1": [
            tsv.row("vdf", "completed_denied" if i < attacker_denied else "completed_redeemed",
                    i=i) for i in range(4)]}
    rd = tsv.make_run(tmp_path, **kwargs)

    def name_reason(rows):
        for r in rows:
            if r.get("result") == "invalid":
                r["reason"] = reason
    tsv.edit_jsonl(rd / "phase_b_verdicts.jsonl", name_reason)
    return vsr.validate(str(rd), "attack")


def flags(out, code="LEGIT_INVALID_VDF"):
    return [f for f in out["report"].get("flags", []) if f["code"] == code]


def host(out, ip):
    (h,) = [h for h in out["report"]["hosts"] if h["ip"] == ip]
    return h


def test_a_legit_host_with_invalid_vdf_verdicts_is_flagged(tmp_path):
    out = run_with_invalid(tmp_path, legit_denied=3)
    (flag,) = flags(out)
    assert flag["detail"].startswith(f"legit-1 ({LEGIT_IP}): 3 Phase B verdict(s) of this legit "
                                     f"host failed verification (invalid_vdf)")
    assert host(out, LEGIT_IP)["invalid_vdf"] == 3
    assert "LEGIT_INVALID_VDF" not in {v["reason_code"] for v in out["void_reasons"]}


def test_a_legit_host_with_only_valid_proofs_is_not_flagged(tmp_path):
    out = run_with_invalid(tmp_path)
    assert out["structured_status"] == "RUN_VALID", out["void_reasons"]
    assert flags(out) == [] and "invalid_vdf" not in host(out, LEGIT_IP)


def test_an_attackers_invalid_proofs_are_not_flagged(tmp_path):
    out = run_with_invalid(tmp_path, attacker_denied=2)
    assert flags(out) == []
    assert "invalid_vdf" not in host(out, ATTACKER_IP)


def test_another_rejection_reason_is_not_flagged(tmp_path):
    out = run_with_invalid(tmp_path, legit_denied=2, reason="stale_epoch")
    assert flags(out) == [] and "invalid_vdf" not in host(out, LEGIT_IP)
    assert host(out, LEGIT_IP)["server"]["verdicts"]["invalid_by_reason"] == {"stale_epoch": 2}
