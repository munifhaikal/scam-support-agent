"""Unit tests for StageEngine (SP-URS-004 Annex A6 promotion, demotion, ceilings, kill switch)."""
import pytest

from policy_loader import load_policy
from stages import MAX_STAGE_BY_ACTION, StageEngine, TRACKED_ACTIONS


@pytest.fixture
def policy():
    return load_policy()


def test_all_actions_start_in_shadow(policy, tmp_path):
    engine = StageEngine(policy, state_path=tmp_path / "stages.json")
    exported = engine.export_stages()
    assert set(exported.keys()) == set(TRACKED_ACTIONS)
    for aid in TRACKED_ACTIONS:
        assert exported[aid]["stage"] == "shadow"
        assert exported[aid]["cases"] == 0


def test_promotion_boundaries_199_vs_200_and_945_vs_950(policy, tmp_path):
    engine = StageEngine(policy, state_path=tmp_path / "stages.json")

    # 199 agreed cases -> must NOT promote
    for i in range(199):
        tr = engine.record_outcome("A-04", agreed=True, critical=False, event_id=f"e1:{i}")
        assert tr is None
    assert engine.get_stage("A-04") == "shadow"

    # 200th case agreed -> 100% >= 95% -> promotes shadow -> approval
    tr = engine.record_outcome("A-04", agreed=True, critical=False, event_id="e1:199")
    assert tr is not None
    assert tr["from_stage"] == "shadow"
    assert tr["to_stage"] == "approval"
    assert engine.get_stage("A-04") == "approval"

    # Fresh engine: 189/200 = 94.5% -> must NOT promote
    eng2 = StageEngine(policy, state_path=tmp_path / "stages2.json")
    for i in range(200):
        eng2.record_outcome("A-04", agreed=(i < 189), critical=False, event_id=f"e2:{i}")
    assert eng2.get_stage("A-04") == "shadow"

    # Fresh engine: 190/200 = 95.0% -> promotes shadow -> approval
    eng3 = StageEngine(policy, state_path=tmp_path / "stages3.json")
    for i in range(200):
        eng3.record_outcome("A-04", agreed=(i < 190), critical=False, event_id=f"e3:{i}")
    assert eng3.get_stage("A-04") == "approval"

    # Second 200 cases at >= 95% -> promotes approval -> autonomous
    for i in range(200):
        eng3.record_outcome("A-04", agreed=True, critical=False, event_id=f"e3b:{i}")
    assert eng3.get_stage("A-04") == "autonomous"


def test_critical_disagreement_blocks_promotion(policy):
    engine = StageEngine(policy)
    for i in range(199):
        engine.record_outcome("A-04", agreed=True, critical=False, event_id=f"c:{i}")
    engine.record_outcome("A-04", agreed=False, critical=True, event_id="c:199")
    assert engine.get_stage("A-04") == "shadow"


def test_demotion_3pct_vs_above_and_immediate_critical(policy):
    engine = StageEngine(policy)
    engine.override_stage("A-04", "autonomous", actor="CCO", reason="test")
    assert engine.get_stage("A-04") == "autonomous"

    # 3 errors in 100 cases = 3.0% -> stays autonomous
    for i in range(100):
        tr = engine.record_outcome("A-04", agreed=(i >= 3), critical=False, event_id=f"d1:{i}")
        assert tr is None
    assert engine.get_stage("A-04") == "autonomous"

    # Next 100 cases with 4 errors = 4.0% -> demotes autonomous -> approval
    demoted = None
    for i in range(100):
        tr = engine.record_outcome("A-04", agreed=(i >= 4), critical=False, event_id=f"d2:{i}")
        if tr:
            demoted = tr
    assert demoted is not None
    assert demoted["from_stage"] == "autonomous"
    assert demoted["to_stage"] == "approval"
    assert engine.get_stage("A-04") == "approval"

    # 1 critical failure demotes immediately (even with 1 sample)
    tr_crit = engine.record_outcome("A-04", agreed=False, critical=True, event_id="d3:0")
    assert tr_crit is not None
    assert tr_crit["from_stage"] == "approval"
    assert tr_crit["to_stage"] == "shadow"
    assert engine.get_stage("A-04") == "shadow"


def test_catalogue_ceilings_and_override_rejection(policy):
    engine = StageEngine(policy)
    for aid in ("A-05", "A-06", "A-07", "A-08"):
        assert MAX_STAGE_BY_ACTION[aid] == "approval"
        # Promote to approval (200 agreed)
        for i in range(200):
            engine.record_outcome(aid, agreed=True, critical=False, event_id=f"p1:{aid}:{i}")
        assert engine.get_stage(aid) == "approval"
        # Next 200 agreed MUST stay at approval, never autonomous
        for i in range(200):
            engine.record_outcome(aid, agreed=True, critical=False, event_id=f"p2:{aid}:{i}")
        assert engine.get_stage(aid) == "approval"
        with pytest.raises(ValueError):
            engine.override_stage(aid, "autonomous", actor="admin", reason="invalid")


def test_kill_switch_and_event_dedup(policy):
    engine = StageEngine(policy)
    engine.override_stage("A-04", "autonomous", actor="CCO", reason="test")
    engine.override_stage("A-03", "approval", actor="CCO", reason="test")

    # dry_run leaves stages unchanged
    res, trs = engine.activate_kill_switch(dry_run=True)
    assert res == {"ok": True}
    assert trs == []
    assert engine.get_stage("A-04") == "autonomous"

    # real activation moves everything to shadow immediately
    res, trs = engine.activate_kill_switch(dry_run=False)
    assert res == {"ok": True}
    assert len(trs) == len(TRACKED_ACTIONS)
    assert engine.get_stage("A-04") == "shadow"
    assert engine.get_stage("A-03") == "shadow"

    # Event deduplication: duplicate event_id ignored
    eng2 = StageEngine(policy)
    eng2.record_outcome("A-04", agreed=True, critical=False, event_id="dup-1")
    eng2.record_outcome("A-04", agreed=True, critical=False, event_id="dup-1")
    assert eng2.export_stages()["A-04"]["total_cases"] == 1
