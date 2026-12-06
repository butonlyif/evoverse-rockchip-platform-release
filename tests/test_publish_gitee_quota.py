import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from scripts.publish_gitee_shards import DEFAULT_QUOTA_BYTES, parse_args, quota_blocker


def test_quota_blocker_silent_under_quota():
    assert quota_blocker(596_350_572, DEFAULT_QUOTA_BYTES) is None


def test_quota_blocker_fails_closed_above_quota_with_actionable_message():
    msg = quota_blocker(3_532_000_000, DEFAULT_QUOTA_BYTES)
    assert msg is not None
    assert "3532000000" in msg          # the planned size
    assert "1073741824" in msg          # the quota
    assert "build_gitee_firmware_mirror" in msg   # the shrink-the-set escape hatch
    assert "GITEE_QUOTA_BYTES" in msg   # the explicit-raise escape hatch


def test_parse_args_accepts_quota_bytes():
    opts = parse_args(["--shards-manifest", "m", "--assets-dir", "a", "--tag", "t",
                       "--quota-bytes", "5000"])
    assert opts["quota_bytes"] == 5000


def test_exact_quota_passes():
    assert quota_blocker(DEFAULT_QUOTA_BYTES, DEFAULT_QUOTA_BYTES) is None


def test_parse_args_defaults_to_zero_env_override_semantics():
    opts = parse_args(["--shards-manifest", "m", "--assets-dir", "a", "--tag", "t"])
    assert opts["quota_bytes"] == 0  # 0 = use GITEE_QUOTA_BYTES env, else the 1 GiB default
