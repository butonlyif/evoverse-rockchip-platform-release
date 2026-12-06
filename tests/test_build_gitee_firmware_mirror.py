import json

import pytest

from scripts.build_gitee_firmware_mirror import DEFAULT_KEEP, build_gitee_firmware_manifest


def full_manifest():
    def bundle(file, bytes_total, parts):
        return {
            "file": file,
            "bytes": bytes_total,
            "sha256": "a" * 64,
            "assets": [{"name": f"{file}.part{i:04d}", "bytes": b, "sha256": str(i) * 64}
                       for i, b in enumerate(parts)],
        }

    return {
        "schemaVersion": "1.0",
        "kind": "evoverse-platform-mirror-shards",
        "mirrorTag": "platform-development-2026.12.6-candidate.1",
        "sourceChannel": {"repository": "butonlyif/evoverse-rockchip-platform-release",
                          "tag": "platform-development-2026.12.6-candidate.1"},
        "assembly": "concatenate bundles[].assets[] in order",
        "bundles": [
            bundle("update.img", 24 * 3, [24, 24, 24]),
            bundle("sysroot.tar", 10, [10]),
            bundle("platform-development-release.json", 5, [5]),
            bundle("reassembly.json", 7, [7]),
            bundle("model-builder.tar", 24 * 2, [24, 24]),
            bundle("source-compliance.tar", 24, [24]),
        ],
    }


def test_default_keep_list_drops_builders_and_records_the_split():
    derived = build_gitee_firmware_manifest(full_manifest(), DEFAULT_KEEP)
    assert derived["kind"] == "evoverse-platform-mirror-shards"
    assert derived["mirrorTag"] == "platform-development-2026.12.6-candidate.1"
    assert [bundle["file"] for bundle in derived["bundles"]] == [
        "update.img", "sysroot.tar", "platform-development-release.json", "reassembly.json"]
    # Shard references are carried over byte-for-byte, not re-sliced.
    original = {bundle["file"]: bundle for bundle in full_manifest()["bundles"]}
    for bundle in derived["bundles"]:
        assert bundle["assets"] == original[bundle["file"]]["assets"]
        assert bundle["sha256"] == original[bundle["file"]]["sha256"]
    assert derived["scope"]["set"] == "firmware-minimal"
    assert derived["scope"]["droppedAssets"] == ["model-builder.tar", "source-compliance.tar"]


def test_missing_keep_list_file_fails_closed():
    manifest = full_manifest()
    manifest["bundles"] = [bundle for bundle in manifest["bundles"]
                           if bundle["file"] != "sysroot.tar"]
    with pytest.raises(ValueError, match="sysroot.tar"):
        build_gitee_firmware_manifest(manifest, DEFAULT_KEEP)


def test_rejects_non_shard_manifest_kind():
    manifest = full_manifest()
    manifest["kind"] = "evoverse-platform-index"
    with pytest.raises(ValueError, match="not a shard manifest"):
        build_gitee_firmware_manifest(manifest, DEFAULT_KEEP)


def test_cli_writes_derived_manifest_and_reports_dropped(tmp_path, capsys):
    input_path = tmp_path / "publish-manifest.json"
    output_path = tmp_path / "gitee-firmware-manifest.json"
    input_path.write_text(json.dumps(full_manifest()), encoding="utf-8")
    from scripts.build_gitee_firmware_mirror import main
    exit_code = main_with_args(["--shards-manifest", str(input_path), "--out", str(output_path)])
    assert exit_code == 0
    derived = json.loads(output_path.read_text(encoding="utf-8"))
    assert [bundle["file"] for bundle in derived["bundles"]] == list(DEFAULT_KEEP)
    assert "model-builder.tar" in capsys.readouterr().out


def main_with_args(argv):
    import sys
    from scripts.build_gitee_firmware_mirror import main
    old = sys.argv
    sys.argv = ["build_gitee_firmware_mirror.py", *argv]
    try:
        return main()
    finally:
        sys.argv = old
