#!/usr/bin/env python3
"""Derive the firmware-minimal Gitee mirror manifest from the full shard set.

P-10 closure (2026-12-06): the full candidate asset set (~3.5 GB with the AI
application builder containers) exceeds the Gitee attachment quota (1 GB per
repository), and the GitHub-runner -> Gitee attachment path has failed four
times on large shards (HTTP 0 after ~10 minutes). The publishable Gitee mirror
is therefore the firmware-minimal set: the flashable image, the sysroot and
the signed metadata. This script filters the shards/publish-manifest.json
produced by scripts/shard_assets.py -- the shard files themselves are reused
byte-for-byte (names/digests are carried over, nothing is re-sliced) -- and
emits a manifest consumable by scripts/publish_gitee_shards.py.

Fail-closed contract:
- every whitelisted file must exist in the input manifest (a renamed asset
  must fail the publish loudly, never shrink the mirror silently);
- the dropped set is recorded under "scope".droppedAssets so the evidence
  artifact shows exactly what stayed GitHub-only.

Usage:
    python -m scripts.build_gitee_firmware_mirror \
        --shards-manifest shards/publish-manifest.json \
        --out shards/gitee-firmware-manifest.json \
        [--keep update.img,sysroot.tar,platform-development-release.json,reassembly.json]
"""

import argparse
import json
import sys

DEFAULT_KEEP = ("update.img", "sysroot.tar",
                "platform-development-release.json", "reassembly.json")
SUPPORTED_KINDS = ("evoverse-platform-mirror-shards",)


def build_gitee_firmware_manifest(manifest: dict, keep: "tuple[str, ...]") -> dict:
    if manifest.get("kind") not in SUPPORTED_KINDS:
        raise ValueError(f"manifest kind {manifest.get('kind')!r} is not a shard manifest")
    bundles_by_file = {bundle["file"]: bundle for bundle in manifest.get("bundles", [])}
    missing = [name for name in keep if name not in bundles_by_file]
    if missing:
        raise ValueError(
            "firmware-minimal keep-list files missing from the shard manifest: "
            + ", ".join(missing)
            + " - the mirror would silently shrink; fail the publish instead")
    kept_bundles = [bundles_by_file[name] for name in keep]
    dropped = sorted(name for name in bundles_by_file if name not in keep)
    derived = {
        "schemaVersion": "1.0",
        "kind": "evoverse-platform-mirror-shards",
        "mirrorTag": manifest["mirrorTag"],
        "sourceChannel": manifest.get("sourceChannel", {}),
        "scope": {
            "set": "firmware-minimal",
            "keepList": list(keep),
            "droppedAssets": dropped,
            "reason": (
                "Gitee attachment quota is 1 GB per repository and the full asset set "
                "exceeds it (AI builder containers + source compliance stay GitHub-only); "
                "the GitHub-runner -> Gitee attachment path has also failed repeatedly on "
                "large shards. Shard files are reused byte-for-byte from the full "
                "shard_assets output; only the manifest is filtered."),
        },
        "assembly": manifest.get(
            "assembly",
            "concatenate bundles[].assets[] in order; sha256(concat) == bundles[].sha256; do not trust filenames"),
        "bundles": kept_bundles,
    }
    return derived


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--shards-manifest", required=True)
    parser.add_argument("--out", required=True)
    parser.add_argument("--keep", default=",".join(DEFAULT_KEEP),
                        help="comma-separated bundle files to mirror (default: firmware essentials)")
    args = parser.parse_args()
    with open(args.shards_manifest, encoding="utf-8") as fh:
        manifest = json.load(fh)
    keep = tuple(name.strip() for name in args.keep.split(",") if name.strip())
    if not keep:
        print("build-gitee-firmware-mirror: --keep resolved to an empty set", file=sys.stderr)
        return 1
    try:
        derived = build_gitee_firmware_manifest(manifest, keep)
    except ValueError as error:
        print(f"build-gitee-firmware-mirror: {error}", file=sys.stderr)
        return 1
    with open(args.out, "w", encoding="utf-8") as fh:
        json.dump(derived, fh, sort_keys=True, separators=(",", ":"))
        fh.write("\n")
    total = sum(bundle["bytes"] for bundle in derived["bundles"])
    parts = sum(len(bundle["assets"]) for bundle in derived["bundles"])
    print(f"gitee-firmware-manifest: {len(derived['bundles'])} files, {parts} shards, "
          f"{total} bytes; dropped (GitHub-only): {', '.join(derived['scope']['droppedAssets']) or '(none)'}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
