#!/usr/bin/env python3
"""Generate the fork's version.json from a CrossDesk x FN Connect release.

Unlike the upstream manifest, every download URL points at this fork's GitHub
release assets and the manifest is published as a versioned branch file
(gh-pages style) instead of a dedicated download server. Signing is skipped:
there is no Ed25519 update key for the fork, so desktop clients fall back to
the manual download page while still detecting newer releases.

Usage:
  update_fnconnect_manifest.py --tag fnconnect-v0.2.3 \
      --artifacts <dir with release assets> --output version.json
"""

import argparse
import datetime
import json
import re
import hashlib
from pathlib import Path

RELEASE_BASE = "https://github.com/youyoudezhuzhu/crossdesk/releases/download"

# Manifest platform key -> (asset filename pattern, version pattern).
ARTIFACTS = {
    "windows-x64": r"crossdesk-win-x64-v(?P<version>[0-9][0-9.\-]*)\.exe",
    "windows-x64-portable": r"crossdesk-win-x64-portable-v(?P<version>[0-9][0-9.\-]*)\.zip",
    "android-arm64": r"crossdesk-android-arm64-(?:debug-)?v(?P<version>[0-9][0-9.\-]*)\.apk",
}

BASE = r"[0-9]+(?:\.[0-9]+){1,3}"
VERSION_PATTERNS = (
    rf"(?P<base>{BASE})-(?P<patch>[0-9]+)-(?P<date>[0-9]{{8}})",
    rf"(?P<base>{BASE})-(?P<date>[0-9]{{8}})(?:-(?P<patch>[0-9]+))?",
    rf"(?P<base>{BASE})(?:-(?P<patch>[0-9]+))?",
)


def version_fields(version):
    version = version.removeprefix("v")
    for pattern in VERSION_PATTERNS:
        match = re.fullmatch(pattern, version)
        if match:
            return match.groupdict()
    raise ValueError(f"Invalid release version: {version}")


def version_info(version, fallback_date=None):
    fields = version_fields(version)
    version = version.removeprefix("v")
    date = fields.get("date")
    release_date = (datetime.datetime.strptime(date, "%Y%m%d").date().isoformat()
                    if date else fallback_date)
    if not release_date:
        raise ValueError(f"Release date is missing for {version}")
    return {"version": version, "releaseDate": release_date,
            "patch": int(fields.get("patch") or 0)}


def release_order(metadata):
    """Match client ordering: numeric components, then patch, never date."""
    version = metadata.get("version") or metadata.get("latest_version")
    if not version:
        return None
    fields = version_fields(version)
    numbers = tuple(int(part) for part in fields["base"].split("."))
    patch = int(fields.get("patch") or 0)
    return numbers + (0,) * (4 - len(numbers)) + (patch,)


def artifact_downloads(directory):
    downloads = {}
    for path in sorted(Path(directory).iterdir()):
        if not path.is_file():
            continue
        for key, pattern in ARTIFACTS.items():
            match = re.fullmatch(pattern, path.name)
            if not match:
                continue
            # Prefer a signed/normal APK over a debug one when both exist.
            if key in downloads and "debug-" in downloads[key]["filename"]:
                pass
            elif key in downloads:
                continue
            metadata = version_info(match.group("version"))
            with path.open("rb") as artifact:
                hasher = hashlib.sha256()
                for chunk in iter(lambda: artifact.read(65536), b""):
                    hasher.update(chunk)
                digest = hasher.hexdigest()
            downloads[key] = {"filename": path.name,
                              "version": metadata["version"],
                              "releaseDate": metadata["releaseDate"],
                              "size": path.stat().st_size, "sha256": digest}
            break
    if not downloads:
        raise ValueError("No supported release artifacts found")
    return downloads


def fill_urls(downloads, tag):
    for download in downloads.values():
        download["url"] = f"{RELEASE_BASE}/{tag}/{download.pop('filename')}"
    return downloads


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--tag", required=True)
    parser.add_argument("--artifacts", required=True, type=Path)
    parser.add_argument("--current", type=Path, default=None,
                        help="Existing version.json to merge into (optional)")
    parser.add_argument("--output", required=True, type=Path)
    args = parser.parse_args()

    downloads = artifact_downloads(args.artifacts)
    fill_urls(downloads, args.tag)

    current = {}
    if args.current and args.current.exists():
        current = json.loads(args.current.read_text(encoding="utf-8"))

    # The manifest reports one version per platform; desktop versions carry
    # their date suffix while Android/FN use the plain tag version.
    desktop_entry = downloads.get("windows-x64")
    result = dict(current)
    result.pop("platforms", None)
    result["downloads"] = {**current.get("downloads", {}), **downloads}
    if desktop_entry:
        metadata = version_info(desktop_entry["version"])
        result.update({**metadata, "latest_version": desktop_entry["version"],
                       "tagName": args.tag})

    current_order = release_order(current)
    new_order = release_order(result)
    if current_order is not None and new_order is not None and new_order < current_order:
        raise SystemExit(f"Refusing to publish {args.tag}: older than the current manifest")

    args.output.write_text(json.dumps(result, ensure_ascii=False, indent=2) + "\n",
                           encoding="utf-8")
    print(f"Wrote {args.output} for {args.tag}")


if __name__ == "__main__":
    main()
