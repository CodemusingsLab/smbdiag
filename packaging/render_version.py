#!/usr/bin/env python3
"""Render a PyInstaller version-file from a template and a release tag.

Example:
    python packaging/render_version.py --template packaging/version.template.txt \
        --out version.txt --tag v1.2.3-beta.1 --name myapp --company "Acme Inc"

Tag handling:
    v1.2.3        -> FileVersion 1.2.3.0, ProductVersion 1.2.3
    1.2.3-beta.1  -> FileVersion 1.2.3.0, ProductVersion 1.2.3-beta.1
    v2            -> FileVersion 2.0.0.0, ProductVersion 2
"""
import argparse
import datetime
import re
import sys
from pathlib import Path


def parse_version(tag: str):
    """Return (4-int tuple, display string) from a tag like 'v1.2.3-beta.1'."""
    display = tag.strip().lstrip("vV")
    core = re.split(r"[-+]", display, maxsplit=1)[0]  # drop pre-release/build info
    nums = [int(n) for n in re.findall(r"\d+", core)][:4]
    if not nums:
        sys.exit(f"error: could not find a numeric version in tag '{tag}'")
    nums += [0] * (4 - len(nums))
    nums = [min(n, 65535) for n in nums]  # Windows version fields are 16-bit
    return nums, display


def main():
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--template", required=True)
    p.add_argument("--out", default="version.txt")
    p.add_argument("--tag", required=True, help="Release tag, e.g. v1.2.3")
    p.add_argument("--name", required=True, help="App/product name (also the EXE name)")
    p.add_argument("--company", default="")
    p.add_argument("--description", default="")
    p.add_argument("--copyright", default="")
    args = p.parse_args()

    nums, display = parse_version(args.tag)
    description = args.description.strip() or args.name
    copyright_text = args.copyright.strip() or (
        f"Copyright (C) {datetime.date.today().year} {args.company}".strip()
    )

    values = {
        "VERSION_TUPLE": ", ".join(str(n) for n in nums),
        "FILE_VERSION": ".".join(str(n) for n in nums),
        "PRODUCT_VERSION": display,
        "COMPANY": args.company,
        "DESCRIPTION": description,
        "INTERNAL_NAME": args.name,
        "ORIGINAL_FILENAME": f"{args.name}.exe",
        "PRODUCT_NAME": args.name,
        "COPYRIGHT": copyright_text,
    }

    with open(Path(args.template), 'r', encoding='UTF-8') as f:
        text = ''.join(line for line in f if not line.lstrip().startswith('#'))

    for key, val in values.items():
        # The numeric tuple is not inside quotes, so it must not be escaped.
        text = text.replace(f"@@{key}@@", val if key == "VERSION_TUPLE" else repr(val))

    leftover = re.findall(r"@@[A-Z_]+@@", text)
    if leftover:
        sys.exit(f"error: unreplaced placeholders in template: {sorted(set(leftover))}")

    Path(args.out).write_text(text, encoding="utf-8")
    print(f"Wrote {args.out} (FileVersion {values['FILE_VERSION']}, ProductVersion {display})")


if __name__ == "__main__":
    main()
