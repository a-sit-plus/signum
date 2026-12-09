#!/usr/bin/env python3
"""Documentation snippet checker for Signum.

Enforces that the manual contains no verbatim code: every fence in docs/docs/*.md consists solely of
pymdownx.snippets include lines that point at named regions in the current examples or the standalone legacy build.

Usage:
    python3 -I docs/tools/check_docs_snippets.py [--root DIR] [--strict] [--sync-readme]

Without --strict, violations are reported but the exit code is 0 (report-only mode). The Gradle task
checkDocsSnippets passes --strict unless -Psignum.docs.strictSnippets=false is given.
--sync-readme rewrites the README fence between the readme-slice markers from region `readme-slice` before checking.
Standard library only.
"""

from __future__ import annotations

import argparse
import re
import sys
from dataclasses import dataclass, field
from pathlib import Path
from posixpath import normpath

EXAMPLES_SEGMENT = "at/asitplus/signum/examples/"
LEGACY_SEGMENT = "at/asitplus/signum/legacy/"
LEGACY_BUILD = Path("docs/migration-legacy")
START_RE = re.compile(r"^\s*//\s*--8<--\s*\[start:([A-Za-z0-9_.-]+)\]\s*$")
END_RE = re.compile(r"^\s*//\s*--8<--\s*\[end:([A-Za-z0-9_.-]+)\]\s*$")
INCLUDE_RE = re.compile(r'^\s*--8<--\s+"([^"]+)"\s*$')
FENCE_RE = re.compile(r"^(\s*)(`{3,}|~{3,})(.*)$")
ANNOTATION_RE = re.compile(r"\(\d+\)!")
LIST_ITEM_RE = re.compile(r"^(\s*)\d+\.\s")
README_START = "<!-- readme-slice:start -->"
README_END = "<!-- readme-slice:end -->"
README_REGION = "readme-slice"
SKIP_PAGES = {"CHANGELOG.md"}
SKIP_DIR_PARTS = {"build", ".gradle", ".claude", ".kotlin", "node_modules"}


@dataclass
class Region:
    id: str
    file: Path  # relative to repo root
    source_root: Path  # relative to repo root, e.g. indispensable/src/commonTest/kotlin
    lines: list[str] = field(default_factory=list)

    @property
    def rel_to_root(self) -> str:
        return self.file.relative_to(self.source_root).as_posix()

    @property
    def is_example(self) -> bool:
        return is_example_file(self.file, self.source_root)

    def text(self) -> str:
        body = [l for l in self.lines if not START_RE.match(l) and not END_RE.match(l)]
        indents = [len(l) - len(l.lstrip()) for l in body if l.strip()]
        cut = min(indents) if indents else 0
        return "\n".join(l[cut:] if l.strip() else "" for l in body).strip("\n")


class Report:
    def __init__(self) -> None:
        self.errors: list[str] = []

    def error(self, where: str, msg: str) -> None:
        self.errors.append(f"{where}: {msg}")


def source_roots(root: Path) -> list[Path]:
    roots = []
    for kotlin_dir in (*root.glob("*/src/*/kotlin"), *(root / LEGACY_BUILD).glob("src/*/kotlin")):
        if any(part in SKIP_DIR_PARTS for part in kotlin_dir.relative_to(root).parts):
            continue
        roots.append(kotlin_dir.relative_to(root))
    return sorted(roots)


def is_example_file(file: Path, source_root: Path) -> bool:
    prefix = LEGACY_SEGMENT if source_root.is_relative_to(LEGACY_BUILD) else EXAMPLES_SEGMENT
    return file.relative_to(source_root).as_posix().startswith(prefix)


def collect_regions(root: Path, report: Report) -> tuple[dict[str, Region], set[Path]]:
    regions: dict[str, Region] = {}
    example_roots: set[Path] = set()
    for src_root in source_roots(root):
        for kt in sorted((root / src_root).rglob("*.kt")):
            rel = kt.relative_to(root)
            if is_example_file(rel, src_root):
                example_roots.add(src_root)
            open_regions: dict[str, Region] = {}
            for no, line in enumerate(kt.read_text(encoding="utf-8").splitlines(), 1):
                if m := START_RE.match(line):
                    rid = m.group(1)
                    if rid in regions or rid in open_regions:
                        report.error(f"{rel}:{no}", f"duplicate region id '{rid}'")
                    open_regions[rid] = Region(rid, rel, src_root)
                for r in open_regions.values():
                    r.lines.append(line)
                if m := END_RE.match(line):
                    rid = m.group(1)
                    r = open_regions.pop(rid, None)
                    if r is None:
                        report.error(f"{rel}:{no}", f"end marker without start for '{rid}'")
                    else:
                        regions.setdefault(rid, r)
            for rid in open_regions:
                report.error(str(rel), f"region '{rid}' is never closed")
    return regions, example_roots


def mkdocs_base_paths(root: Path) -> list[str]:
    text = (root / "docs/mkdocs.yml").read_text(encoding="utf-8")
    m = re.search(r"pymdownx\.snippets:\s*\n((?:\s{6,}.*\n)+)", text)
    if not m:
        return []
    block = m.group(1)
    paths = re.findall(r"^\s*-\s*(\S+)\s*$", block, re.M)
    return [normpath(f"docs/{p}") for p in paths]


def resolve_include(target: str, regions: dict[str, Region]) -> tuple[str, str | None]:
    path, _, rid = target.rpartition(":") if re.search(r":[A-Za-z0-9_.-]+$", target) else (target, "", "")
    return (path, rid or None)


def check_annotations(where: str, text: str, after: list[str], report: Report) -> None:
    markers = len(ANNOTATION_RE.findall(text))
    if markers == 0:
        return
    items = 0
    indent = None
    for line in after:
        if not line.strip():
            if items:
                continue
            continue
        m = LIST_ITEM_RE.match(line)
        if m and (indent is None or len(m.group(1)) == indent):
            indent = len(m.group(1))
            items += 1
            continue
        if items and indent is not None and (len(line) - len(line.lstrip())) > indent:
            continue  # continuation of a list item
        break
    if items != markers:
        report.error(where, f"{markers} annotation marker(s) but {items} numbered annotation item(s) after the fence")


def check_pages(root: Path, regions: dict[str, Region], report: Report) -> set[str]:
    referenced: set[str] = set()
    for page in sorted((root / "docs/docs").glob("*.md")):
        if page.name in SKIP_PAGES:
            continue
        rel = page.relative_to(root)
        lines = page.read_text(encoding="utf-8").splitlines()
        i = 0
        while i < len(lines):
            m = FENCE_RE.match(lines[i])
            if not m:
                i += 1
                continue
            indent, ticks = m.group(1), m.group(2)
            start = i
            i += 1
            body: list[tuple[int, str]] = []
            while i < len(lines) and not re.match(rf"^\s*{re.escape(ticks[0])}{{{len(ticks)},}}\s*$", lines[i]):
                body.append((i + 1, lines[i]))
                i += 1
            fence_text = []
            verbatim = sum(1 for _, line in body if line.strip() and not INCLUDE_RE.match(line))
            if verbatim:
                lang = m.group(3).strip() or "plain"
                report.error(f"{rel}:{start + 1}", f"verbatim {lang} fence ({verbatim} line(s)); only --8<-- includes are allowed")
            for no, line in body:
                if not line.strip():
                    continue
                inc = INCLUDE_RE.match(line)
                if not inc:
                    continue
                path, rid = resolve_include(inc.group(1), regions)
                if rid is None:
                    report.error(f"{rel}:{no}", f"include '{inc.group(1)}' has no region id")
                    continue
                region = regions.get(rid)
                if region is None:
                    report.error(f"{rel}:{no}", f"unknown region '{rid}'")
                    continue
                if not region.is_example:
                    report.error(f"{rel}:{no}", f"include '{inc.group(1)}' is outside the current and legacy examples")
                if region.rel_to_root != path:
                    report.error(f"{rel}:{no}", f"region '{rid}' lives in {region.rel_to_root}, not {path}")
                referenced.add(rid)
                fence_text.append(region.text())
            check_annotations(f"{rel}:{start + 1}", "\n".join(fence_text), lines[i + 1:], report)
            i += 1
    return referenced


def readme_fence(region: Region) -> str:
    # Material annotation markers mean nothing on GitHub, so the README gets the code without them. A marker renders four
    # columns wide, so an annotated line is indented four spaces less in the source (see DEVELOPMENT.md); the four spaces
    # go back in its place, and the block is dedented again.
    lines = re.sub(r"/\*\s*\(\d+\)!\s*\*/ ?", "    ", region.text()).split("\n")
    indents = [len(l) - len(l.lstrip()) for l in lines if l.strip()]
    cut = min(indents) if indents else 0
    code = "\n".join(l[cut:] if l.strip() else "" for l in lines)
    return f"{README_START}\n```kotlin\n{code}\n```\n{README_END}"


def check_readme(root: Path, regions: dict[str, Region], report: Report, sync: bool) -> bool:
    readme = root / "README.md"
    text = readme.read_text(encoding="utf-8")
    region = regions.get(README_REGION)
    has_markers = README_START in text and README_END in text
    if sync and has_markers and region:
        pattern = re.compile(re.escape(README_START) + r".*?" + re.escape(README_END), re.S)
        new = pattern.sub(lambda _: readme_fence(region), text)
        if new != text:
            readme.write_text(new, encoding="utf-8")
            text = new
            print(f"synced README.md from region '{README_REGION}' ({region.file})")
    outside = re.sub(re.escape(README_START) + r".*?" + re.escape(README_END), "", text, flags=re.S)
    in_fence = False
    for no, line in enumerate(outside.splitlines(), 1):
        if FENCE_RE.match(line):
            if not in_fence:
                report.error(f"README.md:~{no}", "code fence outside the generated readme-slice block")
            in_fence = not in_fence
    if has_markers:
        if region is None:
            report.error("README.md", f"readme-slice markers present but region '{README_REGION}' does not exist")
        elif readme_fence(region) not in text:
            report.error("README.md", f"readme-slice block differs from region '{README_REGION}' (run syncReadmeSnippets)")
        return True
    return False


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--root", type=Path, default=Path(__file__).resolve().parents[2])
    ap.add_argument("--strict", action="store_true", help="exit non-zero on violations")
    ap.add_argument("--sync-readme", action="store_true", help="regenerate the README readme-slice block first")
    args = ap.parse_args()
    root: Path = args.root.resolve()
    report = Report()

    regions, example_roots = collect_regions(root, report)
    base_paths = set(mkdocs_base_paths(root))
    for src_root in sorted(example_roots):
        if src_root.as_posix() not in base_paths:
            report.error("docs/mkdocs.yml", f"examples source root {src_root} missing from pymdownx.snippets base_path")

    referenced = check_pages(root, regions, report)
    if check_readme(root, regions, report, args.sync_readme):
        referenced.add(README_REGION)

    for rid, region in sorted(regions.items()):
        if region.is_example and rid not in referenced:
            report.error(str(region.file), f"region '{rid}' is not used by any page")

    example_regions = sum(1 for r in regions.values() if r.is_example)
    print(f"check_docs_snippets: {example_regions} example region(s), {len(referenced)} referenced, "
          f"{len(report.errors)} violation(s) [{'strict' if args.strict else 'report-only'}]")
    for e in report.errors:
        print(f"  - {e}")
    return 1 if (args.strict and report.errors) else 0


if __name__ == "__main__":
    sys.exit(main())
