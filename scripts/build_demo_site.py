"""Publish the recording and the same curated measurements shown by /demo."""

import argparse
import os
import re
from pathlib import Path
from shutil import copyfile

from jinja2 import Environment, FileSystemLoader, StrictUndefined

from ai_devsecops.demo import load_demo


def build(output, previous_result_paths=()):
    repository = Path(__file__).resolve().parents[1]
    docs = repository / "docs"
    template = Environment(
        loader=FileSystemLoader(docs), autoescape=True, undefined=StrictUndefined
    ).get_template("demo-page.html.j2")
    html = template.render(demo=load_demo())
    output.mkdir(parents=True, exist_ok=False)
    for source in (
        docs / "media/demo.mp4",
        docs / "images/demo-preview.png",
        repository / "ai_devsecops/demo_data/package-runs.json",
    ):
        copyfile(source, output / source.name)
    (output / "index.html").write_text(html, encoding="utf-8")
    for name in previous_result_paths:
        if (
            not re.fullmatch(r"[a-z0-9][a-z0-9-]*\.json", name)
            or name == "package-runs.json"
        ):
            raise ValueError(f"Invalid former result filename: {name!r}")
        # A directory index is served as HTML even for a bookmark ending in .json.
        directory = output / name
        directory.mkdir()
        (directory / "index.html").write_text(
            '<!doctype html><html lang="ko"><meta charset="utf-8">'
            '<meta name="viewport" content="width=device-width, initial-scale=1">'
            '<meta http-equiv="refresh" content="0;url=../#results">'
            "<title>AI-DevSecOps 검증 결과</title>"
            '<a href="../#results">npm·Python 검증 결과 열기</a></html>',
            encoding="utf-8",
        )


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("output", type=Path, help="A new output directory")
    args = parser.parse_args()
    build(args.output, os.environ.get("DEMO_PREVIOUS_RESULT_PATHS", "").split())


if __name__ == "__main__":
    main()
