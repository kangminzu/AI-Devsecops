"""Package only the checked-in demonstration source. Never execute it on the host."""

import argparse
import zipfile
from pathlib import Path


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--output", type=Path, default=Path("output/demo/source.zip"))
    args = parser.parse_args()
    source = Path(__file__).resolve().parents[1] / "examples" / "npm-demo"
    names = ["package.json", "package-lock.json", "build.cjs", "server.cjs", "test.cjs"]
    args.output.parent.mkdir(parents=True, exist_ok=True)
    with zipfile.ZipFile(args.output, "w", compression=zipfile.ZIP_DEFLATED) as archive:
        for name in names:
            info = zipfile.ZipInfo(name, date_time=(2026, 11, 21, 0, 0, 0))
            info.external_attr = 0o100644 << 16
            archive.writestr(info, (source / name).read_bytes())
    print(args.output)


if __name__ == "__main__":
    main()
