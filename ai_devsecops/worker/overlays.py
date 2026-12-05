"""Writable runtime data with immutable existing source entries."""

import shutil

from .inventory import regular_bytes


def prepare_overlays(root, control, contract):
    overlays, protected = {}, {}
    directories = [*contract.runtime_write_paths, *contract.runtime_data_paths]
    for i, name in enumerate([*directories, *contract.runtime_write_files]):
        src, overlay = root / name, control / str(i)
        if not src.resolve().is_relative_to(root) or src.is_symlink():
            raise ValueError("쓰기 경로가 빌드 산출물 밖을 가리킵니다: " + name)
        if name in directories:
            if any(f.is_symlink() for f in src.rglob("*")):
                raise ValueError("실행 데이터 경로에 링크가 있습니다: " + name)
            if name in contract.runtime_write_paths and any(
                f.suffix in {".js", ".mjs", ".cjs", ".ts", ".node", ".so"}
                or f.name in {"package.json", "package-lock.json"}
                for f in src.rglob("*")
            ):
                raise ValueError("쓰기 경로에 코드가 있습니다: " + name)
            shutil.copytree(src, overlay)
            if name in contract.runtime_data_paths:
                entries = sorted(src.iterdir())
                if len(entries) > 256:
                    raise ValueError("보호할 데이터 디렉터리 항목 수 초과")
                for entry in entries:
                    protected[entry.relative_to(root).as_posix()] = entry
        elif src.is_file():
            overlay.write_bytes(regular_bytes(src))
        else:
            overlay.touch()
        for entry in [overlay, *overlay.rglob("*")]:
            entry.chmod(0o777 if entry.is_dir() else 0o666)
        overlays[name] = overlay
    return overlays, protected
