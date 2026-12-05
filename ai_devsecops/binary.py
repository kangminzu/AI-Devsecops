"""Offline inventory of native headers, imports and function symbols."""

import json
import sys
from importlib.metadata import version
from itertools import islice
from pathlib import Path


def inspect(path):
    with path.open("rb") as stream:
        magic = stream.read(4)
    symbols, libs = [], []
    if magic == b"\x7fELF":
        from elftools.elf.elffile import ELFFile
        from elftools.elf.sections import SymbolTableSection

        tool, kind = "pyelftools", "ELF"
        with path.open("rb") as stream:
            elf = ELFFile(stream)
            arch = elf.get_machine_arch()
            for sec in elf.iter_sections():
                if sec.name == ".dynamic":
                    libs.extend(tag.needed for tag in sec.iter_tags("DT_NEEDED"))
                if isinstance(sec, SymbolTableSection):
                    for sym in islice(sec.iter_symbols(), 100000):
                        if (
                            sym.name
                            and sym["st_info"]["type"] == "STT_FUNC"
                            and len(symbols) < 2048
                        ):
                            symbols.append(sym.name)
    elif magic[:2] == b"MZ":
        import pefile

        tool, kind = "pefile", "PE"
        pe = pefile.PE(str(path), fast_load=True)
        try:
            arch = pefile.MACHINE_TYPE.get(
                pe.FILE_HEADER.Machine, str(pe.FILE_HEADER.Machine)
            )
            pe.parse_data_directories(
                directories=[
                    pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_IMPORT"],
                    pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_EXPORT"],
                ]
            )
            for mod in getattr(pe, "DIRECTORY_ENTRY_IMPORT", []):
                libs.append(mod.dll.decode(errors="replace"))
                symbols.extend(
                    s.name.decode(errors="replace")
                    for s in mod.imports[: 2048 - len(symbols)]
                    if s.name
                )
            export = getattr(pe, "DIRECTORY_ENTRY_EXPORT", None)
            if export:
                symbols.extend(
                    s.name.decode(errors="replace")
                    for s in export.symbols[: 2048 - len(symbols)]
                    if s.name
                )
        finally:
            pe.close()
    elif magic.hex() in {
        "feedface",
        "feedfacf",
        "cefaedfe",
        "cffaedfe",
        "cafebabe",
        "bebafeca",
    }:
        from macholib.mach_o import CPU_TYPE_NAMES
        from macholib.MachO import MachO

        tool, kind = "macholib", "Mach-O"
        headers = MachO(str(path)).headers
        arch = ", ".join(
            CPU_TYPE_NAMES.get(h.header.cputype, str(h.header.cputype)) for h in headers
        )
        for header in headers:
            libs.extend(str(name) for _, _, name in header.walkRelocatables())
    else:
        raise ValueError("지원하는 바이너리 형식은 ELF, PE, Mach-O입니다.")
    return {
        "format": kind,
        "architecture": arch,
        "libraries": sorted(set(libs))[:512],
        "symbols": sorted(set(symbols))[:2048],
        "tool": tool,
        "tool_version": version(tool),
        "applicability": "under_investigation",
        "scope": "정적 헤더와 가져오기·심볼 테이블에서 확인한 항목입니다. 라이브러리 버전과 CVE 적용성은 미확인입니다.",
    }


if __name__ == "__main__":
    import resource

    resource.setrlimit(resource.RLIMIT_CPU, (12, 12))
    if sys.platform.startswith("linux"):
        resource.setrlimit(resource.RLIMIT_AS, (768 * 1024**2, 768 * 1024**2))
    try:
        print(json.dumps(inspect(Path(sys.argv[1]))))
    except Exception as exc:  # noqa: BLE001 - parser errors cross the child-process boundary
        print(str(exc)[:800], file=sys.stderr)
        sys.exit(1)
