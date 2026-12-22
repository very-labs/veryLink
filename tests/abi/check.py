"""Compare public C declarations and native layouts; link old objects to today's archive."""
import argparse
import json
import platform
from pathlib import Path
import subprocess
import tempfile

ROOT = Path(__file__).resolve().parents[2]
BASES = {"0.1": "dd3fd33c2b7b53954d56a7045442ae3e8b37bb9748390c7db12f8143060eec67",
         "0.5": "9440819cb2c10362659e4a72e7eecb44d82cf1f053f8b06c359ba4d052b9c49c",
         "1.1": "3b0bcec90aaaaf6af24c11d0f156c7f398f8765be02b22d4cff9c7c44f4f9e0b",
         "1.2": "e26a3e3266cac73d245fe20f634ebfb40bc0330c6ed39d1dedef5e0352f16327",
         "1.3": "cb3cf746e04678305679b6439020efe47c0c14e0c4aebd4989d08b8cfc7cd4b1",
         "1.4": "8f70e797f0ba0bee2cacec91b34de219fc7c14a89feb57f10da3880e9d5cf43d",
         "1.5": "408ad2ad6c543f7e660f4876633b8315aad6f2771faa42cef61c0515a6e6d0bd"}


def run(*cmd):
    return subprocess.check_output(cmd, cwd=ROOT, text=True)


def export_headers(rev, dest):
    for name in run("git", "ls-tree", "-r", "--name-only", rev, "include/vlink").splitlines():
        if name.endswith(".h"):
            path = dest / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(run("git", "show", rev + ":" + name))
    return dest / "include"


def probe(include, work, archive, cc, layout_only=False, all_headers=False):
    flags = [cc, "-std=c11", "-Wall", "-Wextra", "-Werror", "-I", str(include)]
    # New node and path APIs are deliberately not pulled in by vlink.h.
    names = ['vlink/vlink.h']
    if all_headers:
        names.extend(sorted(p.relative_to(include).as_posix() for p in (include / 'vlink').rglob('*.h')
                            if p != include / 'vlink/vlink.h'))
    includes = [f'#include <{name}>' for name in names]
    header = work / 'public.h'
    header.write_text('\n'.join(includes) + '\n')
    tree = json.loads(run(*flags, "-x", "c", "-Xclang", "-ast-dump=json", "-fsyntax-only", header))
    api, layout, symbols = {}, [], []
    for item in tree["inner"]:
        name = item.get("name", "")
        kind = item["kind"]
        if kind == "EnumDecl":
            for entry in item.get("inner", []):
                key = entry.get("name", "")
                if key.startswith("VLINK_"):
                    layout.append(f'VALUE("enum {key}", {key});')
        if not name.startswith("vlink_"):
            continue
        if kind in ("FunctionDecl", "TypedefDecl"):
            api[kind + " " + name] = item["type"]["qualType"]
        if kind == "FunctionDecl":
            symbols.append(name)
            continue
        elif kind == "RecordDecl" and item.get("completeDefinition"):
            for field in item["inner"]:
                if field["kind"] != "FieldDecl":
                    continue
                member = field["name"]
                api[f"field {name}.{member}"] = field["type"]["qualType"]
                layout.append(f'VALUE("offset {name}.{member}", offsetof({name}, {member}));')
        elif kind != "EnumDecl":
            continue
        layout.append(f'VALUE("size {name}", sizeof({name}));')
        layout.append(f'VALUE("align {name}", _Alignof({name}));')

    if not symbols or not layout:
        raise SystemExit("empty public API probe")
    # Volatile typed references force a relocation per public entry point,
    # including those not exercised by the consumer's runtime checks.
    refs = [f'__typeof__(&{s}) volatile ref_{s} = &{s};' for s in symbols]
    source = work / "layout.c"
    source.write_text('\n'.join([
        *includes, '#include <stddef.h>', '#include <stdio.h>',
        '#define VALUE(key, x) printf("%s=%lld\\n", key, (long long)(x))',
        *refs, 'int main(void) {', *layout, 'return 0;', '}']))
    units = [source] if layout_only else [source, ROOT / "tests/abi/consumer.c"]
    for unit in units:
        obj, exe = work / (unit.stem + ".o"), work / unit.stem
        run(*flags, "-c", unit, "-o", obj)
        run(cc, obj, archive, "-lm", "-o", exe)
        output = run(exe)
        if unit == source:
            api.update(line.split("=", 1) for line in output.splitlines())
        else:
            print(output.strip(), f"({len(symbols)} linked functions, {len(api)} contract entries)")
    return api


def compare(label, old, current):
    changed = [f"{key}: {value} -> {current.get(key, '<removed>')}" for key, value in old.items()
               if current.get(key) != value]
    if changed:
        raise SystemExit(f"{label} incompatible:\n" + "\n".join(changed))


def negative_control(include, work, archive, cc, original):
    # Modify only the disposable 0.5 headers. Never run a consumer built with
    # deliberately incompatible declarations against the real implementation.
    header = include / "vlink/vlink.h"
    text = header.read_text()
    changes = [
        ("uint16_t listen_port;", "uint16_t moved_port;"),
        ("uint16_t tcp_port;", "uint16_t listen_port;"),
        ("uint16_t moved_port;", "uint16_t tcp_port;"),
        ("int vlink_poll(", "long vlink_poll("),
        ("VLINK_OPEN = 1", "VLINK_OPEN = 77"),
    ]
    for before, after in changes:
        if before not in text:
            raise SystemExit("negative control fixture changed: " + before)
        text = text.replace(before, after, 1)
    header.write_text(text)
    broken = probe(include, work, archive, cc, layout_only=True)
    try:
        compare("negative control", original, broken)
    except SystemExit as exc:
        for key in ("offset vlink_config.listen_port", "FunctionDecl vlink_poll", "enum VLINK_OPEN"):
            if key + ":" not in str(exc):
                raise SystemExit("undetected ABI change: " + key)
        print("Rejected deliberate offset, function signature and enumerator changes")
        return
    raise SystemExit("negative control unexpectedly passed")


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("archive", type=Path)
    parser.add_argument("--clang", default="clang")
    parser.add_argument("--include", type=Path, default=ROOT / "include")
    parser.add_argument("--frozen-only", action="store_true", help="check a native 1.0 snapshot without Git")
    parser.add_argument("--version", help="expected SDK version in the current headers")
    args = parser.parse_args()
    lib = args.archive.resolve(strict=True)
    with tempfile.TemporaryDirectory(prefix="verylink-abi-") as directory:
        work = Path(directory)
        include = args.include.resolve(strict=True)
        if args.version:
            macros = run(args.clang, "-x", "c", "-dM", "-E", include / "vlink/vlink.h")
            values = {s.split()[1]: s.split()[2] for s in macros.splitlines()
                      if s.startswith("#define VLINK_VERSION_")}
            version = ".".join(values["VLINK_VERSION_" + k] for k in ("MAJOR", "MINOR", "PATCH"))
            if version != args.version:
                raise SystemExit(f"header version {version}, expected {args.version}")
        current = probe(include, work, lib, args.clang, all_headers=True)
        if args.frozen_only:
            target = platform.system().lower() + "-" + platform.machine().lower()
            if target != "darwin-arm64":
                print("No native snapshot for", target)
                raise SystemExit(77)
            snapshot = ROOT / "tests/abi" / ("1.0-" + target + ".json")
            frozen = json.loads(snapshot.read_text())
            if len(frozen) != 366 or sum(k.startswith("FunctionDecl ") for k in frozen) != 120:
                raise SystemExit("incomplete 1.0 snapshot")
            compare("1.0 " + target, frozen, current)
            print("Frozen 1.0 contract passed:", target)
            return
        for label, revision in BASES.items():
            include = export_headers(revision, work / label)
            old = probe(include, work, lib, args.clang, all_headers=label not in ('0.1', '0.5'))
            compare(label, old, current)
            if label == "0.5":
                negative_control(include, work, lib, args.clang, old)
    print("Compatible: old declarations, field types, sizes, alignment, offsets and enumerators")


if __name__ == "__main__":
    main()
