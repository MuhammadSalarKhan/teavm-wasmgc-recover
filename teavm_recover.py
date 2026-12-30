import argparse
import base64
import bisect
import lzma
import pathlib
import re
import subprocess
import sys
from collections import defaultdict

sys.setrecursionlimit(1_000_000)


def read_uleb(buf: bytes, pos: int) -> tuple[int, int]:
    value = 0
    shift = 0
    while True:
        byte = buf[pos]
        pos += 1
        value |= (byte & 0x7F) << shift
        if not (byte & 0x80):
            return value, pos
        shift += 7


def read_str(buf: bytes, pos: int) -> tuple[str, int]:
    length, pos = read_uleb(buf, pos)
    text = buf[pos : pos + length].decode("utf-8", errors="replace")
    return text, pos + length


def unpack_html(html_path: pathlib.Path, work_dir: pathlib.Path) -> tuple[pathlib.Path, pathlib.Path]:
    work_dir.mkdir(parents=True, exist_ok=True)
    html = html_path.read_text(encoding="utf-8", errors="ignore")

    match = re.search(r'assetsURI\s*=\s*"data:application/octet-stream;base64,([^"]+)"', html)
    if not match:
        raise ValueError("Could not find base64 assetsURI payload in HTML.")

    raw = base64.b64decode(match.group(1))
    xz_magic = b"\xfd7zXZ\x00"
    pos = 0
    stream_idx = 1
    wasm_path = None
    tdbg_path = None

    while True:
        offset = raw.find(xz_magic, pos)
        if offset == -1:
            break
        try:
            data = lzma.LZMADecompressor().decompress(raw[offset:])
            if data[:4] == b"\x00asm" and len(data) > 100_000:
                wasm_path = work_dir / "classes.wasm"
                wasm_path.write_bytes(data)
            elif data[:4] == b"tdbg":
                tdbg_path = work_dir / "classes.teadbg.bin"
                tdbg_path.write_bytes(data)
            else:
                (work_dir / f"stream_{stream_idx}.bin").write_bytes(data)
            stream_idx += 1
        except Exception:
            pass
        pos = offset + 6

    if not wasm_path or not tdbg_path:
        raise RuntimeError("Bundle is missing classes.wasm or classes.teadbg.bin.")
    return wasm_path, tdbg_path


def load_teadbg_map(tdbg: bytes, wasm: bytes):
    if tdbg[:4] != b"tdbg":
        raise ValueError("Not a valid TeaVM debug file (missing tdbg header).")

    pos = 5
    sections = {}
    while pos < len(tdbg):
        name, pos = read_str(tdbg, pos)
        size, pos = read_uleb(tdbg, pos)
        sections[name] = (pos, size)
        pos += size

    def read_pairs(start: int, size: int) -> list[tuple[int, int]]:
        pairs = []
        cursor = start
        while cursor < start + size:
            first, cursor = read_uleb(tdbg, cursor)
            second, cursor = read_uleb(tdbg, cursor)
            pairs.append((first, second))
        return pairs

    # String pool
    strings = []
    cursor = sections["teavm_str"][0]
    str_end = cursor + sections["teavm_str"][1]
    while cursor < str_end:
        text, cursor = read_str(tdbg, cursor)
        strings.append(text)

    pkgs = read_pairs(*sections["teavm_pkg"])
    classes = read_pairs(*sections["teavm_cls"])
    methods = read_pairs(*sections["teavm_mtd"])

    def build_pkg_name(pkg_id: int) -> str:
        parts = []
        visited = set()
        while 0 < pkg_id <= len(pkgs) and pkg_id not in visited:
            visited.add(pkg_id)
            parent_id, name_idx = pkgs[pkg_id - 1]
            parts.append(strings[name_idx])
            pkg_id = parent_id
        return ".".join(reversed(parts))

    pkg_names = [""] + [build_pkg_name(i) for i in range(1, len(pkgs) + 1)]
    class_names = [
        f"{pkg_names[pkg_id]}.{strings[name_idx]}" if pkg_names[pkg_id] else strings[name_idx]
        for pkg_id, name_idx in classes
    ]

    # Map WASM Code section function byte offsets
    pos = 8
    func_offsets = []
    while pos < len(wasm):
        sec_id = wasm[pos]
        pos += 1
        sec_len, pos = read_uleb(wasm, pos)
        if sec_id == 10:
            cursor = pos
            count, cursor = read_uleb(wasm, cursor)
            for func_idx in range(count):
                body_size, cursor = read_uleb(wasm, cursor)
                func_offsets.append((cursor, func_idx))
                cursor += body_size
        pos += sec_len

    # Walk teavm_line opcodes; track call depth so inlined helpers stay out of caller classes
    cursor = sections["teavm_line"][0]
    line_end = cursor + sections["teavm_line"][1]
    pc = 0
    current_mtd = 0
    call_depth = 0
    owner_pc = {}

    while cursor < line_end:
        op = tdbg[cursor]
        cursor += 1
        if op == 0:
            current_mtd, cursor = read_uleb(tdbg, cursor)
            if call_depth == 0:
                owner_pc.setdefault(current_mtd, pc)
            call_depth += 1
        elif op == 1:
            call_depth = max(0, call_depth - 1)
        elif op >= 8:
            pass
        elif op in (2, 3):
            _, cursor = read_uleb(tdbg, cursor)
        elif op == 4:
            delta, cursor = read_uleb(tdbg, cursor)
            pc += delta

    starts = [offset for offset, _ in func_offsets]
    call_targets = {}
    func_methods = defaultdict(list)

    for mtd_idx, (cls_idx, name_idx) in enumerate(methods):
        if mtd_idx not in owner_pc:
            continue
        idx = bisect.bisect_right(starts, owner_pc[mtd_idx]) - 1
        if 0 <= idx < len(func_offsets):
            fid = func_offsets[idx][1]
            full_class = class_names[cls_idx]
            method_name = strings[name_idx]
            short_class = full_class.split(".")[-1]
            call_targets.setdefault(fid, f"{short_class}.{method_name}")
            func_methods[fid].append((full_class, method_name))

    return call_targets, func_methods


def strip_sigil(sym) -> str:
    return str(sym).lstrip("$")


def tokenize_wat(text: str) -> list[str]:
    text = re.sub(r";;.*", "", text)
    return re.findall(r'\(|\)|"(?:\\.|[^"\\])*"|[^\s()]+', text)


def parse_sexpr(tokens: list[str], pos: int = 0):
    if tokens[pos] != "(":
        return tokens[pos], pos + 1
    items = []
    pos += 1
    while pos < len(tokens) and tokens[pos] != ")":
        node, pos = parse_sexpr(tokens, pos)
        items.append(node)
    return items, pos + 1


def lift_wat_class(wat_text: str, pkg: str, class_name: str, call_targets: dict[int, str]) -> str:
    bin_ops = {
        "i32.add": "+", "i32.sub": "-", "i32.mul": "*", "i32.div_s": "/",
        "i32.eq": "==", "i32.ne": "!=", "i32.lt_s": "<", "i32.le_s": "<=",
        "i32.gt_s": ">", "i32.ge_s": ">=", "i32.and": "&", "i32.or": "|",
    }

    def expr_to_java(node) -> str:
        if not isinstance(node, list):
            return strip_sigil(node)
        if not node:
            return ""
        op = node[0]

        if op in ("i32.const", "i64.const", "f32.const", "f64.const"):
            return node[1]
        if op == "local.get":
            return f"v{strip_sigil(node[1])}"
        if op == "global.get":
            return f"g{strip_sigil(node[1])}"
        if op == "ref.null":
            return "null"
        if op == "block":
            inner = [x for x in node[1:] if isinstance(x, list) and x[0] != "result"]
            if len(inner) == 2 and inner[0][0] == "br_on_non_null" and inner[1][0] == "throw":
                return expr_to_java(inner[0][2])
        if op.startswith("struct.get"):
            return f"{expr_to_java(node[3])}.field_{strip_sigil(node[2])}"
        if op == "struct.new_default":
            return f"new Type_{strip_sigil(node[1])}()"
        if op == "ref.cast":
            return f"((Type_{strip_sigil(node[-2])}) {expr_to_java(node[-1])})"
        if op == "ref.is_null":
            return f"({expr_to_java(node[1])} == null)"
        if op == "i32.eqz":
            return f"!({expr_to_java(node[1])})"
        if op in bin_ops and len(node) == 3:
            return f"({expr_to_java(node[1])} {bin_ops[op]} {expr_to_java(node[2])})"
        if op == "call":
            target = strip_sigil(node[1])
            args = ", ".join(expr_to_java(arg) for arg in node[2:])
            if target.isdigit():
                resolved = call_targets.get(int(target), f"func_{target}")
                return f"{resolved}({args})"
            return f"{target}({args})"
        return f"/* {op} */"

    def stmt_to_java(node, indent: int = 2) -> str:
        pad = "    " * indent
        if not isinstance(node, list) or not node:
            return ""
        op = node[0]

        if op == "local.set":
            return f"{pad}v{strip_sigil(node[1])} = {expr_to_java(node[2])};"
        if op == "global.set":
            return f"{pad}g{strip_sigil(node[1])} = {expr_to_java(node[2])};"
        if op == "struct.set":
            return f"{pad}{expr_to_java(node[3])}.field_{strip_sigil(node[2])} = {expr_to_java(node[4])};"
        if op == "drop":
            return f"{pad}{expr_to_java(node[1])};"
        if op == "return":
            return f"{pad}return {expr_to_java(node[1])};" if len(node) > 1 else f"{pad}return;"
        if op == "br_if":
            return f"{pad}if ({expr_to_java(node[2])}) break {strip_sigil(node[1])};"
        if op == "br":
            return f"{pad}break {strip_sigil(node[1])};"
        if op == "if":
            then_blk = next((x for x in node[2:] if isinstance(x, list) and x[0] == "then"), [])
            else_blk = next((x for x in node[2:] if isinstance(x, list) and x[0] == "else"), [])
            lines = [f"{pad}if ({expr_to_java(node[1])}) {{"]
            lines.extend(stmt_to_java(s, indent + 1) for s in then_blk[1:])
            if else_blk:
                lines.append(f"{pad}}} else {{")
                lines.extend(stmt_to_java(s, indent + 1) for s in else_blk[1:])
            lines.append(f"{pad}}}")
            return "\n".join(line for line in lines if line)
        if op in ("block", "loop"):
            label = strip_sigil(node[1]) if len(node) > 1 and isinstance(node[1], str) else ""
            header = f"{pad}while (true) {{ // {label}" if op == "loop" else f"{pad}{{ // {label}"
            lines = [header]
            for item in node[1:]:
                if isinstance(item, list) and item[0] != "result":
                    lines.append(stmt_to_java(item, indent + 1))
            lines.append(f"{pad}}}")
            return "\n".join(line for line in lines if line)
        return f"{pad}{expr_to_java(node)};"

    out = [f"package {pkg};\n", f"public class {class_name} {{\n"]
    blocks = re.split(r"(?=\n?\s*;; [a-zA-Z0-9_.$]+::)", wat_text.strip())

    for block in blocks:
        if not block.strip():
            continue
        labels = re.findall(r";; ([^\s:]+::\S+)", block)
        tokens = tokenize_wat(block)
        pos = 0
        while pos < len(tokens):
            if tokens[pos] == "(":
                func, pos = parse_sexpr(tokens, pos)
                if isinstance(func, list) and func and func[0] == "func":
                    fid = strip_sigil(func[1])
                    method_name = labels[0].split("::")[-1] if labels else f"func_{fid}"
                    if method_name == "<init>":
                        method_name = class_name
                    elif method_name == "<clinit>":
                        method_name = "static_init"

                    params = []
                    body = []
                    for item in func[2:]:
                        if isinstance(item, list):
                            if item[0] == "param":
                                params.append(f"Object v{strip_sigil(item[1])}")
                            elif item[0] not in ("type", "result", "local"):
                                body.append(item)

                    for label in labels:
                        out.append(f"    // {label}")
                    out.append(f"    public Object {method_name}({', '.join(params)}) {{ // func ${fid}")

                    for stmt in body[:-1]:
                        line = stmt_to_java(stmt, 2)
                        if line:
                            out.append(line)
                    if body:
                        last = body[-1]
                        if last[0] not in ("return", "if", "block", "loop", "local.set", "struct.set", "drop"):
                            out.append(f"        return {expr_to_java(last)};")
                        else:
                            line = stmt_to_java(last, 2)
                            if line:
                                out.append(line)
                    out.append("    }\n")
            else:
                pos += 1

    out.append("}\n")
    return "\n".join(out)


def main():
    parser = argparse.ArgumentParser(description="Unpack TeaVM WasmGC bundles and reconstruct Java/WAT trees.")
    parser.add_argument("input", type=pathlib.Path, help="Offline .html bundle or classes.wasm")
    parser.add_argument("--teadbg", type=pathlib.Path, help="Path to classes.teadbg.bin (when input is .wasm)")
    parser.add_argument("--pkg", default="", help="Package prefix filter (e.g. com.example)")
    parser.add_argument("--wasm-dis", default="wasm-dis", help="Path to Binaryen wasm-dis")
    parser.add_argument("-o", "--out", type=pathlib.Path, default=pathlib.Path("output"), help="Output directory")
    args = parser.parse_args()

    work_dir = args.out / "_work"
    work_dir.mkdir(parents=True, exist_ok=True)

    if args.input.suffix.lower() == ".html":
        print(f"Unpacking {args.input}...")
        wasm_path, tdbg_path = unpack_html(args.input, work_dir)
    else:
        wasm_path = args.input
        tdbg_path = args.teadbg
        if not tdbg_path or not tdbg_path.exists():
            sys.exit("Error: --teadbg is required when input is a .wasm file.")

    print("Parsing TeaVM debug tables...")
    call_targets, func_methods = load_teadbg_map(tdbg_path.read_bytes(), wasm_path.read_bytes())
    targets = {
        fid: mlist
        for fid, mlist in func_methods.items()
        if any(cls.startswith(args.pkg) for cls, _ in mlist)
    }
    print(f"Matched {len(targets)} functions under '{args.pkg}'")

    wat_path = work_dir / "classes.wat"
    if not wat_path.exists():
        print("Disassembling WasmGC...")
        subprocess.run(
            [args.wasm_dis, str(wasm_path), "--enable-gc", "--enable-reference-types", "-o", str(wat_path)],
            check=True,
        )

    src_root = args.out / "reconstructed_src"
    func_pattern = re.compile(r"^\s*\(func \$(\d+)\b")
    capturing = False
    depth = 0
    current_fid = None
    buf = []
    wat_files = set()

    with open(wat_path, "r", encoding="utf-8", errors="ignore") as f:
        for line in f:
            if not capturing:
                m = func_pattern.match(line)
                if m and int(m.group(1)) in targets:
                    capturing = True
                    current_fid = int(m.group(1))
                    depth = line.count("(") - line.count(")")
                    buf = [f" ;; {cls}::{mn}\n" for cls, mn in targets[current_fid]] + [line]
            else:
                depth += line.count("(") - line.count(")")
                buf.append(line)
                if depth <= 0:
                    capturing = False
                    outer_class = targets[current_fid][0][0].split("$")[0]
                    dest = src_root / (outer_class.replace(".", "/") + ".wat")
                    dest.parent.mkdir(parents=True, exist_ok=True)
                    with open(dest, "a", encoding="utf-8") as out:
                        out.writelines(buf)
                        out.write("\n")
                    wat_files.add(dest)

    for wf in sorted(wat_files):
        rel = wf.relative_to(src_root)
        pkg = ".".join(rel.parent.parts)
        java_code = lift_wat_class(wf.read_text(encoding="utf-8"), pkg, wf.stem, call_targets)
        wf.with_suffix(".java").write_text(java_code, encoding="utf-8")

    print(f"Done. Wrote {len(wat_files)} classes to {src_root}")


if __name__ == "__main__":
    main()
