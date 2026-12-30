# teavm-wasmgc-recover

A lightweight, zero-dependency Python CLI toolkit for unpacking **TeaVM WasmGC** web bundles, decoding stripped binary **teadbg** symbol tables, and reconstructing package-organized .wat and .java source trees.

## Features
- **Container & XZ Stream Extraction:** Decodes base64-packed EAG\ / offline HTML payloads and carves out embedded XZ streams (classes.wasm and classes.teadbg.bin).
- **TeaVM teadbg Binary Parser:** Decodes ULEB128 string pools (teavm_str), hierarchical package trees (teavm_pkg), class tables (teavm_cls), and method tables (teavm_mtd).
- **Call-Depth Deduplication (teavm_line):** Walks TeaVM's DWARF-inspired PC/line bytecode state machine while tracking ENTER_METHOD / EXIT_METHOD depth so inlined helper methods are not duplicated into caller classes.
- **Package Slicing & WAT-to-Java Lifting:** Disassembles WasmGC via Binaryen (wasm-dis), annotates functions with Class::method headers, splits into package directories, and lifts folded S-expressions into Java skeletons.

## Requirements
- Python 3.10+ (standard library only)
- Binaryen (wasm-dis with --enable-gc --enable-reference-types)

## Usage
    python teavm_recover.py bundle.html --pkg com.example --wasm-dis C:\binaryen\bin\wasm-dis.exe -o output
    python teavm_recover.py classes.wasm --teadbg classes.teadbg.bin --pkg com.example -o output

## Disclaimer
Intended strictly for educational reverse engineering, compiler research, and security auditing of software you own or have permission to analyze.
