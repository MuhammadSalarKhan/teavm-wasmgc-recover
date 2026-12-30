# teavm-wasmgc-recover

A Python command line tool (with no external dependencies) for de-packaging TeaVM WasmGC web applications, analysing and decoding minimally-processed `teadbg` binary symbol information, and reconstructing `.wat` and `.java` files organised by package.

## Features

- Base64-decoding of `EAG$WASM`/HTML (online/offline) and extraction of XZ-encoded `classes.wasm` and `classes.teadbg.bin` information.
- Decoding of TeaVM `teadbg` binary data including:
  - `teavm_str` – ULEB128 encoded strings.
  - `teavm_pkg` – package tree structure.
  - `teavm_cls` – class information.
  - `teavm_mtd` – method information.
- Analysis of TeaVM's DWARF-like PC/line bytecode state machine. `ENTER_METHOD` and `EXIT_METHOD` depths are tracked to prevent duplication of inlined helper methods into a calling class's code.
- Disassembly (using Binaryen's `wasm-dis`) of WasmGC applications, adding `Class::method` header information to functions, dividing information into package sub-directories, and lifting folded S-expressions into Java code.

## Requirements

- Python 3.10+ (only standard library modules used).
- [Binaryen](https://github.com) (with `--enable-gc` and `--enable-reference-types` options for `wasm-dis`).

## Usage

```bash
python teavm_recover.py bundle.html --pkg com.example --wasm-dis C:\binaryen\bin\wasm-dis.exe -o output
python teavm_recover.py classes.wasm --teadbg classes.teadbg.bin --pkg com.example -o output
