# ZWORDSQL

**Live SQL over compiled binaries for any AI agent or script, with no external reverse-engineering tool installed.**

`zwordsql` is a SQL interface to the pure-Rust [Zword](https://zword.to/) reverse engineering engine, built on [libxsql-rs](https://github.com/0xeb/libxsql-rs). Zword and SQLite run in-process in one standalone executable that exposes **71 virtual tables**, **31 views**, and **20 scalar functions**: disassembly, CFG and graph analysis, lifted IR, SSA, HIR, typed C pseudocode with byte provenance, cross-caller dataflow, C++/ObjC/Swift/Go/Mach-O metadata, types, search, patching, emulation, and binary diffing.

- **No dependencies.** No IDA Pro, Binary Ninja, Ghidra/JVM, or Python. One Rust binary.
- **Fast.** Opens and indexes `ntdll.dll` in about 0.5 s the first time, about 16 ms after that.
- **Full decompiler pipeline in SQL.** `instructions`, `ir`, `ssa`, `hir`, `pseudocode`, `func_summaries`, and more, with original addresses and bytes.
- **Writes are saved immediately.** Renames of functions and globals, comments, bookmarks, types, and patches go straight into Zword's `--store` and survive restarts.
- **Always current.** Every query asks Zword, so edits made by `zword`, `zword-mcp`, `zword-gui`, or another `zwordsql` on the same `--store` show up on the next query.

> **Why SQL?** One `JOIN` / `GROUP BY` / CTE replaces dozens of paginated RPC calls, and the same queries carry across the XSQL family (`idasql`, `bnsql`, `ghidrasql`, `pdbsql`, `zwordsql`).

---

## Ways to Run It

| Mode | Command | Use it for |
|---|---|---|
| One-shot | `zwordsql -s target.exe -q "SELECT ..."` | Scripts, pipelines, CI, CSV/TSV/JSON/JSONL output |
| REPL | `zwordsql -s target.exe -i` | Exploring with `.tables`, `.schema`, `.info`, `.format` |
| HTTP server | `zwordsql -s target.exe --http 8080 --token <tok>` | Agents, `curl`, and `--connect` against one warm process |
| Remote client | `zwordsql --connect 127.0.0.1:8080 -q "SELECT ..."` | Querying a running server from any terminal |
| Skills | `/zwordsql:connect` via [zwordsql-skills](https://github.com/0xeb/zwordsql-skills) | Guided reverse engineering in Claude Code, Copilot CLI, or Codex |

---

## Install

### Prebuilt binaries

Download an archive from [GitHub Releases](https://github.com/0xeb/zwordsql/releases) for Windows (x86_64, ARM64), Linux (x86_64, ARM64), or macOS (Apple Silicon). Check it against `SHA256SUMS.txt`, extract, and put `zwordsql` (`zwordsql.exe` on Windows) on your `PATH`.

### From source

Requires Rust 1.98+ (edition 2024); on Windows, the Visual Studio C++ Build Tools.

```bash
git clone --recursive https://github.com/0xeb/zwordsql.git
cd zwordsql
cargo build --profile dist --locked
zwordsql --version
```

---

## Quick Start

```bash
# 10 largest functions
zwordsql -s C:\Windows\System32\drivers\cng.sys \
  -q "SELECT hex(addr) AS addr, name, size, confidence FROM funcs ORDER BY size DESC LIMIT 10"

# Pseudocode with per-line instruction addresses and bytes
zwordsql -s C:\Windows\System32\notepad.exe \
  -q "SELECT line_num, hex(addr) AS insn, bytes, line FROM pseudocode WHERE func_addr = 0x14000ca10 LIMIT 25"

# Diff two builds
zwordsql -s app-1.1.exe --diff app-1.0.exe \
  -q "SELECT status, COUNT(*) AS cnt FROM diff_funcs GROUP BY status"
```

### Servers

```bash
# HTTP (stays up until POST /shutdown)
zwordsql -s target.exe --store ./my-store --http 8080 --token mysecret

# Query over HTTP (formats: json, jsonl, text, csv, tsv)
curl -s -H "Authorization: Bearer mysecret" "http://127.0.0.1:8080/query?format=text" \
  --data-binary "SELECT func_name, COUNT(*) AS callers FROM callers GROUP BY func_addr ORDER BY callers DESC LIMIT 10"

# ...or with the built-in client
zwordsql --connect 127.0.0.1:8080 --token mysecret -q "SELECT COUNT(*) FROM funcs"

# Stop
curl -s -X POST -H "Authorization: Bearer mysecret" http://127.0.0.1:8080/shutdown
```

---

## SQL Examples

```sql
-- Functions over 500 bytes that call both CreateFileW and ReadFile
WITH openers AS (SELECT DISTINCT caller_addr FROM callers WHERE func_name = 'CreateFileW'),
     readers AS (SELECT DISTINCT caller_addr FROM callers WHERE func_name = 'ReadFile')
SELECT hex(f.addr) AS addr, f.name, f.size
FROM funcs f
JOIN openers o ON o.caller_addr = f.addr
JOIN readers r ON r.caller_addr = f.addr
WHERE f.size > 500
ORDER BY f.size DESC;

-- Shortest call path from the entry point to an import
SELECT step, hex(node_addr) AS addr, node_name
FROM shortest_path sp, entries e, imports i
WHERE e.ordinal = 0 AND i.name = 'CreateFileW'
  AND sp.from_addr = e.addr AND sp.to_addr = i.addr
ORDER BY step;

-- One function's summary and IR opcode mix
SELECT status, convention, param_count, call_count, if_count, loop_count
FROM func_summaries WHERE func_addr = 0x14000ca10;

SELECT op_name, COUNT(*) AS cnt
FROM ir WHERE func_addr = 0x14000ca10
GROUP BY op_name ORDER BY cnt DESC;

-- Define a struct and annotate (saved to --store immediately)
SELECT parse_decls('struct PacketHdr { uint32_t magic; uint16_t flags; uint16_t len; };');
UPDATE funcs SET name = 'parse_packet' WHERE addr = 0x14000ca10;
INSERT INTO names(addr, name) VALUES (0x140029000, 'g_config');
INSERT INTO comments(addr, comment, kind) VALUES (0x14000ca10, 'Validates PacketHdr', 'function_comment');
INSERT INTO bookmarks(addr, description) VALUES (0x14000ca10, 'Packet parser entry');
```

---

## The Store (`--store`)

`zwordsql` keeps everything in Zword's content-addressed store directory (default `.zword-store` in the current directory). There is no separate save step.

- Every write (`funcs.name`, `INSERT INTO funcs`, `names`, `comments`, `bookmarks`, `decomp_lvars`, `parse_decls()`/`types`, `patches`) is committed immediately as a new revision; `annotations` lists every saved entry; see `SELECT * FROM annotations_history`.
- Reopening the same binary with the same store takes about 15–20 ms, with indexes and annotations intact.
- `zword`, `zword-mcp`, `zword-gui`, and `zwordsql` share the store format and can use the same store at the same time. `zwordsql` asks Zword on every query, so it sees their edits right away.
- Move annotations between stores with `--export-annotations <file>` and `--import-annotations <file> [--replace]`.
- A name, comment or bookmark for an address outside the binary is refused, so a mistyped address is not saved.

---

## SQL Surface

Per-address tables (`blocks`, `pseudocode`, `value_origin`, `bytes`, ...) give no rows for an address with nothing there (data, or outside the binary), as a `WHERE` that matches nothing does, so joins over many addresses keep going. A malformed request (an unknown `what`, options that are not JSON) or a failure inside Zword is an error.

### Tables (71)

| Area | Tables |
|---|---|
| Metadata | `binary`, `runtime_settings`, `sql_capabilities`, `untrusted_text`, `annotations`, `annotations_history`, `coverage`, `unexplored_ranges` |
| Memory | `segments`, `strings`, `bytes` (`WHERE start_addr = ? AND n = ?`) |
| Symbols & resources | `names` (rw), `symbols`, `entries`, `exports`, `imports`, `pe_resources`, `comments` (rw), `bookmarks` (rw), `signatures` |
| Code, CFG & graph | `funcs` (rw, insertable), `blocks`, `cfg_edges`, `dominators`, `post_dominators`, `loops`, `disasm_loops`, `scc`, `disasm_calls`, `switch_tables`, `instructions`, `instruction_operands`, `xrefs`, `data_refs`, `call_graph`, `shortest_path` |
| Decompiler | `ir`, `ssa`, `ssa_phis`, `hir`, `hir_calls`, `hir_call_args`, `pseudocode`, `decomp_lvars` (rw), `decomp_diagnostics`, `decomp_partial_reasons`, `func_summaries` |
| Types & patching | `types` (rw), `types_members`, `types_enum_values`, `types_func_args`, `applied_types`, `patches` (rw), `patch_preview` |
| Search | `byte_search`, `insn_search`, `const_search`, `grep` |
| Dataflow, OO & diff | `caller_args`, `value_origin`, `value_uses`, `emulation`, `cpp_classes`, `cpp_bases`, `cpp_vtables`, `cpp_vtable_slots`, `objc_classes`, `objc_methods`, `swift_types`, `go_funcs`, `macho_fixups`, `diff_funcs` |

### Views (31)

- **Core:** `callers`, `callees`, `string_refs`, `entities`
- **Disassembly:** `disasm_v_call_chains`, `disasm_v_calls_in_loops`, `disasm_v_funcs_with_loops`, `disasm_v_leaf_funcs`
- **HIR:** `hir_v_calls`, `hir_v_indirect_calls`, `hir_v_loops`, `hir_v_ifs`, `hir_v_comparisons`, `hir_v_assignments`, `hir_v_derefs`, `hir_v_returns`, `hir_v_signed_ops`, `hir_v_calls_in_ifs`, `hir_v_calls_in_loops`, `hir_v_call_chains`, `hir_v_leaf_funcs`
- **Types:** `types_v_structs`, `types_v_unions`, `types_v_enums`, `types_v_typedefs`, `types_v_funcs`, `types_v_inheritance`
- **Analysis:** `v_crypto_suspects`, `v_cpp_hierarchy`, `v_unexplored_code`, `v_partial_decomp`

### Scalar functions (20)

`hex(a)`, `name_at(a)`, `func_at(a)`, `func_start(a)`, `func_contains(fa, a)`, `disasm(a)`, `disasm_range(a, n)`, `disasm_func(fa)`, `decompile(a)`, `xrefs_to(a)`, `xrefs_from(fa)`, `gen_cfg_dot(fa)`, `resolve_data(a)`, `parse_decls(c)`, `apply_signatures()`, `apply_type(a, var, type [, name])`, `assemble(asm, a)`, `text_risk(text)`, `export_annotations()`, `sweep(max_candidates)`

---

<details>
<summary>CLI reference</summary>

```text
Usage:
  zwordsql -s <binary> [-q <sql>] [-f <file>] [-i] [--http [port]]
  zwordsql --connect <host:port> [-q <sql>] [-f <file>]

Options:
  -s <file>                    Binary to analyze (PE, ELF, Mach-O, firmware, GBA, Vita, Wii U, etc.)
  --image <sel>                Select embedded image: slice:N, fileset:N, dyld:N
                               or a firmware view: firmware[:arch=,base=,entry=,map=,code=,vectors,abi=,child=]
  --diff <old_binary>          Attach an older build to populate diff_funcs
  --store <dir>                Zword artifact store directory (default: .zword-store)
  --sweep [N]                  Sweep N candidates (default 1024) before querying
  --connect <host:port>        Connect to a running zwordsql --http server
  -q, -c <sql>                 Execute SQL query or semicolon-separated script
  -f <file>                    Execute SQL script from file
  -i                           Interactive REPL mode
  --format <fmt>               Output format: table (default), csv, tsv, json, jsonl
  --http [port]                Start HTTP REST server (default port: 8080)
  --bind <addr>                HTTP bind address (default: 127.0.0.1)
  --token <token>              Bearer auth token for the HTTP server / client
  --export <file>              Export tables to a SQL file
  --export-tables=LIST         Comma-separated table list for --export
  --export-annotations <file>  Export zword annotations as JSON
  --import-annotations <file>  Import zword annotations from JSON
  --replace                    With --import-annotations: overwrite conflicting entries
  --write-patched <set> <out>  Apply named patch set and write patched binary to <out>
  --bench                      Run built-in benchmark queries
  --quiet                      Suppress status banners
  --version                    Show version
  -h, --help                   Show this help
```

- A statement that fails makes the run exit 1 (after every statement's output), also with
  `--connect`.
- With `--http`, `--sweep`, `--import-annotations`, `--export-annotations` and `--write-patched` run
  first, then the server starts; `-q`, `-f` and `-i` are for the one-shot and REPL modes.
- JSON and JSONL output carry every cell as text (or `null`), as every xsql tool does.

</details>

---

## Links

- [zwordsql-skills](https://github.com/0xeb/zwordsql-skills): 16 skills for Claude Code, GitHub Copilot CLI, and Codex (`connect`, `disassembly`, `data`, `grep`, `xrefs`, `decompiler`, `dataflow`, `emulation`, `oo-metadata`, `annotations`, `types`, `patching`, `bindiff`, `functions`, `analysis`, `re-source`)
- [Zword](https://zword.to/) (`github.com/sai2fast/zword`, Apache-2.0): the embedded engine
- [libxsql-rs](https://github.com/0xeb/libxsql-rs): Rust SQLite virtual-table and thinclient framework
