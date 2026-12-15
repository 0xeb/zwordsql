# ZWORDSQL

**Give any AI agent — or script — live SQL over compiled binaries, with zero external RE tools installed.**

`zwordsql` (`v0.0.1`) is a pure-Rust SQL interface to the [Zword](https://zword.to/) reverse engineering engine, built on [libxsql-rs](https://github.com/0xeb/libxsql-rs). It embeds Zword and SQLite directly in-process into one standalone executable — exposing **68 virtual tables**, **31 SQL views**, and **20 scalar SQL functions** covering disassembly, CFG/graph analysis, lifted IR, SSA, HIR, typed C pseudocode with byte provenance, cross-caller dataflow, C++/ObjC/Swift/Go/Mach-O metadata, types, binary search, patching, emulation, and SQL binary diffing.

> **Why SQL?** SQL is the universal query language that every AI agent, analyst, and CI pipeline already speaks. One relational `JOIN` / `GROUP BY` / CTE replaces dozens of paginated RPC calls — and the same queries carry across the XSQL family (`idasql`, `bnsql`, `ghidrasql`, `pdbsql`, and `zwordsql`).

- **Zero external dependencies.** No IDA Pro, no Binary Ninja, no Ghidra/JVM, no Python. One self-contained Rust binary.
- **Sub-second cold startup.** Opens and indexes a large system DLL (`ntdll.dll`) in ~0.5 s cold and ~16 ms warm.
- **Full 4-stage semantic pipeline.** Query `instructions`, `ir`, `ssa`, `ssa_phis`, `hir`, `hir_calls`, `hir_call_args`, `func_summaries`, `decomp_diagnostics`, and `pseudocode` with original instruction addresses and raw bytes.
- **Read and write — auto-saved.** Renames (`funcs.name`, `decomp_lvars`), `comments`, `bookmarks`, `types` (`parse_decls()`), and `patches` commit atomically into Zword's revisioned `--store` directory (`annotations_history`) and persist automatically across restarts.

---

## How It Works

`zwordsql` embeds `zword` directly as a Rust library and maps its lazy indexes (`FunctionIndex`, `QuickRefs`, `StringIndex`) and on-demand CFG/IR/SSA/HIR decompiler onto live SQLite virtual tables via `libxsql-rs`.

| Mode | How to start | Best for |
|---|---|---|
| **One-shot CLI** | `zwordsql -s target.exe -q "SELECT ..."` | Scripts, pipelines, CI, CSV/TSV/JSON/JSONL dumps |
| **Interactive REPL** | `zwordsql -s target.exe -i` | Exploratory SQL with `.tables`, `.schema`, `.info`, `.format` |
| **HTTP Background Server** | `zwordsql -s target.exe --http 8080 --token <tok>` | Warm multi-query sessions for AI agents, `curl`, or `--connect` |
| **Remote ThinClient** | `zwordsql --connect 127.0.0.1:8080 -q "SELECT ..."` | Querying a warm background server from any terminal |
| **Skill Workflow** | `/zwordsql:connect` via `zwordsql-skills` | AI-driven reverse engineering in Claude Code, Copilot CLI, or Codex |

```text
You / Agent  -->  Natural language or SQL
                        |
                /zwordsql skills  (or direct CLI / HTTP /query)
                        |
                   ZWORDSQL  (libxsql-rs + bundled SQLite)
                        |
                  Zword Engine  (in-process Rust + --store)
```

---

## Quick Start

### 1. Download Prebuilt Binaries

Download the latest release archive from [GitHub Releases](https://github.com/0xeb/zwordsql/releases):

| Platform | Architecture | Archive |
|---|---|---|
| Windows | x86_64 | `zwordsql-v<ver>-windows-x86_64.zip` |
| Windows | ARM64 (Windows on ARM) | `zwordsql-v<ver>-windows-arm64.zip` |
| Linux | x86_64 | `zwordsql-v<ver>-linux-x86_64.tar.gz` |
| Linux | ARM64 | `zwordsql-v<ver>-linux-arm64.tar.gz` |
| macOS | Apple Silicon (ARM64) | `zwordsql-v<ver>-macos-arm64.tar.gz` |

Verify checksums against `SHA256SUMS.txt` attached to each release, extract the archive, and place `zwordsql` (`zwordsql.exe` on Windows) on your `PATH`.

### 2. Or Build from Source

Requires Rust `1.98+` (edition 2024). On Windows, use Visual Studio C++ Build Tools.

```bash
git clone --recursive https://github.com/0xeb/zwordsql.git
cd zwordsql
cargo build --profile dist --locked
```

Verify:

```bash
zwordsql --version
# zwordsql 0.0.1 (zword engine + libxsql-rs)
```

### 3. Run Queries

```bash
# 10 largest functions
zwordsql -s C:\Windows\System32\drivers\cng.sys \
  -q "SELECT hex(addr) AS addr, name, size, confidence FROM funcs ORDER BY size DESC LIMIT 10"

# Decompile a function with per-line instruction & byte provenance
zwordsql -s C:\Windows\System32\notepad.exe \
  -q "SELECT line_num, hex(addr) AS insn, bytes, line FROM pseudocode WHERE func_addr = 0x14000ca10 LIMIT 25"

# Interactive REPL
zwordsql -s target.exe -i

# Diff two builds in SQL
zwordsql -s app-1.1.exe --diff app-1.0.exe \
  -q "SELECT status, COUNT(*) AS cnt FROM diff_funcs GROUP BY status"
```

### 4. Background HTTP Server (Recommended for Agents & Interactive Sessions)

```bash
# Start warm server (stays in memory until POST /shutdown)
zwordsql -s target.exe --store ./my-store --http 8080 --token mysecret

# Query with curl (formats: json, jsonl, text, csv, tsv)
curl -s -H "Authorization: Bearer mysecret" \
  "http://127.0.0.1:8080/query?format=text" \
  --data-binary "SELECT hex(func_addr) AS target, func_name, COUNT(*) AS callers FROM callers GROUP BY func_addr ORDER BY callers DESC LIMIT 10"

# Or query via zwordsql --connect
zwordsql --connect 127.0.0.1:8080 --token mysecret -q "SELECT COUNT(*) FROM funcs"

# Stop gracefully
curl -s -X POST -H "Authorization: Bearer mysecret" http://127.0.0.1:8080/shutdown
```

---

## SQL Examples

```sql
-- Functions > 500 bytes that call BOTH CreateFileW and ReadFile
WITH openers AS (SELECT DISTINCT caller_addr FROM callers WHERE func_name = 'CreateFileW'),
     readers AS (SELECT DISTINCT caller_addr FROM callers WHERE func_name = 'ReadFile')
SELECT hex(f.addr) AS addr, f.name, f.size
FROM funcs f
JOIN openers o ON o.caller_addr = f.addr
JOIN readers r ON r.caller_addr = f.addr
WHERE f.size > 500
ORDER BY f.size DESC;

-- Shortest call path from image entry to an import
SELECT step, hex(node_addr) AS addr, node_name
FROM shortest_path sp, entries e, imports i
WHERE e.ordinal = 0 AND i.name = 'CreateFileW'
  AND sp.from_addr = e.addr AND sp.to_addr = i.addr
ORDER BY step;

-- Inspect IR, SSA, HIR, and function summary for one function (cached once)
SELECT status, convention, param_count, returns_kind, call_count, if_count, loop_count, unknown_count
FROM func_summaries WHERE func_addr = 0x180009b70;

SELECT op_name, COUNT(*) AS cnt
FROM ir WHERE func_addr = 0x180009b70
GROUP BY op_name ORDER BY cnt DESC;

-- Recover C structs and commit durable annotations (auto-saved to --store)
SELECT parse_decls('struct PacketHdr { uint32_t magic; uint16_t flags; uint16_t len; };');
UPDATE funcs SET name = 'parse_packet' WHERE addr = 0x14000ca10;
INSERT INTO comments(addr, comment, kind) VALUES (0x14000ca10, 'Validates PacketHdr', 'function_comment');
INSERT INTO bookmarks(addr, description) VALUES (0x14000ca10, 'Packet parser entry');
```

---

## Persistent Store (`--store`) & Durable Writes

Unlike `idasql` (which requires `-w` or `save_database()` to flush changes into a `.i64`), `zwordsql` uses Zword's **content-addressed `--store <dir>`** (default `.zword-store` in the current directory):

- Every write (`UPDATE funcs.name`, `INSERT INTO funcs`, `comments`, `bookmarks`, `decomp_lvars`, `types`/`parse_decls()`, `patches`) commits **immediately and atomically** as a new numbered revision in `annotations/v1/log/` (visible via `SELECT * FROM annotations_history`).
- Reopening the same binary with the same `--store <dir>` loads warm in ~15–20 ms with all indexes and annotations intact.
- Because `zwordsql`, `zword`, `zword-mcp`, and `zword-gui` share the exact same store format, they can share annotations over the same `--store`.
- Export or transfer annotations between stores with `--export-annotations <file>` and `--import-annotations <file> [--replace]`.

---

## SQL Surface Overview

### Virtual Tables (68)

| Domain | Tables |
|---|---|
| **Metadata & Provenance** | `binary`, `runtime_settings`, `sql_capabilities`, `untrusted_text`, `annotations_history`, `sweep_results`, `unexplored_ranges` |
| **Memory** | `segments`, `strings`, `bytes` (`WHERE start_addr = ? AND n = ?`) |
| **Symbols & Resources** | `names`, `symbols`, `entries`, `exports`, `imports`, `pe_resources`, `comments` (rw), `bookmarks` (rw), `signatures` |
| **Code, CFG & Graph** | `funcs` (rw + insertable), `blocks`, `cfg_edges`, `dominators`, `post_dominators`, `loops`, `disasm_loops`, `scc`, `disasm_calls`, `switch_tables`, `instructions`, `instruction_operands`, `xrefs`, `data_refs`, `call_graph`, `shortest_path` |
| **4-Stage Semantic Pipeline** | `ir`, `ssa`, `ssa_phis`, `hir`, `hir_calls`, `hir_call_args`, `pseudocode`, `decomp_lvars` (rw), `decomp_diagnostics`, `func_summaries` |
| **Types & Patching** | `types` (rw), `types_members`, `types_enum_values`, `types_func_args`, `applied_types`, `patches` (rw) |
| **Search** | `byte_search`, `insn_search`, `const_search`, `grep` |
| **Dataflow & OO Metadata** | `caller_args`, `value_origin`, `value_uses`, `cpp_classes`, `cpp_bases`, `cpp_vtables`, `cpp_vtable_slots`, `objc_classes`, `objc_methods`, `swift_types`, `go_funcs`, `macho_fixups`, `diff_funcs` |

### SQL Views (31)

- **Core (4):** `callers`, `callees`, `string_refs`, `entities`
- **Disasm/CFG (4):** `disasm_v_call_chains`, `disasm_v_calls_in_loops`, `disasm_v_funcs_with_loops`, `disasm_v_leaf_funcs`
- **HIR Structural (13):** `hir_v_calls`, `hir_v_indirect_calls`, `hir_v_loops`, `hir_v_ifs`, `hir_v_comparisons`, `hir_v_assignments`, `hir_v_derefs`, `hir_v_returns`, `hir_v_signed_ops`, `hir_v_calls_in_ifs`, `hir_v_calls_in_loops`, `hir_v_call_chains`, `hir_v_leaf_funcs`
- **Types (6):** `types_v_structs`, `types_v_unions`, `types_v_enums`, `types_v_typedefs`, `types_v_funcs`, `types_v_inheritance`
- **Analytical (4):** `v_crypto_suspects`, `v_cpp_hierarchy`, `v_unexplored_code`, `v_partial_decomp`

### Scalar SQL Functions (20)

`hex(a)`, `name_at(a)`, `func_at(a)`, `func_start(a)`, `func_contains(fa, a)`, `disasm(a)`, `disasm_range(a, n)`, `disasm_func(fa)`, `decompile(a)`, `xrefs_to(a)`, `xrefs_from(fa)`, `gen_cfg_dot(fa)`, `resolve_data(a)`, `parse_decls(c)`, `apply_signatures()`, `assemble(asm, a)`, `emulate(a, opts_json)`, `text_risk(text)`, `export_annotations()`, `sweep(max_candidates)`.

---

<details>
<summary>CLI Reference</summary>

```text
Usage:
  zwordsql -s <binary> [-q <sql>] [-f <file>] [-i] [--http [port]]
  zwordsql --connect <host:port> [-q <sql>] [-f <file>]

Options:
  -s <file>                    Binary to analyze (PE, ELF, Mach-O, firmware, etc.)
  --image <sel>                Select embedded image: slice:N, fileset:N, dyld:N
  --diff <old_binary>          Attach an older build to populate diff_funcs
  --store <dir>                Zword artifact store directory (default: .zword-store)
  --sweep [N]                  Warm a native sweep slice (default N=1024) before querying
  --connect <host:port>        Connect to a running zwordsql --http server
  -q, -c <sql>                 Execute SQL query or semicolon-separated script
  -f <file>                    Execute SQL script from file
  -i                           Interactive REPL mode
  --format <fmt>               Output format: table (default), csv, tsv, json, jsonl
  --http [port]                Start HTTP REST server (default port: 8080)
  --bind <addr>                HTTP bind address (default: 127.0.0.1)
  --token <token>              Auth token for HTTP server / client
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

</details>

---

## Companion Skills (`zwordsql-skills`)

Pair `zwordsql` with [zwordsql-skills](https://github.com/0xeb/zwordsql-skills) — a 15-skill plugin pack for Claude Code, GitHub Copilot CLI, and Codex (`connect`, `disassembly`, `data`, `grep`, `xrefs`, `decompiler`, `dataflow`, `oo-metadata`, `annotations`, `types`, `patching`, `bindiff`, `functions`, `analysis`, `re-source`).

## Links

- [Zword](https://zword.to/) (`github.com/sai2fast/zword`, Apache-2.0) — embedded Rust RE engine
- [libxsql-rs](https://github.com/0xeb/libxsql-rs) — Rust SQLite virtual table & thinclient framework
