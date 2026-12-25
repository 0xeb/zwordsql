// Copyright (c) 2024-2026 Elias Bachaalany
// SPDX-License-Identifier: LicenseRef-Human-Origin-Source-1.0
//
// This file is licensed under the Human-Origin Source License v1.0.
// See LICENSE.

use libxsql::Database;

pub fn create_helper_views(db: &mut Database) -> libxsql::Result<()> {
    db.exec(
        r#"
        -- ======================== Core views (4) ============================
        -- Uses indexed lookups (hitting O(log N) filter_eq pushdowns on
        -- funcs.addr & names.addr) with no row duplication and no per-row UDFs.
        CREATE VIEW IF NOT EXISTS callers AS
        SELECT
            x.to_addr AS func_addr,
            COALESCE(
                f_to.name,
                (SELECT n.name FROM names n WHERE n.addr = x.to_addr LIMIT 1),
                printf('sub_%x', x.to_addr)
            ) AS func_name,
            x.from_addr AS call_addr,
            x.from_func_addr AS caller_addr,
            COALESCE(f_from.name, '') AS caller_name,
            x.ref_type AS kind
        FROM xrefs x
        LEFT JOIN funcs f_to ON f_to.addr = x.to_addr
        LEFT JOIN funcs f_from ON f_from.addr = x.from_func_addr
        WHERE x.is_code = 1;

        CREATE VIEW IF NOT EXISTS callees AS
        SELECT
            x.from_func_addr AS func_addr,
            COALESCE(f_from.name, '') AS func_name,
            x.from_addr AS call_addr,
            x.to_addr AS callee_addr,
            COALESCE(
                f_to.name,
                (SELECT n.name FROM names n WHERE n.addr = x.to_addr LIMIT 1),
                printf('sub_%x', x.to_addr)
            ) AS callee_name,
            x.ref_type AS kind
        FROM xrefs x
        LEFT JOIN funcs f_from ON f_from.addr = x.from_func_addr
        LEFT JOIN funcs f_to ON f_to.addr = x.to_addr
        WHERE x.is_code = 1;

        CREATE VIEW IF NOT EXISTS string_refs AS
        SELECT
            s.addr AS string_addr,
            s.content AS content,
            s.encoding AS encoding,
            x.from_addr AS ref_from_addr,
            x.from_func_addr AS func_addr,
            COALESCE(f.name, '') AS func_name
        FROM strings s
        JOIN xrefs x ON x.to_addr = s.addr
        LEFT JOIN funcs f ON f.addr = x.from_func_addr;

        CREATE VIEW IF NOT EXISTS entities AS
        SELECT addr, name, 'func' AS entity_type FROM funcs
        UNION ALL
        SELECT addr, name, 'import' AS entity_type FROM imports
        UNION ALL
        SELECT addr, name, 'export' AS entity_type FROM exports
        UNION ALL
        SELECT addr, name, 'entry' AS entity_type FROM entries
        UNION ALL
        SELECT start_addr AS addr, name, 'segment' AS entity_type FROM segments;

        -- ======================== Disasm / CFG views (4) ====================
        CREATE VIEW IF NOT EXISTS disasm_v_call_chains AS
        SELECT
            c1.func_addr AS caller_addr,
            c1.func_name AS caller_name,
            c1.callee_addr AS mid_addr,
            c1.callee_name AS mid_name,
            c2.callee_addr AS target_addr,
            c2.callee_name AS target_name
        FROM callees c1
        JOIN callees c2 ON c2.func_addr = c1.callee_addr
        WHERE c1.func_addr != c2.callee_addr;

        CREATE VIEW IF NOT EXISTS disasm_v_calls_in_loops AS
        SELECT func_addr, block_addr, call_addr, callee_addr, callee_name, disasm, is_indirect
        FROM disasm_calls
        WHERE func_addr IN (SELECT addr FROM funcs)
          AND (in_loop = 1);

        CREATE VIEW IF NOT EXISTS disasm_v_funcs_with_loops AS
        SELECT f.addr AS func_addr, f.name, COUNT(*) AS loop_count, SUM(l.block_count) AS total_loop_blocks
        FROM funcs f
        JOIN disasm_loops l ON l.func_addr = f.addr
        GROUP BY f.addr;

        CREATE VIEW IF NOT EXISTS disasm_v_leaf_funcs AS
        SELECT f.addr AS func_addr, f.name, f.size
        FROM funcs f
        LEFT JOIN xrefs x
          ON x.from_func_addr = f.addr
         AND x.is_code = 1
         AND x.ref_type IN ('call', 'indirect_call_slot')
        WHERE x.from_addr IS NULL;

        -- ================ HIR / Decompiler structural views (13) ============
        CREATE VIEW IF NOT EXISTS hir_v_calls AS
        SELECT func_addr, call_idx, call_addr, callee_addr, callee_name, kind, convention, arg_count, is_indirect, in_loop
        FROM hir_calls
        WHERE func_addr IN (SELECT addr FROM funcs);

        CREATE VIEW IF NOT EXISTS hir_v_indirect_calls AS
        SELECT func_addr, call_idx, call_addr, callee_addr, callee_name, kind, arg_count, in_loop
        FROM hir_calls
        WHERE func_addr IN (SELECT addr FROM funcs)
          AND (is_indirect = 1);

        CREATE VIEW IF NOT EXISTS hir_v_loops AS
        SELECT func_addr, node_id, depth, block_addr, op_name, text
        FROM hir
        WHERE func_addr IN (SELECT addr FROM funcs)
          AND (op_name IN ('while', 'do_while', 'loop'));

        CREATE VIEW IF NOT EXISTS hir_v_ifs AS
        SELECT func_addr, node_id, depth, block_addr, in_loop, text
        FROM hir
        WHERE func_addr IN (SELECT addr FROM funcs)
          AND (op_name IN ('if', 'switch'));

        CREATE VIEW IF NOT EXISTS hir_v_comparisons AS
        SELECT func_addr, node_id, block_addr, in_loop, text
        FROM hir
        WHERE func_addr IN (SELECT addr FROM funcs)
          AND (op_name IN ('cmp', 'cond'));

        CREATE VIEW IF NOT EXISTS hir_v_assignments AS
        SELECT func_addr, node_id, depth, block_addr, in_loop, in_if, text
        FROM hir
        WHERE func_addr IN (SELECT addr FROM funcs)
          AND (op_name IN ('assign', 'store'));

        CREATE VIEW IF NOT EXISTS hir_v_derefs AS
        SELECT func_addr, node_id, block_addr, op_name, in_loop, text
        FROM hir
        WHERE func_addr IN (SELECT addr FROM funcs)
          AND (op_name IN ('load', 'store'));

        CREATE VIEW IF NOT EXISTS hir_v_returns AS
        SELECT func_addr, node_id, depth, block_addr, in_loop, in_if, text
        FROM hir
        WHERE func_addr IN (SELECT addr FROM funcs)
          AND (op_name = 'return');

        CREATE VIEW IF NOT EXISTS hir_v_signed_ops AS
        SELECT func_addr, node_id, block_addr, op_name, in_loop, text
        FROM hir
        WHERE func_addr IN (SELECT addr FROM funcs)
          AND (is_signed = 1);

        CREATE VIEW IF NOT EXISTS hir_v_calls_in_ifs AS
        SELECT func_addr, node_id, depth, block_addr, target_addr, is_indirect, text
        FROM hir
        WHERE func_addr IN (SELECT addr FROM funcs)
          AND (op_name = 'call' AND in_if = 1);

        CREATE VIEW IF NOT EXISTS hir_v_calls_in_loops AS
        SELECT func_addr, call_idx, call_addr, callee_addr, callee_name, arg_count, is_indirect
        FROM hir_calls
        WHERE func_addr IN (SELECT addr FROM funcs)
          AND (in_loop = 1);

        CREATE VIEW IF NOT EXISTS hir_v_call_chains AS
        SELECT
            c1.func_addr AS caller_addr,
            c1.callee_addr AS mid_addr,
            c1.callee_name AS mid_name,
            c2.callee_addr AS target_addr,
            c2.callee_name AS target_name
        FROM hir_calls c1
        JOIN hir_calls c2 ON c2.func_addr = c1.callee_addr
        WHERE c1.func_addr IN (SELECT addr FROM funcs);

        CREATE VIEW IF NOT EXISTS hir_v_leaf_funcs AS
        SELECT func_addr, name, convention, param_count, returns_kind
        FROM func_summaries
        WHERE func_addr IN (SELECT addr FROM funcs)
          AND (call_count = 0 AND tail_call_count = 0);

        -- ======================== Types views (6) ===========================
        CREATE VIEW IF NOT EXISTS types_v_structs AS
        SELECT ordinal, name, size, align, member_count, definition, provenance
        FROM types WHERE kind = 'struct';

        CREATE VIEW IF NOT EXISTS types_v_unions AS
        SELECT ordinal, name, size, align, member_count, definition, provenance
        FROM types WHERE kind = 'union';

        CREATE VIEW IF NOT EXISTS types_v_enums AS
        SELECT ordinal, name, size, member_count, definition, provenance
        FROM types WHERE kind = 'enum';

        CREATE VIEW IF NOT EXISTS types_v_typedefs AS
        SELECT ordinal, name, definition, provenance
        FROM types WHERE kind = 'typedef';

        CREATE VIEW IF NOT EXISTS types_v_funcs AS
        SELECT func_addr, func_name, calling_conv, return_type, COUNT(*) AS arg_count
        FROM types_func_args
        GROUP BY func_addr, func_name, calling_conv, return_type;

        CREATE VIEW IF NOT EXISTS types_v_inheritance AS
        SELECT class_name AS derived_name, base_name, offset, is_virtual, is_public, is_direct
        FROM cpp_bases;

        -- ==================== Zword-unique analytical views (4) =============
        CREATE VIEW IF NOT EXISTS v_crypto_suspects AS
        SELECT
            c.constant_name,
            c.addr AS hit_addr,
            c.func_addr,
            COALESCE(f.name, '') AS func_name,
            COALESCE(f.size, 0) AS func_size,
            c.section,
            c.place,
            c.value_hex
        FROM const_search c
        LEFT JOIN funcs f ON f.addr = c.func_addr
        WHERE c.query = '*' AND c.constant_name NOT LIKE 'magic\_%' ESCAPE '\';

        CREATE VIEW IF NOT EXISTS v_cpp_hierarchy AS
        SELECT
            c.name AS class_name,
            c.abi,
            c.kind,
            c.vtable_count,
            b.base_name,
            b.offset AS base_offset,
            b.is_virtual,
            v.vtable_addr,
            v.slot_count
        FROM cpp_classes c
        LEFT JOIN cpp_bases b ON b.class_name = c.name
        LEFT JOIN cpp_vtables v ON v.class_name = c.name;

        CREATE VIEW IF NOT EXISTS v_unexplored_code AS
        SELECT
            u.segment,
            u.start_addr,
            u.end_addr,
            u.size,
            s.size AS segment_size
        FROM unexplored_ranges u
        LEFT JOIN segments s ON s.name = u.segment;

        CREATE VIEW IF NOT EXISTS v_partial_decomp AS
        SELECT func_addr, name, status, boundary_confidence, unknown_count, goto_count
        FROM func_summaries
        WHERE func_addr IN (SELECT addr FROM funcs)
          AND (status != 'complete' OR unknown_count > 0);
        "#,
    )
}
