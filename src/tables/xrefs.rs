// Copyright (c) 2024-2026 Elias Bachaalany
// SPDX-License-Identifier: LicenseRef-Human-Origin-Source-1.0
//
// This file is licensed under the Human-Origin Source License v1.0.
// See LICENSE.

use std::rc::Rc;

use anyhow::Result;
use libxsql::{
    Database, FunctionContext, RowIterator, cached_table, set_vtab_error, vtab_interrupted,
};
use zword::quick_refs::{RefKind, ReferenceSource};

use crate::context::ZwordContext;
use crate::tables::VecRowIter;

#[derive(Clone)]
struct XrefRow {
    from_addr: i64,
    to_addr: i64,
    is_code: i32,
    ref_type: String,
    from_func_addr: i64,
}

#[derive(Clone)]
struct DataRefRow {
    from_addr: i64,
    to_addr: i64,
    from_func_addr: i64,
    from_func_name: String,
    ref_type: String,
}

fn emit_xref_col(r: &XrefRow, ctx: &mut FunctionContext<'_>, col: i32) {
    match col {
        0 => ctx.result_i64(r.from_addr),
        1 => ctx.result_i64(r.to_addr),
        2 => ctx.result_i32(r.is_code),
        3 => ctx.result_text(&r.ref_type),
        4 => ctx.result_i64(r.from_func_addr),
        _ => ctx.result_null(),
    }
}

fn emit_dref_col(r: &DataRefRow, ctx: &mut FunctionContext<'_>, col: i32) {
    match col {
        0 => ctx.result_i64(r.from_addr),
        1 => ctx.result_i64(r.to_addr),
        2 => ctx.result_i64(r.from_func_addr),
        3 => ctx.result_text(&r.from_func_name),
        4 => ctx.result_text(&r.ref_type),
        _ => ctx.result_null(),
    }
}

pub fn ref_kind_str(k: RefKind) -> (&'static str, i32) {
    match k {
        RefKind::Call => ("call", 1),
        RefKind::Jump => ("jmp", 1),
        RefKind::ConditionalBranch => ("jcc", 1),
        RefKind::IndirectCallSlot => ("indirect_call_slot", 1),
        RefKind::IndirectJumpSlot => ("indirect_jmp_slot", 1),
        RefKind::SelfJump => ("self_jmp", 1),
        RefKind::DataAddress => ("data_addr", 0),
        RefKind::DataRead => ("data_read", 0),
        RefKind::DataWrite => ("data_write", 0),
        RefKind::DataReadWrite => ("data_rw", 0),
        RefKind::ImmediateAddress => ("imm_addr", 0),
        RefKind::DataPointer => ("data_ptr", 0),
    }
}

fn to_xref_row(idx: &zword::function_index::FunctionIndex, row: zword::quick_refs::Row) -> XrefRow {
    let (kind_str, is_code) = ref_kind_str(row.kind);
    let from_func_addr = row
        .function
        .map(|f_ord| idx.function(f_ord as usize).address as i64)
        .unwrap_or(0);
    XrefRow {
        from_addr: row.source as i64,
        to_addr: row.target as i64,
        is_code,
        ref_type: kind_str.to_owned(),
        from_func_addr,
    }
}

pub fn register(db: &mut Database, ctx: Rc<ZwordContext>) -> Result<()> {
    let xrefs_def = cached_table::<XrefRow>("xrefs")
        .no_shared_cache()
        .estimate_rows({
            let c = Rc::clone(&ctx);
            move || c.ensure_quick_refs().map_or(4000, |q| q.len())
        })
        .count({
            let c = Rc::clone(&ctx);
            move || c.ensure_quick_refs().map_or(0, |q| q.len())
        })
        .cache_builder({
            let c = Rc::clone(&ctx);
            move |cache| {
                let (Ok(idx), Ok(qr)) = (c.ensure_fn_index(), c.ensure_quick_refs()) else {
                    set_vtab_error("failed to load QuickRefs");
                    return;
                };
                cache.reserve(qr.len());
                for ord in 0..qr.len() {
                    if (ord & 1023) == 0 && vtab_interrupted() {
                        break;
                    }
                    cache.push(to_xref_row(&idx, qr.row(ord)));
                }
            }
        })
        .column_i64("from_addr", |r| r.from_addr)
        .column_i64("to_addr", |r| r.to_addr)
        .column_int("is_code", |r| r.is_code)
        .column_text("ref_type", |r| r.ref_type.clone())
        .column_i64("from_func_addr", |r| r.from_func_addr)
        .filter_eq(
            "to_addr",
            {
                let c = Rc::clone(&ctx);
                move |target| {
                    let mut rows = Vec::new();
                    if let (Ok(idx), Ok(qr)) = (c.ensure_fn_index(), c.ensure_quick_refs()) {
                        let t = target as u64;
                        for ord in qr.range(t, t.saturating_add(1)) {
                            rows.push(to_xref_row(&idx, qr.row(ord)));
                        }
                    }
                    Box::new(VecRowIter::new(rows, |_, i| i as i64 + 1, emit_xref_col))
                        as Box<dyn RowIterator>
                }
            },
            3.0,
            4.0,
        )
        .filter_eq(
            "from_func_addr",
            {
                let c = Rc::clone(&ctx);
                move |faddr| {
                    let mut rows = Vec::new();
                    if let (Ok(idx), Ok(qr)) = (c.ensure_fn_index(), c.ensure_quick_refs())
                        && let Some(f) = idx.at_entry(faddr as u64)
                    {
                        for row in qr.references_from(f.ordinal as u32) {
                            rows.push(to_xref_row(&idx, row));
                        }
                    }
                    Box::new(VecRowIter::new(rows, |_, i| i as i64 + 1, emit_xref_col))
                        as Box<dyn RowIterator>
                }
            },
            5.0,
            8.0,
        )
        .index_on("to_addr", |r| r.to_addr)
        .index_on("from_addr", |r| r.from_addr)
        .index_on("from_func_addr", |r| r.from_func_addr)
        .build()?;
    db.register_and_create_cached_table(&xrefs_def)?;

    let drefs_def = cached_table::<DataRefRow>("data_refs")
        .no_shared_cache()
        .estimate_rows({
            let c = Rc::clone(&ctx);
            move || c.ensure_quick_refs().map_or(1000, |q| q.len() / 4)
        })
        .cache_builder({
            let c = Rc::clone(&ctx);
            move |cache| {
                let (Ok(idx), Ok(qr)) = (c.ensure_fn_index(), c.ensure_quick_refs()) else {
                    return;
                };
                let annots = c.load_annotations();
                for ord in 0..qr.len() {
                    if (ord & 1023) == 0 && vtab_interrupted() {
                        break;
                    }
                    let row = qr.row(ord);
                    let (kind_str, is_code) = ref_kind_str(row.kind);
                    if is_code != 0 {
                        continue;
                    }
                    let (from_func_addr, from_func_name) = match row.function {
                        Some(f_ord) => {
                            let fa = idx.function(f_ord as usize).address;
                            (fa as i64, c.display_func_name(&idx, annots.as_deref(), fa))
                        }
                        None => (0, String::new()),
                    };
                    cache.push(DataRefRow {
                        from_addr: row.source as i64,
                        to_addr: row.target as i64,
                        from_func_addr,
                        from_func_name,
                        ref_type: kind_str.to_owned(),
                    });
                }
            }
        })
        .column_i64("from_addr", |r| r.from_addr)
        .column_i64("to_addr", |r| r.to_addr)
        .column_i64("from_func_addr", |r| r.from_func_addr)
        .column_text("from_func_name", |r| r.from_func_name.clone())
        .column_text("ref_type", |r| r.ref_type.clone())
        .filter_eq(
            "to_addr",
            {
                let c = Rc::clone(&ctx);
                move |target| {
                    let mut rows = Vec::new();
                    if let (Ok(idx), Ok(qr)) = (c.ensure_fn_index(), c.ensure_quick_refs()) {
                        let annots = c.load_annotations();
                        let t = target as u64;
                        for ord in qr.range(t, t.saturating_add(1)) {
                            let row = qr.row(ord);
                            let (kind_str, is_code) = ref_kind_str(row.kind);
                            if is_code != 0 {
                                continue;
                            }
                            let (from_func_addr, from_func_name) = match row.function {
                                Some(f_ord) => {
                                    let fa = idx.function(f_ord as usize).address;
                                    (fa as i64, c.display_func_name(&idx, annots.as_deref(), fa))
                                }
                                None => (0, String::new()),
                            };
                            rows.push(DataRefRow {
                                from_addr: row.source as i64,
                                to_addr: row.target as i64,
                                from_func_addr,
                                from_func_name,
                                ref_type: kind_str.to_owned(),
                            });
                        }
                    }
                    Box::new(VecRowIter::new(rows, |_, i| i as i64 + 1, emit_dref_col))
                        as Box<dyn RowIterator>
                }
            },
            3.0,
            2.0,
        )
        .index_on("to_addr", |r| r.to_addr)
        .index_on("from_addr", |r| r.from_addr)
        .index_on("from_func_addr", |r| r.from_func_addr)
        .build()?;
    db.register_and_create_cached_table(&drefs_def)?;

    Ok(())
}
