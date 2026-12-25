// Copyright (c) 2024-2026 Elias Bachaalany
// SPDX-License-Identifier: LicenseRef-Human-Origin-Source-1.0
//
// This file is licensed under the Human-Origin Source License v1.0.
// See LICENSE.

use std::collections::HashMap;
use std::rc::Rc;

use anyhow::Result;
use libxsql::graph::{
    DirectedGraph, NO_NODE, immediate_dominators, immediate_post_dominators, natural_loops,
    strongly_connected_components,
};
use libxsql::{
    Database, FunctionContext, Generator, RowIterator, cached_table, generator_table,
    set_vtab_error, vtab_interrupted,
};
use zword::analysis::FunctionGraph;
use zword::annotations::{self, Edit};
use zword::function_definitions::{self, Requested as FnDefRequested};

use crate::context::ZwordContext;
use crate::tables::{VecGen, VecRowIter, read_failure};

#[derive(Clone)]
struct FuncRow {
    addr: i64,
    name: String,
    size: i64,
    end_addr: i64,
    confidence: String,
    extent_kind: String,
    evidence: String,
}

#[derive(Clone)]
struct BlockRow {
    func_addr: i64,
    start_addr: i64,
    end_addr: i64,
    size: i64,
    insn_count: i32,
    succ_count: i32,
}

#[derive(Clone)]
struct EdgeRow {
    func_addr: i64,
    from_block: i64,
    to_block: i64,
}

#[derive(Clone)]
struct DomRow {
    func_addr: i64,
    block_addr: i64,
    idom_addr: i64,
}

#[derive(Clone)]
struct PostDomRow {
    func_addr: i64,
    block_addr: i64,
    ipdom_addr: i64,
}

#[derive(Clone)]
struct SccRow {
    func_addr: i64,
    block_addr: i64,
    scc_id: i32,
}

#[derive(Clone)]
struct LoopRow {
    func_addr: i64,
    header_addr: i64,
    latch_addr: i64,
    block_count: i32,
    body_addrs: String,
}

#[derive(Clone)]
struct DisasmCallRow {
    func_addr: i64,
    block_addr: i64,
    call_addr: i64,
    callee_addr: i64,
    callee_name: String,
    disasm: String,
    is_indirect: i32,
    in_loop: i32,
}

#[derive(Clone)]
struct SwitchTableRow {
    func_addr: i64,
    jump_addr: i64,
    table_addr: i64,
    case_count: i32,
    targets_json: String,
}

#[derive(Clone)]
struct InsnRow {
    func_addr: i64,
    block_addr: i64,
    addr: i64,
    size: i32,
    mnemonic: String,
    disasm: String,
    bytes: String,
    flow: String,
}

#[derive(Clone)]
struct InsnOperandRow {
    func_addr: i64,
    addr: i64,
    opnum: i32,
    text: String,
    kind: String,
}

pub fn build_cfg_graph(g: &FunctionGraph) -> (DirectedGraph, Vec<u64>) {
    let addrs: Vec<u64> = g.blocks.iter().map(|b| b.start).collect();
    let idx_by_addr: HashMap<u64, usize> = addrs.iter().enumerate().map(|(i, &a)| (a, i)).collect();
    let mut dg = DirectedGraph::new(addrs.len());
    for (from_idx, b) in g.blocks.iter().enumerate() {
        for &succ in &b.successors {
            if let Some(&to_idx) = idx_by_addr.get(&succ) {
                dg.add_edge(from_idx, to_idx);
            }
        }
    }
    (dg, addrs)
}

fn collect_loops(g: &FunctionGraph, func_addr: u64) -> Vec<LoopRow> {
    if g.blocks.is_empty() {
        return Vec::new();
    }
    let (dg, addrs) = build_cfg_graph(g);
    let entry = addrs.iter().position(|&a| a == func_addr).unwrap_or(0);
    natural_loops(&dg, entry)
        .into_iter()
        .map(|lp| {
            let body_addrs = lp
                .body
                .iter()
                .map(|&n| format!("0x{:x}", addrs[n]))
                .collect::<Vec<_>>()
                .join(",");
            LoopRow {
                func_addr: func_addr as i64,
                header_addr: addrs[lp.header] as i64,
                latch_addr: addrs[lp.latch] as i64,
                block_count: lp.body.len() as i32,
                body_addrs,
            }
        })
        .collect()
}

fn classify_operand(text: &str) -> &'static str {
    let t = text.trim();
    if t.contains('[') {
        "mem"
    } else if t.starts_with("0x")
        || t.ends_with('h')
        || t.chars().all(|c| c.is_ascii_digit() || c == '-')
    {
        "imm"
    } else {
        "reg"
    }
}

fn emit_func_col(r: &FuncRow, ctx: &mut FunctionContext<'_>, col: i32) {
    match col {
        0 => ctx.result_i64(r.addr),
        1 => ctx.result_text(&r.name),
        2 => ctx.result_i64(r.size),
        3 => ctx.result_i64(r.end_addr),
        4 => ctx.result_text(&r.confidence),
        5 => ctx.result_text(&r.extent_kind),
        6 => ctx.result_text(&r.evidence),
        _ => ctx.result_null(),
    }
}

fn build_func_row(
    c: &ZwordContext,
    idx: &zword::function_index::FunctionIndex,
    annots: Option<&zword::annotations::AnnotationSet>,
    f: zword::function_index::Function,
) -> FuncRow {
    FuncRow {
        addr: f.address as i64,
        name: c.display_func_name(idx, annots, f.address),
        size: f.end.saturating_sub(f.address) as i64,
        end_addr: f.end as i64,
        confidence: format!("{:?}", f.confidence()).to_lowercase(),
        extent_kind: format!("{:?}", f.extent_kind()).to_lowercase(),
        evidence: f.evidence().join(","),
    }
}

pub fn register(db: &mut Database, ctx: Rc<ZwordContext>) -> Result<()> {
    let funcs_def = cached_table::<FuncRow>("funcs")
        .no_shared_cache()
        .estimate_rows({
            let c = Rc::clone(&ctx);
            move || c.ensure_fn_index().map_or(1000, |i| i.len())
        })
        .count({
            let c = Rc::clone(&ctx);
            move || c.ensure_fn_index().map_or(0, |i| i.len())
        })
        .cache_builder({
            let c = Rc::clone(&ctx);
            move |cache| {
                let Ok(idx) = c.ensure_fn_index() else {
                    set_vtab_error("failed to load FunctionIndex");
                    return;
                };
                let annots = c.load_annotations();
                cache.reserve(idx.len());
                for ord in 0..idx.len() {
                    if (ord & 255) == 0 && vtab_interrupted() {
                        break;
                    }
                    let f = idx.function(ord);
                    cache.push(build_func_row(&c, &idx, annots.as_deref(), f));
                }
            }
        })
        .rowid(|r| r.addr)
        .row_lookup({
            let c = Rc::clone(&ctx);
            move |rowid| {
                let addr = rowid as u64;
                let idx = c.ensure_fn_index().ok()?;
                let f = idx.at_entry(addr)?;
                let annots = c.load_annotations();
                Some(build_func_row(&c, &idx, annots.as_deref(), f))
            }
        })
        .column_i64("addr", |r| r.addr)
        .column_text_rw("name", |r| r.name.clone(), {
            let c = Rc::clone(&ctx);
            move |row, new_name| {
                if let Err(msg) = annotations::validate_name(new_name) {
                    set_vtab_error(&msg);
                    return false;
                }
                let edit = Edit::set(
                    annotations::FUNCTION_NAME,
                    annotations::address_key(row.addr as u64),
                    serde_json::json!(new_name),
                );
                match c.apply_annotation(&[edit]) {
                    Ok(()) => {
                        row.name = new_name.to_owned();
                        true
                    }
                    Err(e) => {
                        set_vtab_error(e.to_string());
                        false
                    }
                }
            }
        })
        .column_i64("size", |r| r.size)
        .column_i64("end_addr", |r| r.end_addr)
        .column_text("confidence", |r| r.confidence.clone())
        .column_text("extent_kind", |r| r.extent_kind.clone())
        .column_text("evidence", |r| r.evidence.clone())
        .filter_eq(
            "addr",
            {
                let c = Rc::clone(&ctx);
                move |addr| {
                    let mut rows = Vec::new();
                    if let Ok(idx) = c.ensure_fn_index()
                        && let Some(f) = idx.at_entry(addr as u64)
                    {
                        let annots = c.load_annotations();
                        rows.push(build_func_row(&c, &idx, annots.as_deref(), f));
                    }
                    Box::new(VecRowIter::new(rows, |r, _| r.addr, emit_func_col))
                        as Box<dyn RowIterator>
                }
            },
            2.0,
            1.0,
        )
        .filter_eq_text(
            "name",
            {
                let c = Rc::clone(&ctx);
                move |wanted| {
                    let mut rows = Vec::new();
                    if let Ok(idx) = c.ensure_fn_index() {
                        let annots = c.load_annotations();
                        let mut seen = std::collections::HashSet::new();
                        if let Some((addr, true)) = annots.as_deref().and_then(|a| a.named(wanted))
                            && let Some(f) = idx.at_entry(addr)
                            && seen.insert(f.address)
                        {
                            rows.push(build_func_row(&c, &idx, annots.as_deref(), f));
                        }
                        if let Some(hex_part) = wanted.strip_prefix("sub_")
                            && let Ok(addr) = u64::from_str_radix(hex_part, 16)
                            && let Some(f) = idx.at_entry(addr)
                            && seen.insert(f.address)
                        {
                            let row = build_func_row(&c, &idx, annots.as_deref(), f);
                            if row.name == wanted {
                                rows.push(row);
                            }
                        }
                        for n_ord in idx.names_exact(wanted) {
                            let n = idx.name(n_ord);
                            if let Some(f_ord) = n.function {
                                let f = idx.function(f_ord);
                                if seen.insert(f.address) {
                                    let row = build_func_row(&c, &idx, annots.as_deref(), f);
                                    if row.name == wanted {
                                        rows.push(row);
                                    }
                                }
                            }
                        }
                    }
                    Box::new(VecRowIter::new(rows, |r, _| r.addr, emit_func_col))
                        as Box<dyn RowIterator>
                }
            },
            4.0,
            1.0,
        )
        .insertable({
            let c = Rc::clone(&ctx);
            move |vals| {
                let addr = vals[0].as_i64() as u64;
                let name = if vals.len() > 1 && !vals[1].is_null() && !vals[1].as_text().is_empty()
                {
                    Some(vals[1].as_text())
                } else {
                    None
                };
                let req = FnDefRequested {
                    address: format!("0x{addr:x}"),
                    name,
                };
                let writer = annotations::tools::Writer {
                    by: annotations::Source::User,
                    author: Some("zwordsql".to_owned()),
                    expected_revision: None,
                };
                match c.write_tool(|s| function_definitions::define(s, &[req], false, &writer)) {
                    Ok(_) => true,
                    Err(e) => {
                        set_vtab_error(e.to_string());
                        false
                    }
                }
            }
        })
        .index_on("addr", |r| r.addr)
        .build()?;
    db.register_and_create_cached_table(&funcs_def)?;

    let blocks_def = generator_table::<BlockRow>("blocks")
        .estimate_rows(|| 1_000_000)
        .generator(|| {
            Box::new(VecGen::<BlockRow>::empty(|r, _| r.start_addr)) as Box<dyn Generator<BlockRow>>
        })
        .full_scan_error("blocks requires WHERE func_addr = <addr>")
        .column_i64("func_addr", |r| r.func_addr)
        .column_i64("start_addr", |r| r.start_addr)
        .column_i64("end_addr", |r| r.end_addr)
        .column_i64("size", |r| r.size)
        .column_int("insn_count", |r| r.insn_count)
        .column_int("succ_count", |r| r.succ_count)
        .parametric_filter(
            ["func_addr"],
            {
                let c = Rc::clone(&ctx);
                move |args| {
                    let mut failure = None;
                    let func_addr = args[0].as_i64() as u64;
                    let rows = match c.analyze_func(func_addr) {
                        Ok(g) => g
                            .blocks
                            .iter()
                            .map(|b| {
                                let end_addr = b
                                    .instructions
                                    .last()
                                    .map(|i| i.address + u64::from(i.size))
                                    .unwrap_or(b.start);
                                BlockRow {
                                    func_addr: func_addr as i64,
                                    start_addr: b.start as i64,
                                    end_addr: end_addr as i64,
                                    size: end_addr.saturating_sub(b.start) as i64,
                                    insn_count: b.instructions.len() as i32,
                                    succ_count: b.successors.len() as i32,
                                }
                            })
                            .collect(),
                        Err(e) => {
                            failure = read_failure(&e);
                            Vec::new()
                        }
                    };
                    Box::new(VecGen::new(rows, |r, _| r.start_addr).or_fail(failure))
                        as Box<dyn Generator<BlockRow>>
                }
            },
            10.0,
            16.0,
        )
        .build()?;
    db.register_and_create_generator_table(&blocks_def)?;

    let edges_def = generator_table::<EdgeRow>("cfg_edges")
        .estimate_rows(|| 1_000_000)
        .generator(|| Box::new(VecGen::empty(|_, i| i as i64 + 1)) as Box<dyn Generator<EdgeRow>>)
        .full_scan_error("cfg_edges requires WHERE func_addr = <addr>")
        .column_i64("func_addr", |r| r.func_addr)
        .column_i64("from_block", |r| r.from_block)
        .column_i64("to_block", |r| r.to_block)
        .parametric_filter(
            ["func_addr"],
            {
                let c = Rc::clone(&ctx);
                move |args| {
                    let mut failure = None;
                    let func_addr = args[0].as_i64() as u64;
                    let mut rows = Vec::new();
                    match c.analyze_func(func_addr) {
                        Ok(g) => {
                            for b in &g.blocks {
                                for &succ in &b.successors {
                                    rows.push(EdgeRow {
                                        func_addr: func_addr as i64,
                                        from_block: b.start as i64,
                                        to_block: succ as i64,
                                    });
                                }
                            }
                        }
                        Err(e) => failure = read_failure(&e),
                    }
                    Box::new(VecGen::new(rows, |_, i| i as i64 + 1).or_fail(failure))
                        as Box<dyn Generator<EdgeRow>>
                }
            },
            10.0,
            24.0,
        )
        .build()?;
    db.register_and_create_generator_table(&edges_def)?;

    let dom_def = generator_table::<DomRow>("dominators")
        .estimate_rows(|| 1_000_000)
        .generator(|| {
            Box::new(VecGen::<DomRow>::empty(|r, _| r.block_addr)) as Box<dyn Generator<DomRow>>
        })
        .full_scan_error("dominators requires WHERE func_addr = <addr>")
        .column_i64("func_addr", |r| r.func_addr)
        .column_i64("block_addr", |r| r.block_addr)
        .column_i64("idom_addr", |r| r.idom_addr)
        .parametric_filter(
            ["func_addr"],
            {
                let c = Rc::clone(&ctx);
                move |args| {
                    let mut failure = None;
                    let func_addr = args[0].as_i64() as u64;
                    let mut rows = Vec::new();
                    match c.analyze_func(func_addr) {
                        Ok(g) if !g.blocks.is_empty() => {
                            let (dg, addrs) = build_cfg_graph(&g);
                            let entry = addrs.iter().position(|&a| a == func_addr).unwrap_or(0);
                            let idom = immediate_dominators(&dg, entry);
                            for (i, &dom_idx) in idom.iter().enumerate() {
                                if dom_idx != NO_NODE {
                                    rows.push(DomRow {
                                        func_addr: func_addr as i64,
                                        block_addr: addrs[i] as i64,
                                        idom_addr: addrs[dom_idx] as i64,
                                    });
                                }
                            }
                        }
                        Ok(_) => {}
                        Err(e) => failure = read_failure(&e),
                    }
                    Box::new(VecGen::new(rows, |r, _| r.block_addr).or_fail(failure))
                        as Box<dyn Generator<DomRow>>
                }
            },
            15.0,
            16.0,
        )
        .build()?;
    db.register_and_create_generator_table(&dom_def)?;

    let pdom_def = generator_table::<PostDomRow>("post_dominators")
        .estimate_rows(|| 1_000_000)
        .generator(|| {
            Box::new(VecGen::<PostDomRow>::empty(|r, _| r.block_addr))
                as Box<dyn Generator<PostDomRow>>
        })
        .full_scan_error("post_dominators requires WHERE func_addr = <addr>")
        .column_i64("func_addr", |r| r.func_addr)
        .column_i64("block_addr", |r| r.block_addr)
        .column_i64("ipdom_addr", |r| r.ipdom_addr)
        .parametric_filter(
            ["func_addr"],
            {
                let c = Rc::clone(&ctx);
                move |args| {
                    let mut failure = None;
                    let func_addr = args[0].as_i64() as u64;
                    let mut rows = Vec::new();
                    match c.analyze_func(func_addr) {
                        Ok(g) if !g.blocks.is_empty() => {
                            let (dg, addrs) = build_cfg_graph(&g);
                            let ipdom = immediate_post_dominators(&dg);
                            for (i, &pidx) in ipdom.iter().enumerate() {
                                rows.push(PostDomRow {
                                    func_addr: func_addr as i64,
                                    block_addr: addrs[i] as i64,
                                    ipdom_addr: if pidx != NO_NODE {
                                        addrs[pidx] as i64
                                    } else {
                                        0
                                    },
                                });
                            }
                        }
                        Ok(_) => {}
                        Err(e) => failure = read_failure(&e),
                    }
                    Box::new(VecGen::new(rows, |r, _| r.block_addr).or_fail(failure))
                        as Box<dyn Generator<PostDomRow>>
                }
            },
            15.0,
            16.0,
        )
        .build()?;
    db.register_and_create_generator_table(&pdom_def)?;

    let scc_def = generator_table::<SccRow>("scc")
        .estimate_rows(|| 1_000_000)
        .generator(|| {
            Box::new(VecGen::<SccRow>::empty(|r, _| r.block_addr)) as Box<dyn Generator<SccRow>>
        })
        .full_scan_error("scc requires WHERE func_addr = <addr>")
        .column_i64("func_addr", |r| r.func_addr)
        .column_i64("block_addr", |r| r.block_addr)
        .column_int("scc_id", |r| r.scc_id)
        .parametric_filter(
            ["func_addr"],
            {
                let c = Rc::clone(&ctx);
                move |args| {
                    let mut failure = None;
                    let func_addr = args[0].as_i64() as u64;
                    let mut rows = Vec::new();
                    match c.analyze_func(func_addr) {
                        Ok(g) if !g.blocks.is_empty() => {
                            let (dg, addrs) = build_cfg_graph(&g);
                            let comps = strongly_connected_components(&dg);
                            for (i, &cid) in comps.iter().enumerate() {
                                rows.push(SccRow {
                                    func_addr: func_addr as i64,
                                    block_addr: addrs[i] as i64,
                                    scc_id: cid as i32,
                                });
                            }
                        }
                        Ok(_) => {}
                        Err(e) => failure = read_failure(&e),
                    }
                    Box::new(VecGen::new(rows, |r, _| r.block_addr).or_fail(failure))
                        as Box<dyn Generator<SccRow>>
                }
            },
            15.0,
            16.0,
        )
        .build()?;
    db.register_and_create_generator_table(&scc_def)?;

    for table_name in ["loops", "disasm_loops"] {
        let loops_def = generator_table::<LoopRow>(table_name)
            .estimate_rows(|| 1_000_000)
            .generator(|| {
                Box::new(VecGen::empty(|_, i| i as i64 + 1)) as Box<dyn Generator<LoopRow>>
            })
            .full_scan_error(format!("{table_name} requires WHERE func_addr = <addr>"))
            .column_i64("func_addr", |r| r.func_addr)
            .column_i64("header_addr", |r| r.header_addr)
            .column_i64("latch_addr", |r| r.latch_addr)
            .column_int("block_count", |r| r.block_count)
            .column_text("body_addrs", |r| r.body_addrs.clone())
            .parametric_filter(
                ["func_addr"],
                {
                    let c = Rc::clone(&ctx);
                    move |args| {
                        let mut failure = None;
                        let func_addr = args[0].as_i64() as u64;
                        let rows = match c.analyze_func(func_addr) {
                            Ok(g) => collect_loops(&g, func_addr),
                            Err(e) => {
                                failure = read_failure(&e);
                                Vec::new()
                            }
                        };
                        Box::new(VecGen::new(rows, |_, i| i as i64 + 1).or_fail(failure))
                            as Box<dyn Generator<LoopRow>>
                    }
                },
                15.0,
                4.0,
            )
            .build()?;
        db.register_and_create_generator_table(&loops_def)?;
    }

    let dcalls_def = generator_table::<DisasmCallRow>("disasm_calls")
        .estimate_rows(|| 1_000_000)
        .generator(|| {
            Box::new(VecGen::<DisasmCallRow>::empty(|r, _| r.call_addr))
                as Box<dyn Generator<DisasmCallRow>>
        })
        .full_scan_error("disasm_calls requires WHERE func_addr = <addr>")
        .column_i64("func_addr", |r| r.func_addr)
        .column_i64("block_addr", |r| r.block_addr)
        .column_i64("call_addr", |r| r.call_addr)
        .column_i64("callee_addr", |r| r.callee_addr)
        .column_text("callee_name", |r| r.callee_name.clone())
        .column_text("disasm", |r| r.disasm.clone())
        .column_int("is_indirect", |r| r.is_indirect)
        .column_int("in_loop", |r| r.in_loop)
        .parametric_filter(
            ["func_addr"],
            {
                let c = Rc::clone(&ctx);
                move |args| {
                    let mut failure = None;
                    let func_addr = args[0].as_i64() as u64;
                    let mut rows = Vec::new();
                    match c.analyze_func(func_addr) {
                        Ok(g) => {
                            let (dg, addrs) = build_cfg_graph(&g);
                            let entry = addrs.iter().position(|&a| a == func_addr).unwrap_or(0);
                            let mut loop_blocks = std::collections::HashSet::new();
                            if !g.blocks.is_empty() {
                                for lp in natural_loops(&dg, entry) {
                                    for n in lp.body {
                                        loop_blocks.insert(addrs[n]);
                                    }
                                }
                            }
                            for b in &g.blocks {
                                let in_loop = i32::from(loop_blocks.contains(&b.start));
                                for ins in &b.instructions {
                                    let flow = ins.flow.as_str();
                                    if !flow.contains("call") {
                                        continue;
                                    }
                                    let is_indirect = i32::from(flow.contains("indirect"));
                                    let callee_addr =
                                        ins.pe_import
                                            .as_ref()
                                            .map(|p| p.use_site.slot_address)
                                            .or_else(|| {
                                                ins.successors.iter().copied().find(|&s| {
                                                    s != ins.address + u64::from(ins.size)
                                                })
                                            })
                                            .unwrap_or(0);
                                    let callee_name = ins
                                        .pe_import
                                        .as_ref()
                                        .and_then(|p| {
                                            p.target.name.as_ref().map(|s| s.text.clone())
                                        })
                                        .or_else(|| {
                                            (callee_addr != 0)
                                                .then(|| c.name_at(callee_addr))
                                                .flatten()
                                        })
                                        .unwrap_or_default();
                                    rows.push(DisasmCallRow {
                                        func_addr: func_addr as i64,
                                        block_addr: b.start as i64,
                                        call_addr: ins.address as i64,
                                        callee_addr: callee_addr as i64,
                                        callee_name,
                                        disasm: ins.text.clone(),
                                        is_indirect,
                                        in_loop,
                                    });
                                }
                            }
                        }
                        Err(e) => failure = read_failure(&e),
                    }
                    Box::new(VecGen::new(rows, |r, _| r.call_addr).or_fail(failure))
                        as Box<dyn Generator<DisasmCallRow>>
                }
            },
            20.0,
            12.0,
        )
        .build()?;
    db.register_and_create_generator_table(&dcalls_def)?;

    let sw_def = generator_table::<SwitchTableRow>("switch_tables")
        .estimate_rows(|| 1_000_000)
        .generator(|| {
            Box::new(VecGen::<SwitchTableRow>::empty(|r, _| r.jump_addr))
                as Box<dyn Generator<SwitchTableRow>>
        })
        .full_scan_error("switch_tables requires WHERE func_addr = <addr>")
        .column_i64("func_addr", |r| r.func_addr)
        .column_i64("jump_addr", |r| r.jump_addr)
        .column_i64("table_addr", |r| r.table_addr)
        .column_int("case_count", |r| r.case_count)
        .column_text("targets_json", |r| r.targets_json.clone())
        .parametric_filter(
            ["func_addr"],
            {
                let c = Rc::clone(&ctx);
                move |args| {
                    let mut failure = None;
                    let func_addr = args[0].as_i64() as u64;
                    let mut rows = Vec::new();
                    match c.analyze_func(func_addr) {
                        Ok(g) => {
                            for b in &g.blocks {
                                for ins in &b.instructions {
                                    if let Some(jt) = ins.jump_table.as_ref() {
                                        let v = serde_json::to_value(jt)
                                            .unwrap_or(serde_json::Value::Null);
                                        let table_addr = v
                                            .get("table_address")
                                            .and_then(|x| x.as_u64())
                                            .unwrap_or(0)
                                            as i64;
                                        rows.push(SwitchTableRow {
                                            func_addr: func_addr as i64,
                                            jump_addr: ins.address as i64,
                                            table_addr,
                                            case_count: ins.successors.len() as i32,
                                            targets_json: v.to_string(),
                                        });
                                    }
                                }
                            }
                        }
                        Err(e) => failure = read_failure(&e),
                    }
                    Box::new(VecGen::new(rows, |r, _| r.jump_addr).or_fail(failure))
                        as Box<dyn Generator<SwitchTableRow>>
                }
            },
            20.0,
            2.0,
        )
        .build()?;
    db.register_and_create_generator_table(&sw_def)?;

    let insns_def = generator_table::<InsnRow>("instructions")
        .estimate_rows(|| 1_000_000)
        .generator(|| {
            Box::new(VecGen::<InsnRow>::empty(|r, _| r.addr)) as Box<dyn Generator<InsnRow>>
        })
        .full_scan_error("instructions requires WHERE func_addr = <addr>")
        .column_i64("func_addr", |r| r.func_addr)
        .column_i64("block_addr", |r| r.block_addr)
        .column_i64("addr", |r| r.addr)
        .column_int("size", |r| r.size)
        .column_text("mnemonic", |r| r.mnemonic.clone())
        .column_text("disasm", |r| r.disasm.clone())
        .column_text("bytes", |r| r.bytes.clone())
        .column_text("flow", |r| r.flow.clone())
        .parametric_filter(
            ["func_addr"],
            {
                let c = Rc::clone(&ctx);
                move |args| {
                    let mut failure = None;
                    let func_addr = args[0].as_i64() as u64;
                    let mut rows = Vec::new();
                    match c.analyze_func(func_addr) {
                        Ok(g) => {
                            for b in &g.blocks {
                                for ins in &b.instructions {
                                    let mnemonic =
                                        ins.text.split_whitespace().next().unwrap_or("").to_owned();
                                    rows.push(InsnRow {
                                        func_addr: func_addr as i64,
                                        block_addr: b.start as i64,
                                        addr: ins.address as i64,
                                        size: ins.size as i32,
                                        mnemonic,
                                        disasm: ins.text.clone(),
                                        bytes: ins.bytes.to_hex(),
                                        flow: ins.flow.as_str().to_owned(),
                                    });
                                }
                            }
                        }
                        Err(e) => failure = read_failure(&e),
                    }
                    Box::new(VecGen::new(rows, |r, _| r.addr).or_fail(failure))
                        as Box<dyn Generator<InsnRow>>
                }
            },
            20.0,
            64.0,
        )
        .build()?;
    db.register_and_create_generator_table(&insns_def)?;

    let ops_def = generator_table::<InsnOperandRow>("instruction_operands")
        .estimate_rows(|| 1_000_000)
        .generator(|| {
            Box::new(VecGen::<InsnOperandRow>::empty(|_, i| i as i64 + 1))
                as Box<dyn Generator<InsnOperandRow>>
        })
        .full_scan_error("instruction_operands requires WHERE func_addr = <addr>")
        .column_i64("func_addr", |r| r.func_addr)
        .column_i64("addr", |r| r.addr)
        .column_int("opnum", |r| r.opnum)
        .column_text("text", |r| r.text.clone())
        .column_text("kind", |r| r.kind.clone())
        .parametric_filter(
            ["func_addr"],
            {
                let c = Rc::clone(&ctx);
                move |args| {
                    let mut failure = None;
                    let func_addr = args[0].as_i64() as u64;
                    let mut rows = Vec::new();
                    match c.analyze_func(func_addr) {
                        Ok(g) => {
                            for b in &g.blocks {
                                for ins in &b.instructions {
                                    let trimmed = ins.text.trim();
                                    let Some((_, rest)) = trimmed.split_once(char::is_whitespace)
                                    else {
                                        continue;
                                    };
                                    for (opnum, part) in rest.split(',').enumerate() {
                                        let op = part.trim();
                                        if op.is_empty() {
                                            continue;
                                        }
                                        rows.push(InsnOperandRow {
                                            func_addr: func_addr as i64,
                                            addr: ins.address as i64,
                                            opnum: opnum as i32,
                                            text: op.to_owned(),
                                            kind: classify_operand(op).to_owned(),
                                        });
                                    }
                                }
                            }
                        }
                        Err(e) => failure = read_failure(&e),
                    }
                    Box::new(VecGen::new(rows, |_, i| i as i64 + 1).or_fail(failure))
                        as Box<dyn Generator<InsnOperandRow>>
                }
            },
            25.0,
            96.0,
        )
        .build()?;
    db.register_and_create_generator_table(&ops_def)?;

    Ok(())
}
