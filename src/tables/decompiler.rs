// Copyright (c) 2024-2026 Elias Bachaalany
// SPDX-License-Identifier: LicenseRef-Human-Origin-Source-1.0
//
// This file is licensed under the Human-Origin Source License v1.0.
// See LICENSE.

use std::rc::Rc;

use anyhow::Result;
use libxsql::{Database, Generator, generator_table, set_vtab_error};
use zword::annotations::{self, Edit};
use zword::decompile::emit::{Node as EmitNode, Stmt as EmitStmt};
use zword::decompile::hir::{self, Op as HirOp, Target as HirTarget, Terminator as HirTerm};
use zword::decompile::pipeline::{Output as PipelineOutput, SsaDocument};

fn hir_of(out: &PipelineOutput) -> Option<&hir::Function> {
    out.hir.as_ref().or(match &out.ssa {
        SsaDocument::Pruned(p) => Some(&p.function),
        SsaDocument::Legacy(_) => None,
    })
}

use crate::context::ZwordContext;
use crate::tables::VecGen;

#[derive(Clone)]
struct PseudoLineRow {
    func_addr: i64,
    line_num: i32,
    line: String,
    addr: i64,
    bytes: String,
}

#[derive(Clone)]
struct HirNodeRow {
    func_addr: i64,
    node_id: i32,
    parent_id: i32,
    depth: i32,
    block_addr: i64,
    addr: i64,
    kind: String,
    op_name: String,
    in_loop: i32,
    in_if: i32,
    is_signed: i32,
    is_indirect: i32,
    target_addr: i64,
    text: String,
}

#[derive(Clone)]
struct HirCallRow {
    func_addr: i64,
    call_idx: i32,
    call_addr: i64,
    callee_addr: i64,
    callee_name: String,
    kind: String,
    convention: String,
    arg_count: i32,
    is_indirect: i32,
    in_loop: i32,
    in_if: i32,
}

#[derive(Clone)]
struct HirCallArgRow {
    func_addr: i64,
    call_idx: i32,
    call_addr: i64,
    callee_addr: i64,
    callee_name: String,
    arg_idx: i32,
    arg_loc: String,
    arg_value: String,
}

#[derive(Clone)]
struct DecompLvarRow {
    func_addr: i64,
    var_idx: i32,
    raw_name: String,
    name: String,
    kind: String,
    bits: i32,
    is_arg: i32,
    is_join: i32,
    stack_offset: i64,
}

#[derive(Clone)]
struct DecompDiagRow {
    func_addr: i64,
    category: String,
    kind: String,
    addr: i64,
    detail: String,
}

#[derive(Clone)]
struct FuncSummaryRow {
    func_addr: i64,
    name: String,
    status: String,
    boundary_confidence: String,
    convention: String,
    param_count: i32,
    returns_kind: String,
    return_reg: String,
    preserved_regs: String,
    call_count: i32,
    tail_call_count: i32,
    return_count: i32,
    if_count: i32,
    loop_count: i32,
    switch_count: i32,
    goto_count: i32,
    unknown_count: i32,
}

fn hir_op_tag(op: &HirOp) -> (&'static str, i32, i32) {
    match op {
        HirOp::Const(_) => ("const", 0, 0),
        HirOp::LiveIn(_) => ("live_in", 0, 0),
        HirOp::Phi { .. } => ("phi", 0, 0),
        HirOp::Load { .. } => ("load", 0, 0),
        HirOp::Store { .. } => ("store", 0, 0),
        HirOp::Call(cs) => {
            let indirect = i32::from(!matches!(cs.target, HirTarget::Direct { .. }));
            ("call", 0, indirect)
        }
        HirOp::Cmp { .. } => ("cmp", 0, 0),
        HirOp::Bin(bop, _, _) => {
            let s = format!("{bop:?}").to_lowercase();
            let signed = i32::from(
                s.contains("sdiv")
                    || s.contains("srem")
                    || s.contains("sar")
                    || s.contains("smul")
                    || s.contains("slt")
                    || s.contains("sle"),
            );
            ("binary", signed, 0)
        }
        HirOp::Not(_) | HirOp::Neg(_) => ("unary", 0, 0),
        HirOp::Select { .. } => ("select", 0, 0),
        HirOp::Result { .. } => ("result", 0, 0),
        HirOp::Intrinsic { .. } => ("intrinsic", 0, 0),
        HirOp::Unknown { .. } => ("unknown", 0, 0),
        _ => ("other", 0, 0),
    }
}

#[allow(clippy::too_many_arguments)]
fn walk_emit_nodes(
    func_addr: u64,
    hir_fn: &hir::Function,
    nodes: &[EmitNode],
    parent_id: i32,
    depth: i32,
    in_loop: bool,
    in_if: bool,
    out: &mut Vec<HirNodeRow>,
) {
    for node in nodes {
        let my_id = out.len() as i32 + 1;
        match node {
            EmitNode::If {
                block,
                cond,
                then_,
                else_,
            } => {
                let baddr = hir_fn.blocks.get(*block as usize).map_or(0, |b| b.start);
                out.push(HirNodeRow {
                    func_addr: func_addr as i64,
                    node_id: my_id,
                    parent_id,
                    depth,
                    block_addr: baddr as i64,
                    addr: baddr as i64,
                    kind: "stmt".to_owned(),
                    op_name: "if".to_owned(),
                    in_loop: i32::from(in_loop),
                    in_if: i32::from(in_if),
                    is_signed: 0,
                    is_indirect: 0,
                    target_addr: 0,
                    text: format!("if ({cond:?})"),
                });
                walk_emit_nodes(
                    func_addr,
                    hir_fn,
                    then_,
                    my_id,
                    depth + 1,
                    in_loop,
                    true,
                    out,
                );
                walk_emit_nodes(
                    func_addr,
                    hir_fn,
                    else_,
                    my_id,
                    depth + 1,
                    in_loop,
                    true,
                    out,
                );
            }
            EmitNode::While {
                header,
                prelude,
                cond,
                body,
            } => {
                let baddr = hir_fn.blocks.get(*header as usize).map_or(0, |b| b.start);
                out.push(HirNodeRow {
                    func_addr: func_addr as i64,
                    node_id: my_id,
                    parent_id,
                    depth,
                    block_addr: baddr as i64,
                    addr: baddr as i64,
                    kind: "stmt".to_owned(),
                    op_name: "while".to_owned(),
                    in_loop: i32::from(in_loop),
                    in_if: i32::from(in_if),
                    is_signed: 0,
                    is_indirect: 0,
                    target_addr: 0,
                    text: format!("while ({cond:?})"),
                });
                walk_emit_nodes(
                    func_addr,
                    hir_fn,
                    prelude,
                    my_id,
                    depth + 1,
                    true,
                    in_if,
                    out,
                );
                walk_emit_nodes(func_addr, hir_fn, body, my_id, depth + 1, true, in_if, out);
            }
            EmitNode::DoWhile { latch, body, .. } => {
                let baddr = hir_fn.blocks.get(*latch as usize).map_or(0, |b| b.start);
                out.push(HirNodeRow {
                    func_addr: func_addr as i64,
                    node_id: my_id,
                    parent_id,
                    depth,
                    block_addr: baddr as i64,
                    addr: baddr as i64,
                    kind: "stmt".to_owned(),
                    op_name: "do_while".to_owned(),
                    in_loop: i32::from(in_loop),
                    in_if: i32::from(in_if),
                    is_signed: 0,
                    is_indirect: 0,
                    target_addr: 0,
                    text: "do_while".to_owned(),
                });
                walk_emit_nodes(func_addr, hir_fn, body, my_id, depth + 1, true, in_if, out);
            }
            EmitNode::Loop { header, body } => {
                let baddr = hir_fn.blocks.get(*header as usize).map_or(0, |b| b.start);
                out.push(HirNodeRow {
                    func_addr: func_addr as i64,
                    node_id: my_id,
                    parent_id,
                    depth,
                    block_addr: baddr as i64,
                    addr: baddr as i64,
                    kind: "stmt".to_owned(),
                    op_name: "loop".to_owned(),
                    in_loop: i32::from(in_loop),
                    in_if: i32::from(in_if),
                    is_signed: 0,
                    is_indirect: 0,
                    target_addr: 0,
                    text: "loop".to_owned(),
                });
                walk_emit_nodes(func_addr, hir_fn, body, my_id, depth + 1, true, in_if, out);
            }
            EmitNode::Switch {
                block,
                cases,
                default,
                ..
            } => {
                let baddr = hir_fn.blocks.get(*block as usize).map_or(0, |b| b.start);
                out.push(HirNodeRow {
                    func_addr: func_addr as i64,
                    node_id: my_id,
                    parent_id,
                    depth,
                    block_addr: baddr as i64,
                    addr: baddr as i64,
                    kind: "stmt".to_owned(),
                    op_name: "switch".to_owned(),
                    in_loop: i32::from(in_loop),
                    in_if: i32::from(in_if),
                    is_signed: 0,
                    is_indirect: 0,
                    target_addr: 0,
                    text: format!("switch ({} cases)", cases.len()),
                });
                for case in cases {
                    walk_emit_nodes(
                        func_addr,
                        hir_fn,
                        &case.body,
                        my_id,
                        depth + 1,
                        in_loop,
                        true,
                        out,
                    );
                }
                if let Some(def) = default {
                    walk_emit_nodes(func_addr, hir_fn, def, my_id, depth + 1, in_loop, true, out);
                }
            }
            EmitNode::Exit { block } => {
                let baddr = hir_fn.blocks.get(*block as usize).map_or(0, |b| b.start);
                let op_name = hir_fn
                    .blocks
                    .get(*block as usize)
                    .map(|b| match &b.term {
                        HirTerm::Return { .. } => "return",
                        HirTerm::TailCall { .. } => "tail_call",
                        _ => "exit",
                    })
                    .unwrap_or("exit");
                out.push(HirNodeRow {
                    func_addr: func_addr as i64,
                    node_id: my_id,
                    parent_id,
                    depth,
                    block_addr: baddr as i64,
                    addr: baddr as i64,
                    kind: "stmt".to_owned(),
                    op_name: op_name.to_owned(),
                    in_loop: i32::from(in_loop),
                    in_if: i32::from(in_if),
                    is_signed: 0,
                    is_indirect: 0,
                    target_addr: 0,
                    text: op_name.to_owned(),
                });
            }
            EmitNode::Stmt(stmt) => {
                let (op_name, is_signed, is_indirect, target_addr, text) = match stmt {
                    EmitStmt::Assign { var, value } => {
                        let (vop, s, ind, tgt) = describe_hir_value(hir_fn, *value);
                        (
                            if vop == "call" { "call" } else { "assign" },
                            s,
                            ind,
                            tgt,
                            format!("v{var} = {vop}(val#{value})"),
                        )
                    }
                    EmitStmt::Copy { var, source } => {
                        ("assign", 0, 0, 0, format!("v{var} = val#{source}"))
                    }
                    EmitStmt::Move { dst, src } => ("assign", 0, 0, 0, format!("v{dst} = v{src}")),
                    EmitStmt::Effect { value, .. } => {
                        let (vop, s, ind, tgt) = describe_hir_value(hir_fn, *value);
                        (vop, s, ind, tgt, format!("{vop}(val#{value})"))
                    }
                    EmitStmt::MemJoin { .. } | EmitStmt::HiddenSave { .. } => continue,
                };
                out.push(HirNodeRow {
                    func_addr: func_addr as i64,
                    node_id: my_id,
                    parent_id,
                    depth,
                    block_addr: func_addr as i64,
                    addr: func_addr as i64,
                    kind: "stmt".to_owned(),
                    op_name: op_name.to_owned(),
                    in_loop: i32::from(in_loop),
                    in_if: i32::from(in_if),
                    is_signed,
                    is_indirect,
                    target_addr,
                    text,
                });
            }
            EmitNode::Goto { target, .. } => {
                let baddr = hir_fn.blocks.get(*target as usize).map_or(0, |b| b.start);
                out.push(HirNodeRow {
                    func_addr: func_addr as i64,
                    node_id: my_id,
                    parent_id,
                    depth,
                    block_addr: baddr as i64,
                    addr: baddr as i64,
                    kind: "stmt".to_owned(),
                    op_name: "goto".to_owned(),
                    in_loop: i32::from(in_loop),
                    in_if: i32::from(in_if),
                    is_signed: 0,
                    is_indirect: 0,
                    target_addr: baddr as i64,
                    text: format!("goto 0x{baddr:x}"),
                });
            }
            EmitNode::Break { .. }
            | EmitNode::Continue { .. }
            | EmitNode::Label(_)
            | EmitNode::Landing { .. } => {}
        }
    }
}

fn describe_hir_value(hir_fn: &hir::Function, vid: u32) -> (&'static str, i32, i32, i64) {
    let Some(val) = hir_fn.values.get(vid as usize) else {
        return ("unknown", 0, 0, 0);
    };
    let (tag, signed, indirect) = hir_op_tag(&val.op);
    let target = match &val.op {
        HirOp::Call(cs) => match cs.target {
            HirTarget::Direct { address } => address as i64,
            _ => 0,
        },
        _ => 0,
    };
    (tag, signed, indirect, target)
}

fn collect_hir_nodes(ctx: &ZwordContext, func_addr: u64) -> Vec<HirNodeRow> {
    let Ok(out) = ctx.pipeline_func(func_addr) else {
        return Vec::new();
    };
    let mut rows = Vec::new();
    let Some(hir_fn) = hir_of(&out) else {
        return rows;
    };

    if let Some(emitted) = out.emitted.as_ref() {
        walk_emit_nodes(
            func_addr,
            hir_fn,
            &emitted.tree.nodes,
            0,
            0,
            false,
            false,
            &mut rows,
        );
    }

    for blk in &hir_fn.blocks {
        let in_loop = i32::from(blk.loop_header.is_some());
        for &vid in &blk.body {
            if let Some(val) = hir_fn.values.get(vid as usize) {
                let (op_name, is_signed, is_indirect) = hir_op_tag(&val.op);
                let target_addr = match &val.op {
                    HirOp::Call(cs) => match cs.target {
                        HirTarget::Direct { address } => address as i64,
                        _ => 0,
                    },
                    _ => 0,
                };
                let nid = rows.len() as i32 + 1;
                rows.push(HirNodeRow {
                    func_addr: func_addr as i64,
                    node_id: nid,
                    parent_id: 0,
                    depth: 1,
                    block_addr: blk.start as i64,
                    addr: blk.start as i64,
                    kind: "expr".to_owned(),
                    op_name: op_name.to_owned(),
                    in_loop,
                    in_if: 0,
                    is_signed,
                    is_indirect,
                    target_addr,
                    text: format!("{:?}", val.op),
                });
            }
        }
        let term_op = match &blk.term {
            HirTerm::Return { .. } => Some("return"),
            HirTerm::Branch { .. } => Some("branch"),
            HirTerm::Switch { .. } => Some("switch"),
            HirTerm::TailCall { .. } => Some("tail_call"),
            _ => None,
        };
        if let Some(op_name) = term_op {
            let nid = rows.len() as i32 + 1;
            rows.push(HirNodeRow {
                func_addr: func_addr as i64,
                node_id: nid,
                parent_id: 0,
                depth: 1,
                block_addr: blk.start as i64,
                addr: blk.start as i64,
                kind: "term".to_owned(),
                op_name: op_name.to_owned(),
                in_loop,
                in_if: 0,
                is_signed: 0,
                is_indirect: 0,
                target_addr: 0,
                text: format!("{:?}", blk.term),
            });
        }
    }
    rows
}

fn collect_hir_calls(ctx: &ZwordContext, func_addr: u64) -> (Vec<HirCallRow>, Vec<HirCallArgRow>) {
    let Ok(out) = ctx.pipeline_func(func_addr) else {
        return (Vec::new(), Vec::new());
    };
    let mut calls = Vec::new();
    let mut args_rows = Vec::new();
    let Some(hir_fn) = hir_of(&out) else {
        return (calls, args_rows);
    };

    let mut insn_in_loop = vec![false; hir_fn.insns.len()];
    for blk in &hir_fn.blocks {
        if blk.loop_header.is_some() {
            let start = blk.first_insn as usize;
            let end = (start + blk.insn_count as usize).min(insn_in_loop.len());
            for slot in &mut insn_in_loop[start..end] {
                *slot = true;
            }
        }
    }

    if let Some(emitted) = out.emitted.as_ref() {
        for (cidx, rc) in emitted.calls.calls.iter().enumerate() {
            let call_addr = hir_fn
                .insns
                .get(rc.instruction as usize)
                .map_or(func_addr, |i| i.address);
            let callee_addr = rc.target.or(rc.slot).unwrap_or(0);
            let callee_name = rc
                .name
                .clone()
                .or_else(|| {
                    (callee_addr != 0)
                        .then(|| ctx.name_at(callee_addr))
                        .flatten()
                })
                .unwrap_or_default();
            let kind_str = format!("{:?}", rc.kind).to_lowercase();
            let is_indirect = i32::from(kind_str.contains("indirect") || rc.target.is_none());
            let in_loop = i32::from(
                insn_in_loop
                    .get(rc.instruction as usize)
                    .copied()
                    .unwrap_or(false),
            );
            calls.push(HirCallRow {
                func_addr: func_addr as i64,
                call_idx: cidx as i32,
                call_addr: call_addr as i64,
                callee_addr: callee_addr as i64,
                callee_name: callee_name.clone(),
                kind: kind_str,
                convention: rc
                    .convention
                    .map(|c| format!("{c:?}").to_lowercase())
                    .unwrap_or_default(),
                arg_count: rc.args.len() as i32,
                is_indirect,
                in_loop,
                in_if: 0,
            });
            for (aidx, arg) in rc.args.iter().enumerate() {
                args_rows.push(HirCallArgRow {
                    func_addr: func_addr as i64,
                    call_idx: cidx as i32,
                    call_addr: call_addr as i64,
                    callee_addr: callee_addr as i64,
                    callee_name: callee_name.clone(),
                    arg_idx: aidx as i32,
                    arg_loc: format!("{:?}", arg.place),
                    arg_value: format!("{arg:?}"),
                });
            }
        }
    }
    (calls, args_rows)
}

fn collect_lvars(ctx: &ZwordContext, func_addr: u64) -> Vec<DecompLvarRow> {
    let Ok(out) = ctx.pipeline_func(func_addr) else {
        return Vec::new();
    };
    let annots = ctx.load_annotations();
    let mut rows = Vec::new();
    let mut idx = 0i32;

    if let Some(emitted) = out.emitted.as_ref() {
        for (pidx, param) in emitted.summary.params.iter().enumerate() {
            let raw_name = format!("arg{}", pidx + 1);
            let key = annotations::variable_key(func_addr, &raw_name);
            let user_name = annots
                .as_ref()
                .and_then(|a| a.get(annotations::VARIABLE_NAME, &key))
                .and_then(|e| e.value.get("name").and_then(|v| v.as_str()))
                .map(str::to_owned);
            rows.push(DecompLvarRow {
                func_addr: func_addr as i64,
                var_idx: idx,
                raw_name: raw_name.clone(),
                name: user_name.unwrap_or(raw_name),
                kind: format!("param:{param:?}"),
                bits: 64,
                is_arg: 1,
                is_join: 0,
                stack_offset: 0,
            });
            idx += 1;
        }
        for (vix, vinfo) in emitted.tree.vars.iter().enumerate() {
            let raw_name = format!("v{}", vix + 1);
            let key = annotations::variable_key(func_addr, &raw_name);
            let user_name = annots
                .as_ref()
                .and_then(|a| a.get(annotations::VARIABLE_NAME, &key))
                .and_then(|e| e.value.get("name").and_then(|v| v.as_str()))
                .map(str::to_owned);
            rows.push(DecompLvarRow {
                func_addr: func_addr as i64,
                var_idx: idx,
                raw_name: raw_name.clone(),
                name: user_name.unwrap_or(raw_name),
                kind: format!("{:?}", vinfo.class).to_lowercase(),
                bits: i32::from(vinfo.bits),
                is_arg: 0,
                is_join: i32::from(vinfo.web),
                stack_offset: 0,
            });
            idx += 1;
        }
    }
    rows
}

pub fn register(db: &mut Database, ctx: Rc<ZwordContext>) -> Result<()> {
    let pseudo_def = generator_table::<PseudoLineRow>("pseudocode")
        .estimate_rows(|| 1_000_000)
        .generator(|| {
            Box::new(VecGen::<PseudoLineRow>::empty(|r, _| i64::from(r.line_num)))
                as Box<dyn Generator<PseudoLineRow>>
        })
        .full_scan_error("pseudocode requires WHERE func_addr = <addr>")
        .column_i64("func_addr", |r| r.func_addr)
        .column_int("line_num", |r| r.line_num)
        .column_text("line", |r| r.line.clone())
        .column_i64("addr", |r| r.addr)
        .column_text("bytes", |r| r.bytes.clone())
        .parametric_filter(
            ["func_addr"],
            {
                let c = Rc::clone(&ctx);
                move |args| {
                    let func_addr = args[0].as_i64() as u64;
                    let mut rows = Vec::new();
                    match c.decompile_func(func_addr) {
                        Ok(val) => {
                            if let Some(lines) = val.get("lines").and_then(|v| v.as_array()) {
                                for (i, entry) in lines.iter().enumerate() {
                                    let line = entry
                                        .get("annotated_text")
                                        .or_else(|| entry.get("text"))
                                        .and_then(|v| v.as_str())
                                        .unwrap_or("")
                                        .to_owned();
                                    let src = entry.get("source");
                                    let addr = src
                                        .and_then(|s| s.get("address"))
                                        .and_then(|v| v.as_str())
                                        .and_then(|s| {
                                            u64::from_str_radix(s.trim_start_matches("0x"), 16).ok()
                                        })
                                        .unwrap_or(0)
                                        as i64;
                                    let bytes = src
                                        .and_then(|s| s.get("bytes"))
                                        .and_then(|v| v.as_str())
                                        .unwrap_or("")
                                        .to_owned();
                                    rows.push(PseudoLineRow {
                                        func_addr: func_addr as i64,
                                        line_num: (i + 1) as i32,
                                        line,
                                        addr,
                                        bytes,
                                    });
                                }
                            } else if let Some(text) =
                                val.get("pseudocode").and_then(|v| v.as_str())
                            {
                                for (i, line) in text.lines().enumerate() {
                                    rows.push(PseudoLineRow {
                                        func_addr: func_addr as i64,
                                        line_num: (i + 1) as i32,
                                        line: line.to_owned(),
                                        addr: 0,
                                        bytes: String::new(),
                                    });
                                }
                            }
                        }
                        Err(e) => set_vtab_error(e.to_string()),
                    }
                    Box::new(VecGen::new(rows, |r, _| i64::from(r.line_num)))
                        as Box<dyn Generator<PseudoLineRow>>
                }
            },
            100.0,
            40.0,
        )
        .build()?;
    db.register_and_create_generator_table(&pseudo_def)?;

    let hir_def = generator_table::<HirNodeRow>("hir")
        .estimate_rows(|| 1_000_000)
        .generator(|| {
            Box::new(VecGen::<HirNodeRow>::empty(|r, _| i64::from(r.node_id)))
                as Box<dyn Generator<HirNodeRow>>
        })
        .full_scan_error("hir requires WHERE func_addr = <addr>")
        .column_i64("func_addr", |r| r.func_addr)
        .column_int("node_id", |r| r.node_id)
        .column_int("parent_id", |r| r.parent_id)
        .column_int("depth", |r| r.depth)
        .column_i64("block_addr", |r| r.block_addr)
        .column_i64("addr", |r| r.addr)
        .column_text("kind", |r| r.kind.clone())
        .column_text("op_name", |r| r.op_name.clone())
        .column_int("in_loop", |r| r.in_loop)
        .column_int("in_if", |r| r.in_if)
        .column_int("is_signed", |r| r.is_signed)
        .column_int("is_indirect", |r| r.is_indirect)
        .column_i64("target_addr", |r| r.target_addr)
        .column_text("text", |r| r.text.clone())
        .parametric_filter(
            ["func_addr"],
            {
                let c = Rc::clone(&ctx);
                move |args| {
                    let func_addr = args[0].as_i64() as u64;
                    let rows = collect_hir_nodes(&c, func_addr);
                    Box::new(VecGen::new(rows, |r, _| i64::from(r.node_id)))
                        as Box<dyn Generator<HirNodeRow>>
                }
            },
            60.0,
            64.0,
        )
        .build()?;
    db.register_and_create_generator_table(&hir_def)?;

    let hcalls_def = generator_table::<HirCallRow>("hir_calls")
        .estimate_rows(|| 1_000_000)
        .generator(|| {
            Box::new(VecGen::<HirCallRow>::empty(|_, i| i as i64 + 1))
                as Box<dyn Generator<HirCallRow>>
        })
        .full_scan_error("hir_calls requires WHERE func_addr = <addr>")
        .column_i64("func_addr", |r| r.func_addr)
        .column_int("call_idx", |r| r.call_idx)
        .column_i64("call_addr", |r| r.call_addr)
        .column_i64("callee_addr", |r| r.callee_addr)
        .column_text("callee_name", |r| r.callee_name.clone())
        .column_text("kind", |r| r.kind.clone())
        .column_text("convention", |r| r.convention.clone())
        .column_int("arg_count", |r| r.arg_count)
        .column_int("is_indirect", |r| r.is_indirect)
        .column_int("in_loop", |r| r.in_loop)
        .column_int("in_if", |r| r.in_if)
        .parametric_filter(
            ["func_addr"],
            {
                let c = Rc::clone(&ctx);
                move |args| {
                    let (calls, _) = collect_hir_calls(&c, args[0].as_i64() as u64);
                    Box::new(VecGen::new(calls, |_, i| i as i64 + 1))
                        as Box<dyn Generator<HirCallRow>>
                }
            },
            50.0,
            12.0,
        )
        .build()?;
    db.register_and_create_generator_table(&hcalls_def)?;

    let hargs_def = generator_table::<HirCallArgRow>("hir_call_args")
        .estimate_rows(|| 1_000_000)
        .generator(|| {
            Box::new(VecGen::<HirCallArgRow>::empty(|_, i| i as i64 + 1))
                as Box<dyn Generator<HirCallArgRow>>
        })
        .full_scan_error("hir_call_args requires WHERE func_addr = <addr>")
        .column_i64("func_addr", |r| r.func_addr)
        .column_int("call_idx", |r| r.call_idx)
        .column_i64("call_addr", |r| r.call_addr)
        .column_i64("callee_addr", |r| r.callee_addr)
        .column_text("callee_name", |r| r.callee_name.clone())
        .column_int("arg_idx", |r| r.arg_idx)
        .column_text("arg_loc", |r| r.arg_loc.clone())
        .column_text("arg_value", |r| r.arg_value.clone())
        .parametric_filter(
            ["func_addr"],
            {
                let c = Rc::clone(&ctx);
                move |args| {
                    let (_, arg_rows) = collect_hir_calls(&c, args[0].as_i64() as u64);
                    Box::new(VecGen::new(arg_rows, |_, i| i as i64 + 1))
                        as Box<dyn Generator<HirCallArgRow>>
                }
            },
            50.0,
            24.0,
        )
        .build()?;
    db.register_and_create_generator_table(&hargs_def)?;

    let lvars_def = generator_table::<DecompLvarRow>("decomp_lvars")
        .estimate_rows(|| 1_000_000)
        .generator(|| {
            Box::new(VecGen::<DecompLvarRow>::empty(|r, _| {
                (r.func_addr << 16) ^ i64::from(r.var_idx)
            })) as Box<dyn Generator<DecompLvarRow>>
        })
        .full_scan_error("decomp_lvars requires WHERE func_addr = <addr>")
        .row_lookup({
            let c = Rc::clone(&ctx);
            move |rowid| {
                let var_idx = (rowid & 0xffff) as i32;
                let func_addr = (rowid as u64) >> 16;
                collect_lvars(&c, func_addr)
                    .into_iter()
                    .find(|r| r.var_idx == var_idx)
            }
        })
        .column_i64("func_addr", |r| r.func_addr)
        .column_int("var_idx", |r| r.var_idx)
        .column_text("raw_name", |r| r.raw_name.clone())
        .column_text_rw("name", |r| r.name.clone(), {
            let c = Rc::clone(&ctx);
            move |row, new_name| {
                if let Err(msg) = annotations::validate_variable_name(new_name) {
                    set_vtab_error(&msg);
                    return false;
                }
                let key = annotations::variable_key(row.func_addr as u64, &row.raw_name);
                let edit = Edit::set(
                    annotations::VARIABLE_NAME,
                    key,
                    serde_json::json!({ "name": new_name, "pin": null }),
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
        .column_text("kind", |r| r.kind.clone())
        .column_int("bits", |r| r.bits)
        .column_int("is_arg", |r| r.is_arg)
        .column_int("is_join", |r| r.is_join)
        .column_i64("stack_offset", |r| r.stack_offset)
        .parametric_filter(
            ["func_addr"],
            {
                let c = Rc::clone(&ctx);
                move |args| {
                    let rows = collect_lvars(&c, args[0].as_i64() as u64);
                    Box::new(VecGen::new(rows, |r, _| {
                        (r.func_addr << 16) ^ i64::from(r.var_idx)
                    })) as Box<dyn Generator<DecompLvarRow>>
                }
            },
            50.0,
            16.0,
        )
        .build()?;
    db.register_and_create_generator_table(&lvars_def)?;

    let diag_def = generator_table::<DecompDiagRow>("decomp_diagnostics")
        .estimate_rows(|| 1_000_000)
        .generator(|| {
            Box::new(VecGen::<DecompDiagRow>::empty(|_, i| i as i64 + 1))
                as Box<dyn Generator<DecompDiagRow>>
        })
        .full_scan_error("decomp_diagnostics requires WHERE func_addr = <addr>")
        .column_i64("func_addr", |r| r.func_addr)
        .column_text("category", |r| r.category.clone())
        .column_text("kind", |r| r.kind.clone())
        .column_i64("addr", |r| r.addr)
        .column_text("detail", |r| r.detail.clone())
        .parametric_filter(
            ["func_addr"],
            {
                let c = Rc::clone(&ctx);
                move |args| {
                    let func_addr = args[0].as_i64() as u64;
                    let mut rows = Vec::new();
                    match c.pipeline_func(func_addr) {
                        Ok(out) => {
                            if let Some(hir_fn) = hir_of(&out) {
                                for iss in &hir_fn.issues {
                                    rows.push(DecompDiagRow {
                                        func_addr: func_addr as i64,
                                        category: "issue".to_owned(),
                                        kind: format!("{:?}", iss.kind).to_lowercase(),
                                        addr: iss.address.unwrap_or(func_addr) as i64,
                                        detail: format!("{:?}", iss.kind),
                                    });
                                }
                                for assump in &hir_fn.assumptions {
                                    rows.push(DecompDiagRow {
                                        func_addr: func_addr as i64,
                                        category: "assumption".to_owned(),
                                        kind: format!("{:?}", assump.kind),
                                        addr: func_addr as i64,
                                        detail: format!("id={}", assump.id),
                                    });
                                }
                            }
                            for unk in &out.decompilation.unknowns {
                                rows.push(DecompDiagRow {
                                    func_addr: func_addr as i64,
                                    category: "unknown".to_owned(),
                                    kind: "unknown".to_owned(),
                                    addr: func_addr as i64,
                                    detail: format!("{unk:?}"),
                                });
                            }
                        }
                        Err(e) => set_vtab_error(e.to_string()),
                    }
                    Box::new(VecGen::new(rows, |_, i| i as i64 + 1))
                        as Box<dyn Generator<DecompDiagRow>>
                }
            },
            50.0,
            8.0,
        )
        .build()?;
    db.register_and_create_generator_table(&diag_def)?;

    let sum_def = generator_table::<FuncSummaryRow>("func_summaries")
        .estimate_rows(|| 1_000_000)
        .generator(|| {
            Box::new(VecGen::<FuncSummaryRow>::empty(|r, _| r.func_addr))
                as Box<dyn Generator<FuncSummaryRow>>
        })
        .full_scan_error("func_summaries requires WHERE func_addr = <addr>")
        .column_i64("func_addr", |r| r.func_addr)
        .column_text("name", |r| r.name.clone())
        .column_text("status", |r| r.status.clone())
        .column_text("boundary_confidence", |r| r.boundary_confidence.clone())
        .column_text("convention", |r| r.convention.clone())
        .column_int("param_count", |r| r.param_count)
        .column_text("returns_kind", |r| r.returns_kind.clone())
        .column_text("return_reg", |r| r.return_reg.clone())
        .column_text("preserved_regs", |r| r.preserved_regs.clone())
        .column_int("call_count", |r| r.call_count)
        .column_int("tail_call_count", |r| r.tail_call_count)
        .column_int("return_count", |r| r.return_count)
        .column_int("if_count", |r| r.if_count)
        .column_int("loop_count", |r| r.loop_count)
        .column_int("switch_count", |r| r.switch_count)
        .column_int("goto_count", |r| r.goto_count)
        .column_int("unknown_count", |r| r.unknown_count)
        .parametric_filter(
            ["func_addr"],
            {
                let c = Rc::clone(&ctx);
                move |args| {
                    let func_addr = args[0].as_i64() as u64;
                    let mut rows = Vec::new();
                    match c.pipeline_func(func_addr) {
                        Ok(out) => {
                            let name = c
                                .name_at(func_addr)
                                .unwrap_or_else(|| format!("sub_{func_addr:x}"));
                            let (
                                convention,
                                param_count,
                                returns_kind,
                                return_reg,
                                preserved_regs,
                                call_count,
                                tail_call_count,
                                return_count,
                                if_count,
                                loop_count,
                                switch_count,
                                goto_count,
                            ) = if let Some(em) = out.emitted.as_ref() {
                                (
                                    em.summary
                                        .convention
                                        .map(|x| format!("{x:?}").to_lowercase())
                                        .unwrap_or_default(),
                                    em.summary.params.len() as i32,
                                    format!("{:?}", em.summary.returns).to_lowercase(),
                                    em.summary.return_register.clone().unwrap_or_default(),
                                    em.summary.preserved.join(","),
                                    em.summary.call_count as i32,
                                    em.summary.tail_call_count as i32,
                                    em.summary.return_count as i32,
                                    em.tree.stats.ifs as i32,
                                    em.tree.stats.loops as i32,
                                    em.tree.stats.switches as i32,
                                    em.tree.stats.gotos as i32,
                                )
                            } else {
                                (
                                    String::new(),
                                    0,
                                    String::new(),
                                    String::new(),
                                    String::new(),
                                    0,
                                    0,
                                    0,
                                    0,
                                    0,
                                    0,
                                    0,
                                )
                            };
                            rows.push(FuncSummaryRow {
                                func_addr: func_addr as i64,
                                name,
                                status: format!("{:?}", out.decompilation.status).to_lowercase(),
                                boundary_confidence: format!(
                                    "{:?}",
                                    out.decompilation.boundary_confidence
                                )
                                .to_lowercase(),
                                convention,
                                param_count,
                                returns_kind,
                                return_reg,
                                preserved_regs,
                                call_count,
                                tail_call_count,
                                return_count,
                                if_count,
                                loop_count,
                                switch_count,
                                goto_count,
                                unknown_count: (out.decompilation.unknowns.len()
                                    + out.decompilation.omitted_unknowns)
                                    as i32,
                            });
                        }
                        Err(e) => set_vtab_error(e.to_string()),
                    }
                    Box::new(VecGen::new(rows, |r, _| r.func_addr))
                        as Box<dyn Generator<FuncSummaryRow>>
                }
            },
            60.0,
            1.0,
        )
        .build()?;
    db.register_and_create_generator_table(&sum_def)?;

    Ok(())
}
