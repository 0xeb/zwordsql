// Copyright (c) 2024-2026 Elias Bachaalany
// SPDX-License-Identifier: LicenseRef-Human-Origin-Source-1.0
//
// This file is licensed under the Human-Origin Source License v1.0.
// See LICENSE.

use std::rc::Rc;

use anyhow::Result;
use libxsql::{ColumnType, Database, Generator, generator_table, set_vtab_error};
use zword::annotations::{self, Edit};
use zword::decompile::calls::ArgPlace;
use zword::decompile::emit::{Node as EmitNode, Stmt as EmitStmt};
use zword::decompile::hir::{
    self, CondCode, Op as HirOp, Pred, Target as HirTarget, Terminator as HirTerm, X86Cc,
};
use zword::decompile::pipeline::{Output as PipelineOutput, SsaDocument};
use zword::ir::BinaryOp;
use zword::types::store as type_store;

fn hir_of(out: &PipelineOutput) -> Option<&hir::Function> {
    out.hir.as_ref().or(match &out.ssa {
        SsaDocument::Pruned(p) => Some(&p.function),
        SsaDocument::Legacy(_) => None,
    })
}

use crate::context::ZwordContext;
use crate::tables::ir::format_ssa_var;
use crate::tables::{VecGen, read_failure, read_rows};

#[derive(Clone)]
struct PseudoLineRow {
    func_addr: i64,
    line_num: i32,
    line: String,
    addr: Option<i64>,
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
    rowid: i64,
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
struct PartialReasonRow {
    func_addr: i64,
    part: String,
    rank: i64,
    reason: String,
    code: Option<String>,
    count: i64,
    addr: Option<i64>,
    detail: Option<String>,
    kinds_total: i64,
}

fn hex_address(value: &serde_json::Value) -> Option<i64> {
    let text = value.as_str()?.strip_prefix("0x")?;
    u64::from_str_radix(text, 16).ok().map(|a| a as i64)
}

fn partial_reason_rows(func_addr: u64, reasons: &serde_json::Value) -> Vec<PartialReasonRow> {
    use serde_json::Value;
    let mut rows = Vec::new();
    let mut add_part = |part: &str, items: &[Value], kinds_total: Option<i64>| {
        let total = kinds_total.unwrap_or(items.len() as i64);
        for (index, item) in items.iter().enumerate() {
            let (reason, code, count, addr, detail) = match item {
                Value::String(text) => (text.clone(), None, 1, None, None),
                Value::Object(o) => {
                    let value = ["paths", "not_shown", "return", "part_of"]
                        .iter()
                        .find_map(|key| o.get(*key));
                    (
                        o.get("reason")
                            .and_then(Value::as_str)
                            .unwrap_or("")
                            .to_owned(),
                        o.get("code").and_then(Value::as_str).map(str::to_owned),
                        o.get("count")
                            .and_then(Value::as_i64)
                            .or_else(|| value.and_then(Value::as_i64))
                            .unwrap_or(1),
                        o.get("at")
                            .and_then(hex_address)
                            .or_else(|| value.and_then(hex_address)),
                        o.get("why").and_then(Value::as_str).map(str::to_owned),
                    )
                }
                _ => continue,
            };
            rows.push(PartialReasonRow {
                func_addr: func_addr as i64,
                part: part.to_owned(),
                rank: index as i64 + 1,
                reason,
                code,
                count,
                addr,
                detail,
                kinds_total: total,
            });
        }
    };
    match reasons {
        Value::Array(items) => add_part("types", items, None),
        Value::Object(parts) => {
            for (part, value) in parts {
                match value {
                    Value::Array(items) => add_part(part, items, None),
                    Value::Object(o) => {
                        let total = o
                            .get("reasons_shown")
                            .and_then(Value::as_str)
                            .and_then(|shown| shown.rsplit(" of ").next())
                            .and_then(|n| n.parse().ok());
                        if let Some(Value::Array(items)) = o.get("reasons") {
                            add_part(part, items, total);
                        }
                    }
                    _ => {}
                }
            }
        }
        _ => {}
    }
    rows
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

fn json_text(value: serde_json::Result<serde_json::Value>) -> String {
    match value {
        Ok(serde_json::Value::String(s)) => s,
        Ok(other) => other.to_string(),
        Err(e) => format!("<{e}>"),
    }
}

fn variant_name(value: serde_json::Result<serde_json::Value>) -> String {
    match value {
        Ok(serde_json::Value::String(s)) => s,
        Ok(serde_json::Value::Object(map)) if map.len() == 1 => {
            let (tag, inner) = map.into_iter().next().expect("one entry");
            match inner.get("kind").and_then(|k| k.as_str()) {
                Some(kind) => format!("{tag}:{kind}"),
                None => tag,
            }
        }
        Ok(serde_json::Value::Object(map)) => map.get("kind").and_then(|k| k.as_str()).map_or_else(
            || serde_json::Value::Object(map.clone()).to_string(),
            str::to_owned,
        ),
        Ok(other) => other.to_string(),
        Err(e) => format!("<{e}>"),
    }
}

fn cond_text(cond: &zword::decompile::emit::Cond) -> String {
    format!("{}v{}", if cond.negate { "!" } else { "" }, cond.value)
}

fn signed_condition(cc: CondCode) -> bool {
    match cc {
        CondCode::X86(cc) => matches!(cc, X86Cc::L | X86Cc::Ge | X86Cc::Le | X86Cc::G),
        CondCode::Aarch64(code) | CondCode::Arm32(code) => (10..=13).contains(&code),
    }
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
        HirOp::Cmp { pred, .. } => (
            "cmp",
            i32::from(matches!(
                pred,
                Pred::Slt | Pred::Sle | Pred::Sgt | Pred::Sge
            )),
            0,
        ),
        HirOp::Cond { cc, .. } => ("cond", i32::from(signed_condition(*cc)), 0),
        HirOp::Bin(bop, _, _) => (
            "binary",
            i32::from(matches!(
                bop,
                BinaryOp::ShiftArithmeticRight | BinaryOp::X86ShiftArithmeticRight
            )),
            0,
        ),
        HirOp::Ext { signed, .. } => ("ext", i32::from(*signed), 0),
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
                    text: format!("if ({})", cond_text(cond)),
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
                    text: format!("while ({})", cond_text(cond)),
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

fn collect_hir_nodes(ctx: &ZwordContext, func_addr: u64) -> Result<Vec<HirNodeRow>> {
    let out = ctx.pipeline_func(func_addr)?;
    let mut rows = Vec::new();
    let Some(hir_fn) = hir_of(&out) else {
        return Ok(rows);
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
                    text: format!("v{vid} = {}", json_text(serde_json::to_value(&val.op))),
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
                text: json_text(serde_json::to_value(&blk.term)),
            });
        }
    }
    Ok(rows)
}

type HirCalls = (Vec<HirCallRow>, Vec<HirCallArgRow>);

fn collect_hir_calls(ctx: &ZwordContext, func_addr: u64) -> Result<HirCalls> {
    let out = ctx.pipeline_func(func_addr)?;
    let mut calls = Vec::new();
    let mut args_rows = Vec::new();
    let Some(hir_fn) = hir_of(&out) else {
        return Ok((calls, args_rows));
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
            let callee_addr = rc
                .target
                .or(rc.slot)
                .or_else(|| {
                    rc.import
                        .and_then(|i| hir_fn.imports.get(i as usize))
                        .map(|transfer| transfer.use_site.slot_address)
                })
                .unwrap_or(0);
            let callee_name = (callee_addr != 0)
                .then(|| ctx.user_name_at(callee_addr))
                .flatten()
                .or_else(|| rc.name.clone())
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
                    .map(|c| variant_name(serde_json::to_value(c)))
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
                    arg_loc: match arg.place {
                        ArgPlace::Register(var) => hir_fn
                            .vars
                            .get(var as usize)
                            .map_or_else(|| format!("var{var}"), |v| format_ssa_var(&v.variable)),
                        ArgPlace::Stack { offset } => format!("stack+0x{offset:x}"),
                    },
                    arg_value: match hir_fn.values.get(arg.value as usize).map(|v| &v.op) {
                        Some(HirOp::Const(c)) => format!("0x{:x}", c.get()),
                        _ => format!("v{}", arg.value),
                    },
                });
            }
        }
    }
    Ok((calls, args_rows))
}

const LVAR_INDEX_BITS: u32 = 20;

fn lvar_rowid(ordinal: Option<usize>, var_idx: i32) -> i64 {
    match ordinal {
        Some(ordinal) => ((ordinal as i64 + 1) << LVAR_INDEX_BITS) | i64::from(var_idx),
        None => -1 - i64::from(var_idx),
    }
}

fn lvar_from_rowid(ctx: &ZwordContext, rowid: i64) -> Option<DecompLvarRow> {
    if rowid <= 0 {
        return None;
    }
    let ordinal = usize::try_from((rowid >> LVAR_INDEX_BITS) - 1).ok()?;
    let var_idx = i32::try_from(rowid & ((1 << LVAR_INDEX_BITS) - 1)).ok()?;
    let index = ctx.ensure_fn_index().ok()?;
    if ordinal >= index.len() {
        return None;
    }
    let func_addr = index.function(ordinal).address;
    collect_lvars(ctx, func_addr)
        .ok()?
        .into_iter()
        .find(|r| r.var_idx == var_idx)
}

fn collect_lvars(ctx: &ZwordContext, func_addr: u64) -> Result<Vec<DecompLvarRow>> {
    let out = ctx.pipeline_func(func_addr)?;
    let ordinal = ctx
        .ensure_fn_index()
        .ok()
        .and_then(|index| index.at_entry(func_addr))
        .map(|f| f.ordinal);
    let annots = ctx.load_annotations();
    let pinned = annots.as_ref().is_some_and(|a| {
        [annotations::VARIABLE_NAME, type_store::VARIABLE]
            .into_iter()
            .flat_map(|kind| a.kind(kind))
            .any(|(key, e)| {
                annotations::parse_variable_key(key).is_some_and(|(f, _)| f == func_addr)
                    && e.value["pin"].is_string()
            })
    });
    let artifact = if pinned {
        Some(ctx.route_decompilation_artifact(func_addr)?)
    } else {
        None
    };
    let user_name = |raw_name: &str| {
        let key = annotations::variable_key(func_addr, raw_name);
        let a = annots.as_ref()?;
        [annotations::VARIABLE_NAME, type_store::VARIABLE]
            .into_iter()
            .filter_map(|kind| a.get(kind, &key))
            .filter(|e| {
                e.value["pin"]
                    .as_str()
                    .is_none_or(|pin| artifact.as_deref() == Some(pin))
            })
            .find_map(|e| e.value.get("name").and_then(|v| v.as_str()))
            .map(str::to_owned)
    };
    let mut rows = Vec::new();
    let mut idx = 0i32;

    if let Some(emitted) = out.emitted.as_ref() {
        for (pidx, param) in emitted.summary.params.iter().enumerate() {
            let raw_name = format!("arg{}", pidx + 1);
            let user_name = user_name(&raw_name);
            rows.push(DecompLvarRow {
                rowid: lvar_rowid(ordinal, idx),
                func_addr: func_addr as i64,
                var_idx: idx,
                raw_name: raw_name.clone(),
                name: user_name.unwrap_or(raw_name),
                kind: format!("param:{}", param.name),
                bits: 64,
                is_arg: 1,
                is_join: 0,
                stack_offset: 0,
            });
            idx += 1;
        }
        for (vix, vinfo) in emitted.tree.vars.iter().enumerate() {
            let raw_name = format!("v{}", vix + 1);
            let user_name = user_name(&raw_name);
            rows.push(DecompLvarRow {
                rowid: lvar_rowid(ordinal, idx),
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
    Ok(rows)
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
        .column("addr", ColumnType::Integer, |ctx, r| match r.addr {
            Some(a) => ctx.result_i64(a),
            None => ctx.result_null(),
        })
        .column_text("bytes", |r| r.bytes.clone())
        .parametric_filter(
            ["func_addr"],
            {
                let c = Rc::clone(&ctx);
                move |args| {
                    let mut failure = None;
                    let func_addr = args[0].as_i64() as u64;
                    let mut rows = Vec::new();
                    match c.pseudocode_lines(func_addr) {
                        Ok(Ok(lines)) => {
                            for (i, l) in lines.into_iter().enumerate() {
                                rows.push(PseudoLineRow {
                                    func_addr: func_addr as i64,
                                    line_num: (i + 1) as i32,
                                    line: l.text,
                                    addr: l.addr.map(|a| a as i64),
                                    bytes: l.bytes,
                                });
                            }
                        }
                        Ok(Err(_)) => {}
                        Err(e) => failure = read_failure(&e),
                    }
                    Box::new(VecGen::new(rows, |r, _| i64::from(r.line_num)).or_fail(failure))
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
                    let rows = read_rows(collect_hir_nodes(&c, func_addr));
                    Box::new(VecGen::from_result(rows, |r, _| i64::from(r.node_id)))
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
                    let calls =
                        read_rows(collect_hir_calls(&c, args[0].as_i64() as u64).map(|(c, _)| c));
                    Box::new(VecGen::from_result(calls, |_, i| i as i64 + 1))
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
                    let arg_rows =
                        read_rows(collect_hir_calls(&c, args[0].as_i64() as u64).map(|(_, a)| a));
                    Box::new(VecGen::from_result(arg_rows, |_, i| i as i64 + 1))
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
            Box::new(VecGen::<DecompLvarRow>::empty(|r, _| r.rowid))
                as Box<dyn Generator<DecompLvarRow>>
        })
        .full_scan_error("decomp_lvars requires WHERE func_addr = <addr>")
        .row_lookup({
            let c = Rc::clone(&ctx);
            move |rowid| lvar_from_rowid(&c, rowid)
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
                    let rows = read_rows(collect_lvars(&c, args[0].as_i64() as u64));
                    Box::new(VecGen::from_result(rows, |r, _| r.rowid))
                        as Box<dyn Generator<DecompLvarRow>>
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
                    let mut failure = None;
                    let func_addr = args[0].as_i64() as u64;
                    let mut rows = Vec::new();
                    match c.pipeline_func(func_addr) {
                        Ok(out) => {
                            if let Some(hir_fn) = hir_of(&out) {
                                for iss in &hir_fn.issues {
                                    rows.push(DecompDiagRow {
                                        func_addr: func_addr as i64,
                                        category: "issue".to_owned(),
                                        kind: variant_name(serde_json::to_value(iss.kind)),
                                        addr: iss.address.unwrap_or(func_addr) as i64,
                                        detail: json_text(serde_json::to_value(iss.kind)),
                                    });
                                }
                                for assump in &hir_fn.assumptions {
                                    rows.push(DecompDiagRow {
                                        func_addr: func_addr as i64,
                                        category: "assumption".to_owned(),
                                        kind: variant_name(serde_json::to_value(assump.kind)),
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
                                    detail: json_text(serde_json::to_value(unk)),
                                });
                            }
                        }
                        Err(e) => failure = read_failure(&e),
                    }
                    Box::new(VecGen::new(rows, |_, i| i as i64 + 1).or_fail(failure))
                        as Box<dyn Generator<DecompDiagRow>>
                }
            },
            50.0,
            8.0,
        )
        .build()?;
    db.register_and_create_generator_table(&diag_def)?;

    let reasons_def = generator_table::<PartialReasonRow>("decomp_partial_reasons")
        .estimate_rows(|| 1_000_000)
        .generator(|| {
            Box::new(VecGen::<PartialReasonRow>::empty(|_, i| i as i64 + 1))
                as Box<dyn Generator<PartialReasonRow>>
        })
        .full_scan_error("decomp_partial_reasons requires WHERE func_addr = <addr>")
        .column_i64("func_addr", |r| r.func_addr)
        .column_text("part", |r| r.part.clone())
        .column_i64("rank", |r| r.rank)
        .column_text("reason", |r| r.reason.clone())
        .column("code", ColumnType::Text, |ctx, r| match &r.code {
            Some(code) => ctx.result_text(code),
            None => ctx.result_null(),
        })
        .column_i64("count", |r| r.count)
        .column("addr", ColumnType::Integer, |ctx, r| match r.addr {
            Some(addr) => ctx.result_i64(addr),
            None => ctx.result_null(),
        })
        .column("detail", ColumnType::Text, |ctx, r| match &r.detail {
            Some(detail) => ctx.result_text(detail),
            None => ctx.result_null(),
        })
        .column_i64("kinds_total", |r| r.kinds_total)
        .parametric_filter(
            ["func_addr"],
            {
                let c = Rc::clone(&ctx);
                move |args| {
                    let func_addr = args[0].as_i64() as u64;
                    let (rows, failure) = match c.partial_reasons(func_addr) {
                        Ok(reasons) => (partial_reason_rows(func_addr, &reasons), None),
                        Err(e) => (Vec::new(), read_failure(&e)),
                    };
                    Box::new(VecGen::new(rows, |_, i| i as i64 + 1).or_fail(failure))
                        as Box<dyn Generator<PartialReasonRow>>
                }
            },
            50.0,
            8.0,
        )
        .build()?;
    db.register_and_create_generator_table(&reasons_def)?;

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
                    let mut failure = None;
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
                                        .map(|x| variant_name(serde_json::to_value(x)))
                                        .unwrap_or_default(),
                                    em.summary.params.len() as i32,
                                    variant_name(serde_json::to_value(em.summary.returns)),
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
                        Err(e) => failure = read_failure(&e),
                    }
                    Box::new(VecGen::new(rows, |r, _| r.func_addr).or_fail(failure))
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
