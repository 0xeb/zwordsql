// Copyright (c) 2024-2026 Elias Bachaalany
// SPDX-License-Identifier: LicenseRef-Human-Origin-Source-1.0
//
// This file is licensed under the Human-Origin Source License v1.0.
// See LICENSE.

use std::rc::Rc;

use anyhow::Result;
use libxsql::{Database, Generator, generator_table};
use zword::ssa::{DefinitionOrigin, Variable};

use crate::context::ZwordContext;
use crate::tables::{VecGen, read_failure};

#[derive(Clone)]
struct IrRow {
    func_addr: i64,
    block_addr: i64,
    addr: i64,
    seq: i32,
    effect_idx: i32,
    lift_status: String,
    op_name: String,
    bytes: String,
    effect_json: String,
}

#[derive(Clone)]
struct SsaRow {
    func_addr: i64,
    block_addr: i64,
    addr: i64,
    effect_idx: i32,
    def_id: i64,
    variable: String,
    origin_kind: String,
    reads: String,
    writes: String,
    clobbers: String,
}

#[derive(Clone)]
struct SsaPhiRow {
    func_addr: i64,
    block_addr: i64,
    phi_def_id: i64,
    variable: String,
    pred_block: i64,
    input_def_id: i64,
}

pub(crate) fn format_ssa_var(var: &Variable) -> String {
    match var {
        Variable::Register { root } => root.clone(),
        Variable::SegmentBase { segment } => format!("segment:{segment}"),
        Variable::Flags => "flags".to_owned(),
        Variable::Nzcv => "nzcv".to_owned(),
        Variable::Memory => "memory".to_owned(),
        Variable::DirectionFlag => "direction_flag".to_owned(),
    }
}

fn effect_op_name(effect_val: &serde_json::Value) -> String {
    effect_val
        .get("kind")
        .or_else(|| effect_val.get("op"))
        .and_then(|v| v.as_str())
        .map(str::to_owned)
        .or_else(|| {
            effect_val
                .as_object()
                .and_then(|m| m.keys().next().cloned())
        })
        .unwrap_or_else(|| "effect".to_owned())
}

pub fn register(db: &mut Database, ctx: Rc<ZwordContext>) -> Result<()> {
    let ir_def = generator_table::<IrRow>("ir")
        .estimate_rows(|| 1_000_000)
        .generator(|| {
            Box::new(VecGen::<IrRow>::empty(|_, i| i as i64 + 1)) as Box<dyn Generator<IrRow>>
        })
        .full_scan_error("ir requires WHERE func_addr = <addr>")
        .column_i64("func_addr", |r| r.func_addr)
        .column_i64("block_addr", |r| r.block_addr)
        .column_i64("addr", |r| r.addr)
        .column_int("seq", |r| r.seq)
        .column_int("effect_idx", |r| r.effect_idx)
        .column_text("lift_status", |r| r.lift_status.clone())
        .column_text("op_name", |r| r.op_name.clone())
        .column_text("bytes", |r| r.bytes.clone())
        .column_text("effect_json", |r| r.effect_json.clone())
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
                            let mut seq = 0i32;
                            for blk in &out.ir.blocks {
                                for ins in &blk.instructions {
                                    let status = format!("{:?}", ins.status).to_lowercase();
                                    let bytes = ins.bytes.as_str().to_owned();
                                    if ins.effects.is_empty() {
                                        rows.push(IrRow {
                                            func_addr: func_addr as i64,
                                            block_addr: blk.start as i64,
                                            addr: ins.address as i64,
                                            seq,
                                            effect_idx: -1,
                                            lift_status: status,
                                            op_name: "nop".to_owned(),
                                            bytes,
                                            effect_json: "{}".to_owned(),
                                        });
                                        seq += 1;
                                    } else {
                                        for (eidx, eff) in ins.effects.iter().enumerate() {
                                            let val = serde_json::to_value(eff)
                                                .unwrap_or(serde_json::Value::Null);
                                            rows.push(IrRow {
                                                func_addr: func_addr as i64,
                                                block_addr: blk.start as i64,
                                                addr: ins.address as i64,
                                                seq,
                                                effect_idx: eidx as i32,
                                                lift_status: status.clone(),
                                                op_name: effect_op_name(&val),
                                                bytes: bytes.clone(),
                                                effect_json: val.to_string(),
                                            });
                                            seq += 1;
                                        }
                                    }
                                }
                            }
                        }
                        Err(e) => failure = read_failure(&e),
                    }
                    Box::new(VecGen::new(rows, |_, i| i as i64 + 1).or_fail(failure))
                        as Box<dyn Generator<IrRow>>
                }
            },
            40.0,
            128.0,
        )
        .build()?;
    db.register_and_create_generator_table(&ir_def)?;

    let ssa_def = generator_table::<SsaRow>("ssa")
        .estimate_rows(|| 1_000_000)
        .generator(|| {
            Box::new(VecGen::<SsaRow>::empty(|_, i| i as i64 + 1)) as Box<dyn Generator<SsaRow>>
        })
        .full_scan_error("ssa requires WHERE func_addr = <addr>")
        .column_i64("func_addr", |r| r.func_addr)
        .column_i64("block_addr", |r| r.block_addr)
        .column_i64("addr", |r| r.addr)
        .column_int("effect_idx", |r| r.effect_idx)
        .column_i64("def_id", |r| r.def_id)
        .column_text("variable", |r| r.variable.clone())
        .column_text("origin_kind", |r| r.origin_kind.clone())
        .column_text("reads", |r| r.reads.clone())
        .column_text("writes", |r| r.writes.clone())
        .column_text("clobbers", |r| r.clobbers.clone())
        .parametric_filter(
            ["func_addr"],
            {
                let c = Rc::clone(&ctx);
                move |args| {
                    let mut failure = None;
                    let func_addr = args[0].as_i64() as u64;
                    let mut rows = Vec::new();
                    match c.ssa_func(func_addr) {
                        Ok(ssa) => {
                            let fmt_ids = |ids: &[u32]| -> String {
                                ids.iter()
                                    .map(|id| {
                                        ssa.definitions
                                            .get(*id as usize)
                                            .map(|d| {
                                                format!(
                                                    "v{}({})",
                                                    d.id,
                                                    format_ssa_var(&d.variable)
                                                )
                                            })
                                            .unwrap_or_else(|| format!("v{id}"))
                                    })
                                    .collect::<Vec<_>>()
                                    .join(",")
                            };
                            for def in &ssa.definitions {
                                if matches!(def.origin, DefinitionOrigin::LiveIn) {
                                    rows.push(SsaRow {
                                        func_addr: func_addr as i64,
                                        block_addr: func_addr as i64,
                                        addr: func_addr as i64,
                                        effect_idx: -1,
                                        def_id: i64::from(def.id),
                                        variable: format_ssa_var(&def.variable),
                                        origin_kind: "live_in".to_owned(),
                                        reads: String::new(),
                                        writes: format!("v{}", def.id),
                                        clobbers: String::new(),
                                    });
                                }
                            }
                            for blk in &ssa.blocks {
                                for &phi_id in &blk.phis {
                                    if let Some(def) = ssa.definitions.get(phi_id as usize) {
                                        rows.push(SsaRow {
                                            func_addr: func_addr as i64,
                                            block_addr: blk.start as i64,
                                            addr: blk.start as i64,
                                            effect_idx: -1,
                                            def_id: i64::from(def.id),
                                            variable: format_ssa_var(&def.variable),
                                            origin_kind: "phi".to_owned(),
                                            reads: String::new(),
                                            writes: format!("v{}", def.id),
                                            clobbers: String::new(),
                                        });
                                    }
                                }
                                for ins in &blk.instructions {
                                    let clobbers = fmt_ids(&ins.clobbers);
                                    for eff in &ins.effects {
                                        let primary_def = eff.writes.first().copied();
                                        let var_str = primary_def
                                            .and_then(|id| ssa.definitions.get(id as usize))
                                            .map(|d| format_ssa_var(&d.variable))
                                            .unwrap_or_default();
                                        rows.push(SsaRow {
                                            func_addr: func_addr as i64,
                                            block_addr: blk.start as i64,
                                            addr: ins.address as i64,
                                            effect_idx: eff.effect_index as i32,
                                            def_id: primary_def.map_or(-1, i64::from),
                                            variable: var_str,
                                            origin_kind: "effect".to_owned(),
                                            reads: fmt_ids(&eff.reads),
                                            writes: fmt_ids(&eff.writes),
                                            clobbers: clobbers.clone(),
                                        });
                                    }
                                }
                            }
                        }
                        Err(e) => failure = read_failure(&e),
                    }
                    Box::new(VecGen::new(rows, |_, i| i as i64 + 1).or_fail(failure))
                        as Box<dyn Generator<SsaRow>>
                }
            },
            50.0,
            160.0,
        )
        .build()?;
    db.register_and_create_generator_table(&ssa_def)?;

    let phis_def = generator_table::<SsaPhiRow>("ssa_phis")
        .estimate_rows(|| 1_000_000)
        .generator(|| {
            Box::new(VecGen::<SsaPhiRow>::empty(|_, i| i as i64 + 1))
                as Box<dyn Generator<SsaPhiRow>>
        })
        .full_scan_error("ssa_phis requires WHERE func_addr = <addr>")
        .column_i64("func_addr", |r| r.func_addr)
        .column_i64("block_addr", |r| r.block_addr)
        .column_i64("phi_def_id", |r| r.phi_def_id)
        .column_text("variable", |r| r.variable.clone())
        .column_i64("pred_block", |r| r.pred_block)
        .column_i64("input_def_id", |r| r.input_def_id)
        .parametric_filter(
            ["func_addr"],
            {
                let c = Rc::clone(&ctx);
                move |args| {
                    let mut failure = None;
                    let func_addr = args[0].as_i64() as u64;
                    let mut rows = Vec::new();
                    match c.ssa_func(func_addr) {
                        Ok(ssa) => {
                            for def in &ssa.definitions {
                                if let DefinitionOrigin::Phi { block, inputs } = &def.origin {
                                    let var_name = format_ssa_var(&def.variable);
                                    for inp in inputs {
                                        rows.push(SsaPhiRow {
                                            func_addr: func_addr as i64,
                                            block_addr: *block as i64,
                                            phi_def_id: i64::from(def.id),
                                            variable: var_name.clone(),
                                            pred_block: inp.predecessor.unwrap_or(0) as i64,
                                            input_def_id: i64::from(inp.definition),
                                        });
                                    }
                                }
                            }
                        }
                        Err(e) => failure = read_failure(&e),
                    }
                    Box::new(VecGen::new(rows, |_, i| i as i64 + 1).or_fail(failure))
                        as Box<dyn Generator<SsaPhiRow>>
                }
            },
            40.0,
            32.0,
        )
        .build()?;
    db.register_and_create_generator_table(&phis_def)?;

    Ok(())
}
