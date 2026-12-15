// Copyright (c) 2024-2026 Elias Bachaalany
// SPDX-License-Identifier: LicenseRef-Human-Origin-Source-1.0
//
// This file is licensed under the Human-Origin Source License v1.0.
// See LICENSE.

use std::fmt::Write as _;
use std::rc::Rc;

use anyhow::Result;
use libxsql::{Database, FunctionFlags};
use zword::annotations::{self, tools as annot_tools};
use zword::discovery::DiscoveryLimits;
use zword::instruction_window;
use zword::libsig::{self, ApplyOptions};
use zword::onecall::{self, Detail, Subject, emulate as onecall_emulate};
use zword::patch::tools as patch_tools;
use zword::quick_refs::ReferenceSource;
use zword::sweep;
use zword::types::tools::{self as type_tools, Apply as TypeApply, Budgets as TypeBudgets};

use crate::context::ZwordContext;
use crate::tables::metadata::score_text_risk;
use crate::tables::types::define_c_decls;
use crate::tables::xrefs::ref_kind_str;

pub fn register_all(db: &mut Database, ctx: Rc<ZwordContext>) -> Result<()> {
    db.register_function("hex", 1, FunctionFlags::DETERMINISTIC, |fctx, args| {
        if args[0].is_null() {
            fctx.result_null();
        } else {
            fctx.result_text(format!("0x{:x}", args[0].as_i64() as u64));
        }
    })?;

    db.register_function("name_at", 1, FunctionFlags::NONE, {
        let c = Rc::clone(&ctx);
        move |fctx, args| {
            if args[0].is_null() {
                fctx.result_null();
                return;
            }
            match c.name_at(args[0].as_i64() as u64) {
                Some(name) => fctx.result_text(name),
                None => fctx.result_null(),
            }
        }
    })?;

    db.register_function("func_at", 1, FunctionFlags::NONE, {
        let c = Rc::clone(&ctx);
        move |fctx, args| {
            if args[0].is_null() {
                fctx.result_null();
                return;
            }
            match c.containing_func(args[0].as_i64() as u64) {
                Some((_, name)) => fctx.result_text(name),
                None => fctx.result_null(),
            }
        }
    })?;

    db.register_function("func_start", 1, FunctionFlags::DETERMINISTIC, {
        let c = Rc::clone(&ctx);
        move |fctx, args| {
            if args[0].is_null() {
                fctx.result_null();
                return;
            }
            match c.containing_func(args[0].as_i64() as u64) {
                Some((start, _)) => fctx.result_i64(start as i64),
                None => fctx.result_null(),
            }
        }
    })?;

    db.register_function("func_contains", 2, FunctionFlags::DETERMINISTIC, {
        let c = Rc::clone(&ctx);
        move |fctx, args| {
            if args[0].is_null() || args[1].is_null() {
                fctx.result_i32(0);
                return;
            }
            let fa = args[0].as_i64() as u64;
            let addr = args[1].as_i64() as u64;
            let hit = c
                .ensure_fn_index()
                .ok()
                .and_then(|idx| idx.at_entry(fa))
                .is_some_and(|f| f.contains(addr));
            fctx.result_i32(i32::from(hit));
        }
    })?;

    db.register_function("disasm", 1, FunctionFlags::DETERMINISTIC, {
        let c = Rc::clone(&ctx);
        move |fctx, args| {
            if args[0].is_null() {
                fctx.result_null();
                return;
            }
            let addr = args[0].as_i64() as u64;
            match instruction_window::instructions_at(&c.image, addr, 1) {
                Ok(win) => match win.instructions.first() {
                    Some(ins) => fctx.result_text(&ins.instruction),
                    None => fctx.result_null(),
                },
                Err(_) => fctx.result_null(),
            }
        }
    })?;

    db.register_function("disasm_range", 2, FunctionFlags::DETERMINISTIC, {
        let c = Rc::clone(&ctx);
        move |fctx, args| {
            if args[0].is_null() || args[1].is_null() {
                fctx.result_null();
                return;
            }
            let addr = args[0].as_i64() as u64;
            let count = args[1]
                .as_i32()
                .clamp(1, instruction_window::MAX_INSTRUCTION_COUNT as i32)
                as usize;
            match instruction_window::instructions_at(&c.image, addr, count) {
                Ok(win) => {
                    let mut out = String::new();
                    for ins in &win.instructions {
                        let _ = writeln!(&mut out, "{}  {}", ins.observed.address, ins.instruction);
                    }
                    fctx.result_text(out.trim_end());
                }
                Err(e) => fctx.result_error(e.to_string()),
            }
        }
    })?;

    db.register_function("disasm_func", 1, FunctionFlags::DETERMINISTIC, {
        let c = Rc::clone(&ctx);
        move |fctx, args| {
            if args[0].is_null() {
                fctx.result_null();
                return;
            }
            let func_addr = args[0].as_i64() as u64;
            match c.analyze_func(func_addr) {
                Ok(g) => {
                    let mut out = String::new();
                    for blk in &g.blocks {
                        let _ = writeln!(&mut out, "loc_{:x}:", blk.start);
                        for ins in &blk.instructions {
                            let _ = writeln!(&mut out, "  0x{:x}:  {}", ins.address, ins.text);
                        }
                    }
                    fctx.result_text(out.trim_end());
                }
                Err(e) => fctx.result_error(e.to_string()),
            }
        }
    })?;

    db.register_function("decompile", 1, FunctionFlags::NONE, {
        let c = Rc::clone(&ctx);
        move |fctx, args| {
            if args[0].is_null() {
                fctx.result_null();
                return;
            }
            let addr = args[0].as_i64() as u64;
            match c.decompile_func(addr) {
                Ok(val) => {
                    if let Some(lines) = val.get("lines").and_then(|v| v.as_array()) {
                        let joined = lines
                            .iter()
                            .filter_map(|l| {
                                l.get("annotated_text")
                                    .or_else(|| l.get("text"))
                                    .and_then(|t| t.as_str())
                            })
                            .collect::<Vec<_>>()
                            .join("\n");
                        fctx.result_text(joined);
                    } else if let Some(text) = val.get("pseudocode").and_then(|v| v.as_str()) {
                        fctx.result_text(text);
                    } else {
                        fctx.result_text(val.to_string());
                    }
                }
                Err(e) => fctx.result_error(e.to_string()),
            }
        }
    })?;

    db.register_function("xrefs_to", 1, FunctionFlags::NONE, {
        let c = Rc::clone(&ctx);
        move |fctx, args| {
            if args[0].is_null() {
                fctx.result_null();
                return;
            }
            let target = args[0].as_i64() as u64;
            let (Ok(idx), Ok(qr)) = (c.ensure_fn_index(), c.ensure_quick_refs()) else {
                fctx.result_text("[]");
                return;
            };
            let (_, rows) = qr.references_to(target, target.saturating_add(1), 0, 256);
            let items: Vec<serde_json::Value> = rows
                .into_iter()
                .map(|r| {
                    let (kind, is_code) = ref_kind_str(r.kind);
                    let from_func = r.function.map(|o| idx.function(o as usize).address);
                    serde_json::json!({
                        "from_addr": format!("0x{:x}", r.source),
                        "to_addr": format!("0x{:x}", r.target),
                        "from_func_addr": from_func.map(|a| format!("0x{a:x}")),
                        "kind": kind,
                        "is_code": is_code != 0,
                    })
                })
                .collect();
            fctx.result_text(serde_json::Value::Array(items).to_string());
        }
    })?;

    db.register_function("xrefs_from", 1, FunctionFlags::NONE, {
        let c = Rc::clone(&ctx);
        move |fctx, args| {
            if args[0].is_null() {
                fctx.result_null();
                return;
            }
            let addr = args[0].as_i64() as u64;
            let (Ok(idx), Ok(qr)) = (c.ensure_fn_index(), c.ensure_quick_refs()) else {
                fctx.result_text("[]");
                return;
            };
            let Some(func) = idx.at_entry(addr) else {
                fctx.result_text("[]");
                return;
            };
            let rows = qr.references_from(func.ordinal as u32);
            let items: Vec<serde_json::Value> = rows
                .into_iter()
                .take(256)
                .map(|r| {
                    let (kind, is_code) = ref_kind_str(r.kind);
                    serde_json::json!({
                        "from_addr": format!("0x{:x}", r.source),
                        "to_addr": format!("0x{:x}", r.target),
                        "kind": kind,
                        "is_code": is_code != 0,
                    })
                })
                .collect();
            fctx.result_text(serde_json::Value::Array(items).to_string());
        }
    })?;

    db.register_function("gen_cfg_dot", 1, FunctionFlags::DETERMINISTIC, {
        let c = Rc::clone(&ctx);
        move |fctx, args| {
            if args[0].is_null() {
                fctx.result_null();
                return;
            }
            let func_addr = args[0].as_i64() as u64;
            match c.analyze_func(func_addr) {
                Ok(g) => {
                    let mut dot = format!("digraph \"sub_{func_addr:x}\" {{\n  node [shape=box, fontname=\"monospace\"];\n");
                    for b in &g.blocks {
                        let first = b
                            .instructions
                            .first()
                            .map(|i| i.text.replace('"', "\\\""))
                            .unwrap_or_default();
                        let _ = writeln!(
                            &mut dot,
                            "  \"0x{:x}\" [label=\"0x{:x} ({} insns)\\n{}\"];",
                            b.start,
                            b.start,
                            b.instructions.len(),
                            first
                        );
                        for &s in &b.successors {
                            let _ = writeln!(&mut dot, "  \"0x{:x}\" -> \"0x{:x}\";", b.start, s);
                        }
                    }
                    dot.push('}');
                    fctx.result_text(dot);
                }
                Err(e) => fctx.result_error(e.to_string()),
            }
        }
    })?;

    db.register_function("resolve_data", 1, FunctionFlags::NONE, {
        let c = Rc::clone(&ctx);
        move |fctx, args| {
            if args[0].is_null() {
                fctx.result_null();
                return;
            }
            let addr = args[0].as_i64() as u64;
            match c.with_session(|s| onecall::resolve_data(s, &Subject::Address(addr))) {
                Ok(v) => fctx.result_text(v.to_string()),
                Err(e) => fctx.result_error(e.to_string()),
            }
        }
    })?;

    db.register_function("parse_decls", 1, FunctionFlags::NONE, {
        let c = Rc::clone(&ctx);
        move |fctx, args| {
            if args[0].is_null() {
                fctx.result_null();
                return;
            }
            match define_c_decls(&c, &args[0].as_text(), true) {
                Ok(v) => {
                    fctx.invalidate_cached_tables();
                    fctx.result_text(v.to_string());
                }
                Err(e) => fctx.result_error(e.to_string()),
            }
        }
    })?;

    for argc in [3, 4] {
        db.register_function("apply_type", argc, FunctionFlags::NONE, {
            let c = Rc::clone(&ctx);
            move |fctx, args| {
                if args[0].is_null() || args[2].is_null() {
                    fctx.result_null();
                    return;
                }
                let addr = args[0].as_i64() as u64;
                let target = if args[1].is_null() {
                    String::new()
                } else {
                    args[1].as_text()
                };
                let type_or_sig = args[2].as_text();
                let new_name =
                    if args.len() > 3 && !args[3].is_null() && !args[3].as_text().is_empty() {
                        Some(args[3].as_text())
                    } else {
                        None
                    };
                let req = if target.is_empty() {
                    TypeApply {
                        address: format!("0x{addr:x}"),
                        signature: Some(type_or_sig),
                        variable: None,
                        type_text: None,
                        global: false,
                        name: new_name,
                    }
                } else if target.eq_ignore_ascii_case("global") {
                    TypeApply {
                        address: format!("0x{addr:x}"),
                        signature: None,
                        variable: None,
                        type_text: Some(type_or_sig),
                        global: true,
                        name: new_name,
                    }
                } else {
                    TypeApply {
                        address: format!("0x{addr:x}"),
                        signature: None,
                        variable: Some(target),
                        type_text: Some(type_or_sig),
                        global: false,
                        name: new_name,
                    }
                };
                let writer = annot_tools::Writer {
                    by: annotations::Source::User,
                    author: Some("zwordsql".to_owned()),
                    expected_revision: None,
                };
                match c.with_session(|s| type_tools::apply(s, &req, &writer, TypeBudgets::cli())) {
                    Ok(v) => {
                        c.invalidate_annotations();
                        fctx.invalidate_cached_tables();
                        fctx.result_text(v.to_string());
                    }
                    Err(e) => fctx.result_error(e.to_string()),
                }
            }
        })?;
    }

    db.register_function("apply_signatures", 0, FunctionFlags::NONE, {
        let c = Rc::clone(&ctx);
        move |fctx, _args| {
            let opts = ApplyOptions::default();
            match c.with_session(|s| libsig::apply(s, &opts)) {
                Ok(v) => {
                    c.invalidate_annotations();
                    fctx.invalidate_cached_tables();
                    fctx.result_text(v.to_string());
                }
                Err(e) => fctx.result_error(e.to_string()),
            }
        }
    })?;

    db.register_function("assemble", 2, FunctionFlags::DETERMINISTIC, {
        let c = Rc::clone(&ctx);
        move |fctx, args| {
            if args[0].is_null() || args[1].is_null() {
                fctx.result_null();
                return;
            }
            let text = args[0].as_text();
            let addr = args[1].as_i64() as u64;
            match c.with_session(|s| patch_tools::assemble(s, addr, &text, false)) {
                Ok(v) => fctx.result_text(v.to_string()),
                Err(e) => fctx.result_error(e.to_string()),
            }
        }
    })?;

    db.register_function("emulate", 2, FunctionFlags::NONE, {
        let c = Rc::clone(&ctx);
        move |fctx, args| {
            if args[0].is_null() {
                fctx.result_null();
                return;
            }
            let addr = args[0].as_i64() as u64;
            let opts_json: serde_json::Value =
                if args[1].is_null() || args[1].as_text().trim().is_empty() {
                    serde_json::json!({})
                } else {
                    match serde_json::from_str(&args[1].as_text()) {
                        Ok(v) => v,
                        Err(e) => {
                            fctx.result_error(format!("invalid emulate options JSON: {e}"));
                            return;
                        }
                    }
                };
            match onecall_emulate::request_from_json(&opts_json) {
                Ok((req, render)) => {
                    match c.with_session(|s| {
                        onecall_emulate::emulate(
                            s,
                            &Subject::Address(addr),
                            req,
                            render,
                            Detail::Brief,
                        )
                    }) {
                        Ok(v) => fctx.result_text(v.to_string()),
                        Err(e) => fctx.result_error(e.to_string()),
                    }
                }
                Err(e) => fctx.result_error(e.to_string()),
            }
        }
    })?;

    db.register_function(
        "text_risk",
        1,
        FunctionFlags::DETERMINISTIC,
        |fctx, args| {
            if args[0].is_null() {
                fctx.result_i32(0);
                return;
            }
            let (score, _) = score_text_risk(&args[0].as_text());
            fctx.result_i32(score);
        },
    )?;

    db.register_function("export_annotations", 0, FunctionFlags::NONE, {
        let c = Rc::clone(&ctx);
        move |fctx, _args| {
            let mut buf = Vec::new();
            match annot_tools::export_to(&c.store_root, &c.binary_id, &mut buf) {
                Ok(_) => fctx.result_text(String::from_utf8_lossy(&buf)),
                Err(e) => fctx.result_error(e.to_string()),
            }
        }
    })?;

    db.register_function("sweep", 1, FunctionFlags::NONE, {
        let c = Rc::clone(&ctx);
        move |fctx, args| {
            let max_cands = args[0].as_i32().max(1) as usize;
            let res = (|| -> Result<serde_json::Value> {
                let prep = sweep::prepare_sweep_with_snapshot(
                    &c.store_root,
                    &c.binary_id,
                    DiscoveryLimits::default(),
                    &c.snapshot,
                )?;
                let prog = sweep::run_sweep_slice_with_snapshot(
                    &c.store_root,
                    &c.binary_id,
                    &prep.sweep_id,
                    max_cands,
                    &c.snapshot,
                )?;
                Ok(serde_json::to_value(&prog)?)
            })();
            match res {
                Ok(v) => fctx.result_text(v.to_string()),
                Err(e) => fctx.result_error(e.to_string()),
            }
        }
    })?;

    Ok(())
}
