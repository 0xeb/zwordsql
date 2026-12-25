// Copyright (c) 2024-2026 Elias Bachaalany
// SPDX-License-Identifier: LicenseRef-Human-Origin-Source-1.0
//
// This file is licensed under the Human-Origin Source License v1.0.
// See LICENSE.

use std::fmt::Write as _;
use std::rc::Rc;

use anyhow::Result;
use libxsql::{Database, FunctionContext, FunctionFlags, ValueType};
use zword::annotations::{self, tools as annot_tools};
use zword::instruction_window;
use zword::libsig::{self, ApplyOptions};
use zword::onecall::{self, Subject};
use zword::patch::tools as patch_tools;
use zword::quick_refs::ReferenceSource;
use zword::types::tools::{self as type_tools, Apply as TypeApply, Budgets as TypeBudgets};

use crate::context::{NothingAt, ZwordContext, zword_refusal};
use crate::tables::metadata::score_text_risk;
use crate::tables::types::define_c_decls;
use crate::tables::xrefs::ref_kind_str;

pub fn register_all(db: &mut Database, ctx: Rc<ZwordContext>) -> Result<()> {
    db.register_function("hex", 1, FunctionFlags::DETERMINISTIC, |fctx, args| {
        let upper = |bytes: &[u8]| bytes.iter().map(|b| format!("{b:02X}")).collect::<String>();
        match args[0].value_type() {
            ValueType::Null => fctx.result_null(),
            ValueType::Integer => fctx.result_text(format!("0x{:x}", args[0].as_i64() as u64)),
            ValueType::Blob => fctx.result_text(upper(args[0].as_blob())),
            ValueType::Float | ValueType::Text | ValueType::Other(_) => {
                fctx.result_text(upper(args[0].as_text_bytes()))
            }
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
            let max = instruction_window::MAX_INSTRUCTION_COUNT as i64;
            let count = args[1].as_i64();
            if !(1..=max).contains(&count) {
                fctx.result_error(format!(
                    "disasm_range: count is 1 to {max} instructions, not {count}"
                ));
                return;
            }
            let count = count as usize;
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
                Err(e) if e.is::<NothingAt>() => fctx.result_null(),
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
            match c.pseudocode_lines(addr) {
                Ok(Ok(lines)) => {
                    let joined = lines
                        .iter()
                        .map(|l| l.text.as_str())
                        .collect::<Vec<_>>()
                        .join("\n");
                    fctx.result_text(joined);
                }
                Ok(Err(answer)) => fctx.result_text(answer.to_string()),
                Err(e) if e.is::<NothingAt>() => fctx.result_null(),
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
            let (idx, qr) = match (c.ensure_fn_index(), c.ensure_quick_refs()) {
                (Ok(idx), Ok(qr)) => (idx, qr),
                (Err(e), _) | (_, Err(e)) => return fctx.result_error(e.to_string()),
            };
            let (_, rows) = qr.references_to(target, target.saturating_add(1), 0, usize::MAX);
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
            let (idx, qr) = match (c.ensure_fn_index(), c.ensure_quick_refs()) {
                (Ok(idx), Ok(qr)) => (idx, qr),
                (Err(e), _) | (_, Err(e)) => return fctx.result_error(e.to_string()),
            };
            let Some(func) = idx.at_entry(addr) else {
                fctx.result_text("[]");
                return;
            };
            let rows = qr.references_from(func.ordinal as u32);
            let items: Vec<serde_json::Value> = rows
                .into_iter()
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
                    let name = c
                        .name_at(func_addr)
                        .unwrap_or_else(|| format!("sub_{func_addr:x}"))
                        .replace('"', "\\\"");
                    let mut dot = format!(
                        "digraph \"{name}\" {{\n  node [shape=box, fontname=\"monospace\"];\n"
                    );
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
                Err(e) if e.is::<NothingAt>() => fctx.result_null(),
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
            answer_result(
                fctx,
                c.with_session(|s| onecall::resolve_data(s, &Subject::Address(addr))),
            );
        }
    })?;

    db.register_function("parse_decls", 1, FunctionFlags::NONE, {
        let c = Rc::clone(&ctx);
        move |fctx, args| {
            if args[0].is_null() {
                fctx.result_null();
                return;
            }
            if answer_result(fctx, define_c_decls(&c, &args[0].as_text(), true)) {
                fctx.invalidate_cached_tables();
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
                if answer_result(
                    fctx,
                    c.write_with_session(|s| {
                        type_tools::apply(s, &req, &writer, TypeBudgets::cli())
                    }),
                ) {
                    fctx.invalidate_cached_tables();
                }
            }
        })?;
    }

    db.register_function("apply_signatures", 0, FunctionFlags::NONE, {
        let c = Rc::clone(&ctx);
        move |fctx, _args| {
            let opts = ApplyOptions {
                build_system: true,
                limit: 32,
                ..ApplyOptions::default()
            };
            if answer_result(fctx, c.write_with_session(|s| libsig::apply(s, &opts))) {
                fctx.invalidate_cached_tables();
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
            answer_result(
                fctx,
                c.with_session(|s| patch_tools::assemble(s, addr, &text, false)),
            );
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
                Ok(serde_json::to_value(c.sweep(max_cands)?)?)
            })();
            match res {
                Ok(v) => fctx.result_text(v.to_string()),
                Err(e) => fctx.result_error(e.to_string()),
            }
        }
    })?;

    Ok(())
}

fn answer_result(fctx: &mut FunctionContext<'_>, answer: Result<serde_json::Value>) -> bool {
    match answer {
        Ok(v) => match zword_refusal(&v) {
            Some(message) => {
                fctx.result_error(message);
                false
            }
            None => {
                fctx.result_text(v.to_string());
                true
            }
        },
        Err(e) => {
            fctx.result_error(e.to_string());
            false
        }
    }
}
