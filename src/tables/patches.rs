// Copyright (c) 2024-2026 Elias Bachaalany
// SPDX-License-Identifier: LicenseRef-Human-Origin-Source-1.0
//
// This file is licensed under the Human-Origin Source License v1.0.
// See LICENSE.

use std::rc::Rc;

use anyhow::Result;
use libxsql::{Database, Generator, cached_table, generator_table, set_vtab_error};
use serde_json::Value;
use zword::patch::preview::{self, PreviewOptions};
use zword::patch::{self, EditRequest, OpKind, OpRequest};

use crate::context::{ZwordContext, zword_refusal};
use crate::tables::VecGen;

#[derive(Clone)]
struct PreviewRow {
    patch_set: String,
    func_addr: i64,
    view: String,
    line_num: i32,
    line: String,
    status: String,
}

fn preview_rows(ctx: &ZwordContext, set: &str) -> Result<Vec<PreviewRow>, String> {
    let mut rows = Vec::new();
    let mut offset = 0usize;
    loop {
        let options = PreviewOptions {
            offset,
            limit: 16,
            max_lines: 2000,
            pseudocode: true,
        };
        let answer = ctx
            .with_session(|s| preview::preview(s, set, &options))
            .map_err(|e| format!("patch_preview: {e}"))?;
        if !answer["groups"].is_array() {
            if answer["status"].as_str() == Some("busy") {
                return Err(format!(
                    "patch_preview: Zword is busy ({}); retry",
                    answer["reason"].as_str().unwrap_or("no reason given")
                ));
            }
            return Err(format!(
                "patch_preview: {}",
                zword_refusal(&answer).unwrap_or_else(|| answer.to_string())
            ));
        }
        for group in answer["groups"].as_array().into_iter().flatten() {
            let func_addr = group["function"]
                .as_str()
                .or_else(|| group["address"].as_str())
                .and_then(|s| s.strip_prefix("0x"))
                .and_then(|h| u64::from_str_radix(h, 16).ok())
                .map_or(0, |a| a as i64);
            let bytes = byte_diff(&group["changes"]);
            for (view, diff) in [
                ("disassembly", &group["disassembly_diff"]),
                ("pseudocode", &group["pseudocode_diff"]),
                ("bytes", &bytes),
            ] {
                if diff.is_null() {
                    continue;
                }
                let status = diff["status"].as_str().unwrap_or("").to_owned();
                let Some(lines) = diff["lines"].as_array() else {
                    let reason = match diff["message"].as_str() {
                        Some(message) => message.to_owned(),
                        None => format!(
                            "no diff: original {}, patched {}",
                            diff["original_status"].as_str().unwrap_or("?"),
                            diff["patched_status"].as_str().unwrap_or("?")
                        ),
                    };
                    rows.push(PreviewRow {
                        patch_set: set.to_owned(),
                        func_addr,
                        view: view.to_owned(),
                        line_num: 0,
                        line: reason,
                        status,
                    });
                    continue;
                };
                for (i, line) in lines.iter().enumerate() {
                    rows.push(PreviewRow {
                        patch_set: set.to_owned(),
                        func_addr,
                        view: view.to_owned(),
                        line_num: (i + 1) as i32,
                        line: line.as_str().unwrap_or_default().to_owned(),
                        status: status.clone(),
                    });
                }
            }
        }
        match answer["next_offset"].as_u64() {
            Some(next) if next as usize > offset => offset = next as usize,
            _ => return Ok(rows),
        }
    }
}

fn byte_diff(changes: &Value) -> Value {
    let mut lines = Vec::new();
    for change in changes.as_array().into_iter().flatten() {
        let at = change["address"].as_str().unwrap_or("?");
        let original = change["original"].as_str().unwrap_or("");
        let patched = change["patched"].as_str().unwrap_or("");
        lines.push(Value::from(format!("- {at}  {original}")));
        lines.push(Value::from(format!("+ {at}  {patched}")));
    }
    serde_json::json!({"status": "complete", "lines": lines})
}

#[derive(Clone)]
struct PatchRow {
    patch_set: String,
    op_idx: i32,
    addr: i64,
    kind: String,
    bytes: String,
    note: String,
}

fn to_hex(bytes: &[u8]) -> String {
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        use std::fmt::Write as _;
        let _ = write!(&mut s, "{b:02x}");
    }
    s
}

pub fn register(db: &mut Database, ctx: Rc<ZwordContext>) -> Result<()> {
    let def = cached_table::<PatchRow>("patches")
        .no_shared_cache()
        .cache_builder({
            let c = Rc::clone(&ctx);
            move |cache| {
                let sets = match patch::load_all(&c.store_root, &c.binary_id) {
                    Ok((sets, _rev)) => sets,
                    Err(e) => return set_vtab_error(format!("patches: {e}")),
                };
                for (name, res) in sets {
                    let stored = match res {
                        Ok(stored) => stored,
                        Err(e) => return set_vtab_error(format!("patches: set {name}: {e}")),
                    };
                    for op in &stored.set.ops {
                        let kind = match op.kind {
                            OpKind::Bytes => "bytes".to_owned(),
                            OpKind::Fill => "fill".to_owned(),
                            OpKind::Assemble => op
                                .source
                                .as_deref()
                                .map(|s| format!("asm:{s}"))
                                .unwrap_or_else(|| "asm".to_owned()),
                        };
                        cache.push(PatchRow {
                            patch_set: name.clone(),
                            op_idx: op.id as i32,
                            addr: op.address as i64,
                            kind,
                            bytes: to_hex(&op.bytes),
                            note: op.notes.join("; "),
                        });
                    }
                }
            }
        })
        .rowid(|r| i64::from(r.op_idx))
        .row_lookup({
            let c = Rc::clone(&ctx);
            move |rowid| {
                let (sets, _) = patch::load_all(&c.store_root, &c.binary_id).ok()?;
                for (name, res) in sets {
                    let Ok(stored) = res else {
                        continue;
                    };
                    for op in &stored.set.ops {
                        if op.id as i64 == rowid {
                            let kind = match op.kind {
                                OpKind::Bytes => "bytes".to_owned(),
                                OpKind::Fill => "fill".to_owned(),
                                OpKind::Assemble => op
                                    .source
                                    .as_deref()
                                    .map(|s| format!("asm:{s}"))
                                    .unwrap_or_else(|| "asm".to_owned()),
                            };
                            return Some(PatchRow {
                                patch_set: name,
                                op_idx: op.id as i32,
                                addr: op.address as i64,
                                kind,
                                bytes: to_hex(&op.bytes),
                                note: op.notes.join("; "),
                            });
                        }
                    }
                }
                None
            }
        })
        .column_text("patch_set", |r| r.patch_set.clone())
        .column_int("op_idx", |r| r.op_idx)
        .column_i64("addr", |r| r.addr)
        .column_text("kind", |r| r.kind.clone())
        .column_text("bytes", |r| r.bytes.clone())
        .column_text("note", |r| r.note.clone())
        .insertable({
            let c = Rc::clone(&ctx);
            move |vals| {
                let refuse = |message: String| {
                    set_vtab_error(format!("patches: {message}"));
                    false
                };
                if !vals[1].is_null() {
                    return refuse("op_idx is assigned by Zword; leave it out".to_owned());
                }
                if !vals[5].is_null() {
                    return refuse(
                        "note holds Zword's notes on the operation; leave it out".to_owned(),
                    );
                }
                let set_name = if vals[0].is_null() || vals[0].as_text().is_empty() {
                    "default".to_owned()
                } else {
                    vals[0].as_text()
                };
                let addr = vals[2].as_i64() as u64;
                let kind = vals[3].as_text();
                let bytes_or_asm = vals[4].as_text();
                let op_req = match kind.as_str() {
                    "nop" | "fill" => match bytes_or_asm.trim().parse::<u64>() {
                        Ok(length) if length > 0 => OpRequest::Fill {
                            address: addr,
                            length,
                            value: "nop".to_owned(),
                            force: true,
                        },
                        _ => {
                            return refuse(format!(
                                "a {kind} patch takes its byte count in bytes, not `{bytes_or_asm}`"
                            ));
                        }
                    },
                    "asm" => OpRequest::Assemble {
                        address: addr,
                        text: bytes_or_asm,
                        replace: None,
                        force: true,
                    },
                    "bytes" => OpRequest::Bytes {
                        address: addr,
                        hex: bytes_or_asm,
                    },
                    other => {
                        return refuse(format!("kind is bytes, asm, nop or fill, not `{other}`"));
                    }
                };
                let req = EditRequest {
                    set: set_name,
                    ops: vec![op_req],
                    drop: false,
                    description: None,
                    expected_version: None,
                    by: zword::annotations::Source::User,
                    author: Some("zwordsql".to_owned()),
                };
                match c.write_tool(|s| patch::edit(s, &req)) {
                    Ok(_) => true,
                    Err(e) => {
                        set_vtab_error(e.to_string());
                        false
                    }
                }
            }
        })
        .deletable({
            let c = Rc::clone(&ctx);
            move |row| {
                let req = EditRequest {
                    set: row.patch_set.clone(),
                    ops: vec![OpRequest::Remove {
                        id: row.op_idx as u64,
                    }],
                    drop: false,
                    description: None,
                    expected_version: None,
                    by: zword::annotations::Source::User,
                    author: Some("zwordsql".to_owned()),
                };
                match c.write_tool(|s| patch::edit(s, &req)) {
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
    db.register_and_create_cached_table(&def)?;

    let preview_def = generator_table::<PreviewRow>("patch_preview")
        .estimate_rows(|| 1_000_000)
        .generator(|| {
            Box::new(VecGen::<PreviewRow>::empty(|_, i| i as i64 + 1))
                as Box<dyn Generator<PreviewRow>>
        })
        .full_scan_error("patch_preview requires WHERE patch_set = '<name>'")
        .column_text("patch_set", |r| r.patch_set.clone())
        .column_i64("func_addr", |r| r.func_addr)
        .column_text("view", |r| r.view.clone())
        .column_int("line_num", |r| r.line_num)
        .column_text("line", |r| r.line.clone())
        .column_text("status", |r| r.status.clone())
        .parametric_filter(
            ["patch_set"],
            {
                let c = Rc::clone(&ctx);
                move |args| {
                    let rows = preview_rows(&c, &args[0].as_text());
                    Box::new(VecGen::from_result(rows, |_, i| i as i64 + 1))
                        as Box<dyn Generator<PreviewRow>>
                }
            },
            100.0,
            200.0,
        )
        .build()?;
    db.register_and_create_generator_table(&preview_def)?;

    Ok(())
}
