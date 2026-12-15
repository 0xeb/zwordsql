// Copyright (c) 2024-2026 Elias Bachaalany
// SPDX-License-Identifier: LicenseRef-Human-Origin-Source-1.0
//
// This file is licensed under the Human-Origin Source License v1.0.
// See LICENSE.

use std::rc::Rc;

use anyhow::Result;
use libxsql::{Database, cached_table, set_vtab_error};
use zword::patch::{self, EditRequest, OpKind, OpRequest};

use crate::context::ZwordContext;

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
                let Ok((sets, _rev)) = patch::load_all(&c.store_root, &c.binary_id) else {
                    return;
                };
                for (name, res) in sets {
                    let Ok(stored) = res else {
                        continue;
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
                let set_name = if vals[0].is_null() || vals[0].as_text().is_empty() {
                    "default".to_owned()
                } else {
                    vals[0].as_text()
                };
                let addr = vals[2].as_i64() as u64;
                let kind = vals[3].as_text();
                let bytes_or_asm = vals[4].as_text();
                let op_req = match kind.as_str() {
                    "nop" | "fill" => OpRequest::Fill {
                        address: addr,
                        length: bytes_or_asm.parse::<u64>().unwrap_or(1),
                        value: "nop".to_owned(),
                        force: true,
                    },
                    "asm" => OpRequest::Assemble {
                        address: addr,
                        text: bytes_or_asm,
                        replace: None,
                        force: true,
                    },
                    _ => OpRequest::Bytes {
                        address: addr,
                        hex: bytes_or_asm,
                    },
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
                match c.with_session(|s| patch::edit(s, &req)) {
                    Ok(v) => {
                        if v.get("status").and_then(|s| s.as_str()) == Some("refused") {
                            let msg = v
                                .get("message")
                                .and_then(|m| m.as_str())
                                .unwrap_or("patch refused");
                            set_vtab_error(msg);
                            false
                        } else {
                            c.invalidate_annotations();
                            true
                        }
                    }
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
                match c.with_session(|s| patch::edit(s, &req)) {
                    Ok(_) => {
                        c.invalidate_annotations();
                        true
                    }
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

    Ok(())
}
