// Copyright (c) 2024-2026 Elias Bachaalany
// SPDX-License-Identifier: LicenseRef-Human-Origin-Source-1.0
//
// This file is licensed under the Human-Origin Source License v1.0.
// See LICENSE.

use std::rc::Rc;

use anyhow::Result;
use libxsql::{Database, cached_table, set_vtab_error};
use zword::bindiff::{self, Request as DiffRequest, View as DiffView};

use crate::context::ZwordContext;

#[derive(Clone)]
struct DiffFuncRow {
    status: String,
    old_addr: i64,
    new_addr: i64,
    old_name: String,
    new_name: String,
    old_size: i64,
    new_size: i64,
    confidence: String,
    reason: String,
}

fn parse_hex_opt(v: Option<&serde_json::Value>) -> i64 {
    v.and_then(|x| x.as_str())
        .and_then(|s| u64::from_str_radix(s.trim_start_matches("0x"), 16).ok())
        .unwrap_or(0) as i64
}

pub fn register(db: &mut Database, ctx: Rc<ZwordContext>) -> Result<()> {
    let def = cached_table::<DiffFuncRow>("diff_funcs")
        .no_shared_cache()
        .cache_builder({
            let c = Rc::clone(&ctx);
            move |cache| {
                if c.diff_old.is_none() {
                    return;
                }
                for (view, label) in [
                    (DiffView::Changed, "changed"),
                    (DiffView::Added, "added"),
                    (DiffView::Removed, "removed"),
                    (DiffView::Identical, "identical"),
                ] {
                    let mut offset = 0usize;
                    loop {
                        let req = DiffRequest {
                            view,
                            function: None,
                            side: None,
                            name_contains: None,
                            from: None,
                            to: None,
                            offset,
                            limit: Some(256),
                            ..Default::default()
                        };
                        match c.with_diff_sessions(|old_s, new_s| bindiff::diff(old_s, new_s, &req))
                        {
                            Ok(val) => {
                                let list = val
                                    .get("functions")
                                    .or_else(|| val.get("rows"))
                                    .or_else(|| val.get("matches"))
                                    .and_then(|v| v.as_array());
                                let Some(arr) = list else {
                                    break;
                                };
                                for item in arr {
                                    let old_obj = item.get("old");
                                    let new_obj = item.get("new");
                                    let old_addr = parse_hex_opt(
                                        old_obj
                                            .and_then(|o| o.get("address"))
                                            .or_else(|| item.get("old_address"))
                                            .or_else(|| {
                                                (label == "removed")
                                                    .then(|| item.get("address"))
                                                    .flatten()
                                            }),
                                    );
                                    let new_addr = parse_hex_opt(
                                        new_obj
                                            .and_then(|o| o.get("address"))
                                            .or_else(|| item.get("new_address"))
                                            .or_else(|| {
                                                (label == "added")
                                                    .then(|| item.get("address"))
                                                    .flatten()
                                            }),
                                    );
                                    let old_name = old_obj
                                        .and_then(|o| o.get("name"))
                                        .or_else(|| item.get("old_name"))
                                        .or_else(|| item.get("name"))
                                        .and_then(|v| v.as_str())
                                        .unwrap_or("")
                                        .to_owned();
                                    let new_name = new_obj
                                        .and_then(|o| o.get("name"))
                                        .or_else(|| item.get("new_name"))
                                        .or_else(|| item.get("name"))
                                        .and_then(|v| v.as_str())
                                        .unwrap_or("")
                                        .to_owned();
                                    let old_size = old_obj
                                        .and_then(|o| o.get("size"))
                                        .and_then(|v| v.as_i64())
                                        .unwrap_or(0);
                                    let new_size = new_obj
                                        .and_then(|o| o.get("size"))
                                        .and_then(|v| v.as_i64())
                                        .unwrap_or(0);
                                    let confidence = item
                                        .get("confidence")
                                        .and_then(|v| v.as_str())
                                        .unwrap_or("")
                                        .to_owned();
                                    let reason = item
                                        .get("reason")
                                        .or_else(|| item.get("matched_by"))
                                        .and_then(|v| v.as_str())
                                        .unwrap_or("")
                                        .to_owned();
                                    cache.push(DiffFuncRow {
                                        status: label.to_owned(),
                                        old_addr,
                                        new_addr,
                                        old_name,
                                        new_name,
                                        old_size,
                                        new_size,
                                        confidence,
                                        reason,
                                    });
                                }
                                if let Some(next) = val.get("next_offset").and_then(|v| v.as_u64())
                                {
                                    offset = next as usize;
                                    if offset >= 20_000 {
                                        break;
                                    }
                                } else {
                                    break;
                                }
                            }
                            Err(e) => {
                                set_vtab_error(e.to_string());
                                break;
                            }
                        }
                    }
                }
            }
        })
        .column_text("status", |r| r.status.clone())
        .column_i64("old_addr", |r| r.old_addr)
        .column_i64("new_addr", |r| r.new_addr)
        .column_text("old_name", |r| r.old_name.clone())
        .column_text("new_name", |r| r.new_name.clone())
        .column_i64("old_size", |r| r.old_size)
        .column_i64("new_size", |r| r.new_size)
        .column_text("confidence", |r| r.confidence.clone())
        .column_text("reason", |r| r.reason.clone())
        .index_on("old_addr", |r| r.old_addr)
        .index_on("new_addr", |r| r.new_addr)
        .build()?;
    db.register_and_create_cached_table(&def)?;

    Ok(())
}
