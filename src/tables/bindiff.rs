// Copyright (c) 2024-2026 Elias Bachaalany
// SPDX-License-Identifier: LicenseRef-Human-Origin-Source-1.0
//
// This file is licensed under the Human-Origin Source License v1.0.
// See LICENSE.

use std::rc::Rc;

use anyhow::{Result, bail};
use libxsql::{ColumnType, Database, FunctionContext, cached_table, set_vtab_error};
use serde_json::Value;
use zword::bindiff::{self, MAX_LIMIT, Request as DiffRequest, View as DiffView};
use zword::onecall::Detail;

use crate::context::ZwordContext;

#[derive(Clone)]
struct DiffFuncRow {
    status: String,
    old_addr: Option<i64>,
    new_addr: Option<i64>,
    old_name: Option<String>,
    new_name: Option<String>,
    old_size: Option<i64>,
    new_size: Option<i64>,
    similarity: Option<f64>,
    confidence: Option<f64>,
    basis: Option<String>,
    changes: Option<String>,
}

fn hex_of(v: &Value) -> Option<i64> {
    v.as_str()
        .and_then(|s| u64::from_str_radix(s.trim_start_matches("0x"), 16).ok())
        .map(|a| a as i64)
}

struct Side {
    addr: Option<i64>,
    name: Option<String>,
    size: Option<i64>,
}

fn side(v: &Value) -> Side {
    Side {
        addr: hex_of(&v["address"]),
        name: v["name"].as_str().map(str::to_owned),
        size: v["size"].as_i64(),
    }
}

fn pair_row(status: &str, row: &Value) -> DiffFuncRow {
    let (old, new) = (side(&row["old"]), side(&row["new"]));
    let changes: Vec<&str> = row["changes"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(Value::as_str)
        .collect();
    DiffFuncRow {
        status: status.to_owned(),
        old_addr: old.addr,
        new_addr: new.addr,
        old_name: old.name,
        new_name: new.name,
        old_size: old.size,
        new_size: new.size,
        similarity: row["similarity"].as_f64(),
        confidence: row["confidence"].as_f64(),
        basis: row["basis"].as_str().map(str::to_owned),
        changes: (!changes.is_empty()).then(|| changes.join(",")),
    }
}

fn one_side_row(status: &str, function: &Value, is_old: bool) -> DiffFuncRow {
    let s = side(function);
    let (old, new) = if is_old {
        (
            s,
            Side {
                addr: None,
                name: None,
                size: None,
            },
        )
    } else {
        (
            Side {
                addr: None,
                name: None,
                size: None,
            },
            s,
        )
    };
    DiffFuncRow {
        status: status.to_owned(),
        old_addr: old.addr,
        new_addr: new.addr,
        old_name: old.name,
        new_name: new.name,
        old_size: old.size,
        new_size: new.size,
        similarity: None,
        confidence: None,
        basis: None,
        changes: None,
    }
}

fn view_rows(ctx: &ZwordContext, view: DiffView, rows: &mut Vec<DiffFuncRow>) -> Result<()> {
    let status = view.as_str();
    let mut offset = 0usize;
    loop {
        let request = DiffRequest {
            view,
            offset,
            limit: Some(MAX_LIMIT),
            detail: Detail::Full,
            ..Default::default()
        };
        let answer = ctx.with_diff_sessions(|old, new| bindiff::diff(old, new, &request))?;
        let Some(listed) = answer["rows"].as_array() else {
            let message = answer["message"].as_str().unwrap_or_default();
            bail!(
                "diff_funcs: Zword answered {} for the {status} view: {message}",
                answer["status"]
            );
        };
        for row in listed {
            match view {
                DiffView::Added => rows.push(one_side_row(status, row, false)),
                DiffView::Removed => rows.push(one_side_row(status, row, true)),
                DiffView::Unmatched => {
                    for f in row["old"].as_array().into_iter().flatten() {
                        rows.push(one_side_row(status, f, true));
                    }
                    for f in row["new"].as_array().into_iter().flatten() {
                        rows.push(one_side_row(status, f, false));
                    }
                }
                _ => rows.push(pair_row(status, row)),
            }
        }
        match answer["next_offset"].as_u64() {
            Some(next) if next as usize > offset => offset = next as usize,
            _ => return Ok(()),
        }
    }
}

fn result_opt_i64(ctx: &mut FunctionContext<'_>, v: Option<i64>) {
    match v {
        Some(v) => ctx.result_i64(v),
        None => ctx.result_null(),
    }
}

fn result_opt_text(ctx: &mut FunctionContext<'_>, v: &Option<String>) {
    match v {
        Some(v) => ctx.result_text(v),
        None => ctx.result_null(),
    }
}

fn result_opt_f64(ctx: &mut FunctionContext<'_>, v: Option<f64>) {
    match v {
        Some(v) => ctx.result_double(v),
        None => ctx.result_null(),
    }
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
                for view in [
                    DiffView::Changed,
                    DiffView::Added,
                    DiffView::Removed,
                    DiffView::Identical,
                    DiffView::Unmatched,
                ] {
                    if let Err(e) = view_rows(&c, view, cache) {
                        cache.clear();
                        set_vtab_error(e.to_string());
                        return;
                    }
                }
            }
        })
        .column_text("status", |r| r.status.clone())
        .column("old_addr", ColumnType::Integer, |ctx, r| {
            result_opt_i64(ctx, r.old_addr)
        })
        .column("new_addr", ColumnType::Integer, |ctx, r| {
            result_opt_i64(ctx, r.new_addr)
        })
        .column("old_name", ColumnType::Text, |ctx, r| {
            result_opt_text(ctx, &r.old_name)
        })
        .column("new_name", ColumnType::Text, |ctx, r| {
            result_opt_text(ctx, &r.new_name)
        })
        .column("old_size", ColumnType::Integer, |ctx, r| {
            result_opt_i64(ctx, r.old_size)
        })
        .column("new_size", ColumnType::Integer, |ctx, r| {
            result_opt_i64(ctx, r.new_size)
        })
        .column("similarity", ColumnType::Real, |ctx, r| {
            result_opt_f64(ctx, r.similarity)
        })
        .column("confidence", ColumnType::Real, |ctx, r| {
            result_opt_f64(ctx, r.confidence)
        })
        .column("basis", ColumnType::Text, |ctx, r| {
            result_opt_text(ctx, &r.basis)
        })
        .column("changes", ColumnType::Text, |ctx, r| {
            result_opt_text(ctx, &r.changes)
        })
        .build()?;
    db.register_and_create_cached_table(&def)?;

    Ok(())
}
