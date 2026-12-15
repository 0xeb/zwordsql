// Copyright (c) 2024-2026 Elias Bachaalany
// SPDX-License-Identifier: LicenseRef-Human-Origin-Source-1.0
//
// This file is licensed under the Human-Origin Source License v1.0.
// See LICENSE.

use std::rc::Rc;

use anyhow::Result;
use libxsql::{Database, Generator, generator_table, set_vtab_error};
use zword::onecall::{
    Detail, Subject,
    dataflow::{self, OriginWhat, UsesWhat},
};

use crate::context::ZwordContext;
use crate::tables::VecGen;

#[derive(Clone)]
struct CallerArgRow {
    target_addr: i64,
    arg_idx: i32,
    call_addr: i64,
    caller_addr: i64,
    caller_name: String,
    status: String,
    value_text: String,
    raw_json: String,
}

#[derive(Clone)]
struct ValueOriginRow {
    at_addr: i64,
    what: String,
    status: String,
    origin_kind: String,
    origin_addr: i64,
    value_text: String,
    raw_json: String,
}

#[derive(Clone)]
struct ValueUseRow {
    at_addr: i64,
    what: String,
    use_addr: i64,
    role: String,
    text: String,
    raw_json: String,
}

fn parse_hex(s: Option<&str>) -> i64 {
    s.and_then(|t| u64::from_str_radix(t.trim_start_matches("0x"), 16).ok())
        .unwrap_or(0) as i64
}

pub fn register(db: &mut Database, ctx: Rc<ZwordContext>) -> Result<()> {
    let ca_def = generator_table::<CallerArgRow>("caller_args")
        .estimate_rows(|| 1_000_000)
        .generator(|| {
            Box::new(VecGen::<CallerArgRow>::empty(|_, i| i as i64 + 1))
                as Box<dyn Generator<CallerArgRow>>
        })
        .full_scan_error("caller_args requires WHERE target_addr = <addr> AND arg_idx = <1..N>")
        .column_i64("target_addr", |r| r.target_addr)
        .column_int("arg_idx", |r| r.arg_idx)
        .column_i64("call_addr", |r| r.call_addr)
        .column_i64("caller_addr", |r| r.caller_addr)
        .column_text("caller_name", |r| r.caller_name.clone())
        .column_text("status", |r| r.status.clone())
        .column_text("value_text", |r| r.value_text.clone())
        .column_text("raw_json", |r| r.raw_json.clone())
        .parametric_filter(
            ["target_addr", "arg_idx"],
            {
                let c = Rc::clone(&ctx);
                move |args| {
                    let target = args[0].as_i64() as u64;
                    let arg_idx = args[1].as_i32().max(1) as u32;
                    let mut rows = Vec::new();
                    match c.with_session(|s| {
                        dataflow::caller_args(
                            s,
                            &Subject::Address(target),
                            arg_idx,
                            0,
                            64,
                            Detail::Brief,
                        )
                    }) {
                        Ok(val) => {
                            let sites = val
                                .get("sites")
                                .or_else(|| val.get("callers"))
                                .or_else(|| val.get("rows"))
                                .and_then(|v| v.as_array());
                            if let Some(arr) = sites {
                                for site in arr {
                                    let call_addr = parse_hex(
                                        site.get("call_address")
                                            .or_else(|| site.get("at"))
                                            .or_else(|| site.get("address"))
                                            .and_then(|v| v.as_str()),
                                    );
                                    let caller_addr = parse_hex(
                                        site.get("caller")
                                            .and_then(|o| o.get("address"))
                                            .or_else(|| site.get("caller_address"))
                                            .and_then(|v| v.as_str()),
                                    );
                                    let caller_name = site
                                        .get("caller")
                                        .and_then(|o| o.get("name"))
                                        .or_else(|| site.get("caller_name"))
                                        .and_then(|v| v.as_str())
                                        .unwrap_or("")
                                        .to_owned();
                                    let status = site
                                        .get("status")
                                        .and_then(|v| v.as_str())
                                        .unwrap_or("")
                                        .to_owned();
                                    let value_text = site
                                        .get("value")
                                        .map(|v| {
                                            v.as_str()
                                                .map(str::to_owned)
                                                .unwrap_or_else(|| v.to_string())
                                        })
                                        .or_else(|| {
                                            site.get("expression")
                                                .and_then(|v| v.as_str())
                                                .map(str::to_owned)
                                        })
                                        .unwrap_or_default();
                                    rows.push(CallerArgRow {
                                        target_addr: target as i64,
                                        arg_idx: arg_idx as i32,
                                        call_addr,
                                        caller_addr,
                                        caller_name,
                                        status,
                                        value_text,
                                        raw_json: site.to_string(),
                                    });
                                }
                            }
                        }
                        Err(e) => set_vtab_error(e.to_string()),
                    }
                    Box::new(VecGen::new(rows, |_, i| i as i64 + 1))
                        as Box<dyn Generator<CallerArgRow>>
                }
            },
            80.0,
            16.0,
        )
        .build()?;
    db.register_and_create_generator_table(&ca_def)?;

    let vo_def = generator_table::<ValueOriginRow>("value_origin")
        .estimate_rows(|| 1_000_000)
        .generator(|| {
            Box::new(VecGen::<ValueOriginRow>::empty(|_, i| i as i64 + 1))
                as Box<dyn Generator<ValueOriginRow>>
        })
        .full_scan_error("value_origin requires WHERE at_addr = <addr> AND what = '<arg1|rcx|...>'")
        .column_i64("at_addr", |r| r.at_addr)
        .column_text("what", |r| r.what.clone())
        .column_text("status", |r| r.status.clone())
        .column_text("origin_kind", |r| r.origin_kind.clone())
        .column_i64("origin_addr", |r| r.origin_addr)
        .column_text("value_text", |r| r.value_text.clone())
        .column_text("raw_json", |r| r.raw_json.clone())
        .parametric_filter(
            ["at_addr", "what"],
            {
                let c = Rc::clone(&ctx);
                move |args| {
                    let at = args[0].as_i64() as u64;
                    let what_str = args[1].as_text();
                    let mut rows = Vec::new();
                    match OriginWhat::parse(&what_str) {
                        Ok(what) => {
                            match c.with_session(|s| {
                                dataflow::value_origin(s, at, &what, Detail::Brief)
                            }) {
                                Ok(val) => {
                                    let status = val
                                        .get("status")
                                        .and_then(|v| v.as_str())
                                        .unwrap_or("")
                                        .to_owned();
                                    let origins = val
                                        .get("origins")
                                        .and_then(|v| v.as_array())
                                        .cloned()
                                        .unwrap_or_else(|| vec![val.clone()]);
                                    for item in origins {
                                        let origin_kind = item
                                            .get("kind")
                                            .and_then(|v| v.as_str())
                                            .unwrap_or("")
                                            .to_owned();
                                        let origin_addr = parse_hex(
                                            item.get("address")
                                                .or_else(|| item.get("at"))
                                                .and_then(|v| v.as_str()),
                                        );
                                        let value_text = item
                                            .get("expression")
                                            .or_else(|| item.get("text"))
                                            .or_else(|| item.get("value"))
                                            .map(|v| {
                                                v.as_str()
                                                    .map(str::to_owned)
                                                    .unwrap_or_else(|| v.to_string())
                                            })
                                            .unwrap_or_default();
                                        rows.push(ValueOriginRow {
                                            at_addr: at as i64,
                                            what: what_str.clone(),
                                            status: status.clone(),
                                            origin_kind,
                                            origin_addr,
                                            value_text,
                                            raw_json: item.to_string(),
                                        });
                                    }
                                }
                                Err(e) => set_vtab_error(e.to_string()),
                            }
                        }
                        Err(e) => set_vtab_error(e.to_string()),
                    }
                    Box::new(VecGen::new(rows, |_, i| i as i64 + 1))
                        as Box<dyn Generator<ValueOriginRow>>
                }
            },
            60.0,
            4.0,
        )
        .build()?;
    db.register_and_create_generator_table(&vo_def)?;

    let vu_def = generator_table::<ValueUseRow>("value_uses")
        .estimate_rows(|| 1_000_000)
        .generator(|| {
            Box::new(VecGen::<ValueUseRow>::empty(|_, i| i as i64 + 1))
                as Box<dyn Generator<ValueUseRow>>
        })
        .full_scan_error("value_uses requires WHERE at_addr = <addr> AND what = '<return|rax|...>'")
        .column_i64("at_addr", |r| r.at_addr)
        .column_text("what", |r| r.what.clone())
        .column_i64("use_addr", |r| r.use_addr)
        .column_text("role", |r| r.role.clone())
        .column_text("text", |r| r.text.clone())
        .column_text("raw_json", |r| r.raw_json.clone())
        .parametric_filter(
            ["at_addr", "what"],
            {
                let c = Rc::clone(&ctx);
                move |args| {
                    let at = args[0].as_i64() as u64;
                    let what_str = args[1].as_text();
                    let mut rows = Vec::new();
                    match UsesWhat::parse(&what_str) {
                        Ok(what) => {
                            match c.with_session(|s| {
                                dataflow::value_uses(s, at, what, 0, 64, Detail::Brief)
                            }) {
                                Ok(val) => {
                                    let uses = val
                                        .get("uses")
                                        .or_else(|| val.get("rows"))
                                        .and_then(|v| v.as_array())
                                        .cloned()
                                        .unwrap_or_default();
                                    for item in uses {
                                        let use_addr = parse_hex(
                                            item.get("address")
                                                .or_else(|| item.get("at"))
                                                .and_then(|v| v.as_str()),
                                        );
                                        let role = item
                                            .get("kind")
                                            .or_else(|| item.get("role"))
                                            .and_then(|v| v.as_str())
                                            .unwrap_or("")
                                            .to_owned();
                                        let text = item
                                            .get("line")
                                            .or_else(|| item.get("text"))
                                            .or_else(|| item.get("expression"))
                                            .and_then(|v| v.as_str())
                                            .unwrap_or("")
                                            .to_owned();
                                        rows.push(ValueUseRow {
                                            at_addr: at as i64,
                                            what: what_str.clone(),
                                            use_addr,
                                            role,
                                            text,
                                            raw_json: item.to_string(),
                                        });
                                    }
                                }
                                Err(e) => set_vtab_error(e.to_string()),
                            }
                        }
                        Err(e) => set_vtab_error(e.to_string()),
                    }
                    Box::new(VecGen::new(rows, |_, i| i as i64 + 1))
                        as Box<dyn Generator<ValueUseRow>>
                }
            },
            60.0,
            16.0,
        )
        .build()?;
    db.register_and_create_generator_table(&vu_def)?;

    Ok(())
}
