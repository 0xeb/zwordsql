// Copyright (c) 2024-2026 Elias Bachaalany
// SPDX-License-Identifier: LicenseRef-Human-Origin-Source-1.0
//
// This file is licensed under the Human-Origin Source License v1.0.
// See LICENSE.

use std::rc::Rc;

use anyhow::Result;
use libxsql::{Database, Generator, generator_table};
use serde_json::Value;
use zword::onecall::{
    Detail, Subject,
    dataflow::{self, MAX_SITES_PAGE, MAX_USES_PAGE, OriginWhat, UsesWhat},
};

use crate::context::{ZwordContext, read_answer};
use crate::tables::{VecGen, read_rows};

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

fn parse_hex(v: &Value) -> i64 {
    v.as_str()
        .and_then(|t| u64::from_str_radix(t.trim_start_matches("0x"), 16).ok())
        .unwrap_or(0) as i64
}

fn text(v: &Value) -> String {
    match v {
        Value::Null => String::new(),
        Value::String(s) => s.clone(),
        other => other.to_string(),
    }
}

fn next_page(answer: &Value, offset: usize) -> Option<usize> {
    answer["next_offset"]
        .as_u64()
        .map(|n| n as usize)
        .filter(|&n| n > offset)
}

fn caller_args(ctx: &ZwordContext, target: u64, arg_idx: u32) -> Result<Vec<CallerArgRow>> {
    let mut rows = Vec::new();
    let mut offset = 0;
    let mut names: std::collections::HashMap<i64, String> = std::collections::HashMap::new();
    loop {
        let answer = read_answer(ctx.with_session(|s| {
            dataflow::caller_args(
                s,
                &Subject::Address(target),
                arg_idx,
                offset,
                MAX_SITES_PAGE,
                Detail::Brief,
            )
        })?)?;
        for site in answer["call_sites"].as_array().into_iter().flatten() {
            let caller_addr = parse_hex(&site["caller"]["address"]);
            let caller_name = names
                .entry(caller_addr)
                .or_insert_with(|| {
                    ctx.containing_func(caller_addr as u64)
                        .map(|(_, name)| name)
                        .or_else(|| site["caller"]["name"].as_str().map(str::to_owned))
                        .unwrap_or_default()
                })
                .clone();
            rows.push(CallerArgRow {
                target_addr: target as i64,
                arg_idx: arg_idx as i32,
                call_addr: parse_hex(&site["call_site"]),
                caller_addr,
                caller_name,
                status: text(&site["status"]),
                value_text: site_value(site),
                raw_json: site.to_string(),
            });
        }
        match next_page(&answer, offset) {
            Some(next) => offset = next,
            None => return Ok(rows),
        }
    }
}

fn site_value(site: &Value) -> String {
    if let Some(expression) = site["expression"].as_str() {
        return expression.to_owned();
    }
    let sources: Vec<String> = site["sources"]
        .as_array()
        .into_iter()
        .flatten()
        .map(|src| describe_source(src).1)
        .collect();
    if sources.is_empty() {
        text(&site["message"])
    } else {
        sources.join(" | ")
    }
}

fn value_origin(ctx: &ZwordContext, at: u64, what_text: &str) -> Result<Vec<ValueOriginRow>> {
    let what = OriginWhat::parse(what_text)?;
    ctx.require_code_at(at)?;
    let answer =
        read_answer(ctx.with_session(|s| dataflow::value_origin(s, at, &what, Detail::Brief))?)?;
    let status = text(&answer["status"]);
    let row = |kind: &Value, addr: &Value, value: String, raw: &Value| ValueOriginRow {
        at_addr: at as i64,
        what: what_text.to_owned(),
        status: status.clone(),
        origin_kind: text(kind),
        origin_addr: parse_hex(addr),
        value_text: value,
        raw_json: raw.to_string(),
    };
    let sources = answer["sources"].as_array().cloned().unwrap_or_default();
    if sources.is_empty() {
        return Ok(vec![row(
            &Value::Null,
            &Value::Null,
            text(&answer["expression"]),
            &answer,
        )]);
    }
    Ok(sources
        .iter()
        .map(|src| {
            let (addr, value) = describe_source(src);
            row(&src["kind"], addr, value, src)
        })
        .collect())
}

fn describe_source(src: &Value) -> (&Value, String) {
    let with_label = |head: String| match ["string", "symbol", "function"]
        .iter()
        .find_map(|k| src[*k].as_str())
    {
        Some(label) => format!("{head} ({label})"),
        None => head,
    };
    match src["kind"].as_str().unwrap_or("") {
        "constant" => (&Value::Null, with_label(text(&src["value"]))),
        "parameter" => (
            &Value::Null,
            format!("param{}({})", text(&src["index"]), text(&src["place"])),
        ),
        "entry_register" => (&Value::Null, text(&src["register"])),
        "call_result" => {
            let callee = &src["callee"];
            let name = callee["name"]
                .as_str()
                .or_else(|| callee["address"].as_str())
                .unwrap_or("indirect");
            (
                &src["call_site"],
                format!("{name}() result in {}", text(&src["register"])),
            )
        }
        "load" => (&src["address"], with_label(text(&src["address"]))),
        "stack_address" => (
            &Value::Null,
            format!("stack {}", text(&src["offset_from_entry_sp"])),
        ),
        _ => (&Value::Null, text(&src["reason"])),
    }
}

fn value_uses(ctx: &ZwordContext, at: u64, what_text: &str) -> Result<Vec<ValueUseRow>> {
    let what = UsesWhat::parse(what_text)?;
    ctx.require_code_at(at)?;
    let mut rows = Vec::new();
    let mut offset = 0;
    loop {
        let answer = read_answer(ctx.with_session(|s| {
            dataflow::value_uses(s, at, what, offset, MAX_USES_PAGE, Detail::Brief)
        })?)?;
        for item in answer["uses"].as_array().into_iter().flatten() {
            let callee = item["callee"].as_str().unwrap_or("indirect");
            let described = match item["kind"].as_str().unwrap_or("") {
                "call_argument" => format!("argument {} of {callee}", text(&item["argument"])),
                "call_target" => format!("call target ({callee})"),
                "compare" => format!("compare {}", text(&item["against"])),
                _ => text(&item["note"]),
            };
            rows.push(ValueUseRow {
                at_addr: at as i64,
                what: what_text.to_owned(),
                use_addr: parse_hex(&item["at"]),
                role: text(&item["kind"]),
                text: described,
                raw_json: item.to_string(),
            });
        }
        match next_page(&answer, offset) {
            Some(next) => offset = next,
            None => return Ok(rows),
        }
    }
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
                    let arg_idx = args[1].as_i64();
                    let rows = match u32::try_from(arg_idx) {
                        Ok(arg_idx) if arg_idx >= 1 => read_rows(caller_args(&c, target, arg_idx)),
                        _ => Err(format!("caller_args: arg_idx counts from 1, not {arg_idx}")),
                    };
                    Box::new(VecGen::from_result(rows, |_, i| i as i64 + 1))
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
        .full_scan_error(
            "value_origin requires WHERE at_addr = <addr> AND what = \
             '<arg:N|reg:NAME|return|target|store|store-address>'",
        )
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
                    let rows = read_rows(value_origin(
                        &c,
                        args[0].as_i64() as u64,
                        &args[1].as_text(),
                    ));
                    Box::new(VecGen::from_result(rows, |_, i| i as i64 + 1))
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
        .full_scan_error("value_uses requires WHERE at_addr = <addr> AND what = '<param:N|result>'")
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
                    let rows =
                        read_rows(value_uses(&c, args[0].as_i64() as u64, &args[1].as_text()));
                    Box::new(VecGen::from_result(rows, |_, i| i as i64 + 1))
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
