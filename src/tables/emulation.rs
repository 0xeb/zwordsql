// Copyright (c) 2024-2026 Elias Bachaalany
// SPDX-License-Identifier: LicenseRef-Human-Origin-Source-1.0
//
// This file is licensed under the Human-Origin Source License v1.0.
// See LICENSE.

use std::rc::Rc;

use anyhow::Result;
use libxsql::{ColumnType, Database, Generator, generator_table};
use serde_json::Value;
use zword::emulate::MAX_RANGES_PAGE;
use zword::onecall::{Detail, Subject, emulate as onecall_emulate};

use crate::context::{ZwordContext, read_answer};
use crate::tables::VecGen;

#[derive(Clone)]
struct EmulationRow {
    func_addr: i64,
    options: String,
    section: String,
    name: String,
    value: String,
    addr: Option<i64>,
}

fn hex_of(v: &Value) -> Option<i64> {
    v.as_str()
        .and_then(|s| s.strip_prefix("0x"))
        .and_then(|h| u64::from_str_radix(h, 16).ok())
        .map(|a| a as i64)
}

fn text_of(v: &Value) -> String {
    match v {
        Value::String(s) => s.clone(),
        other => other.to_string(),
    }
}

fn addr_of(v: &Value) -> Option<i64> {
    ["at", "address", "start"]
        .iter()
        .find_map(|k| v.get(*k).and_then(hex_of))
}

fn flatten(func_addr: i64, options: &str, answer: &Value) -> Vec<EmulationRow> {
    let mut rows = Vec::new();
    let mut push = |section: &str, name: String, value: &Value, addr: Option<i64>| {
        rows.push(EmulationRow {
            func_addr,
            options: options.to_owned(),
            section: section.to_owned(),
            name,
            value: text_of(value),
            addr,
        });
    };
    let Some(fields) = answer.as_object() else {
        return rows;
    };
    for (section, value) in fields {
        match value {
            Value::Object(children) => {
                let section_addr = addr_of(value);
                for (name, child) in children {
                    match child {
                        Value::Array(items) => {
                            let label = if name == "rows" || name == "ranges" {
                                String::new()
                            } else {
                                format!("{name}.")
                            };
                            for (i, item) in items.iter().enumerate() {
                                push(section, format!("{label}{i}"), item, addr_of(item));
                            }
                        }
                        _ => push(section, name.clone(), child, section_addr),
                    }
                }
            }
            Value::Array(items) => {
                for (i, item) in items.iter().enumerate() {
                    push(section, i.to_string(), item, addr_of(item));
                }
            }
            _ => push("run", section.clone(), value, None),
        }
    }
    rows
}

fn run(ctx: &ZwordContext, func_addr: u64, options: &str) -> Result<Vec<EmulationRow>, String> {
    if !ctx.has_code_at(func_addr) {
        return Ok(Vec::new());
    }
    let mut parsed: Value = if options.trim().is_empty() {
        serde_json::json!({})
    } else {
        serde_json::from_str(options).map_err(|e| format!("emulation: options is not JSON: {e}"))?
    };
    let page_all = parsed.get("offset").is_none();
    if let Some(map) = parsed.as_object_mut() {
        map.entry("limit").or_insert(Value::from(MAX_RANGES_PAGE));
    }
    let emulate = |options: &Value| -> anyhow::Result<Value> {
        let (req, render) = onecall_emulate::request_from_json(options)?;
        read_answer(ctx.with_session(|s| {
            onecall_emulate::emulate(s, &Subject::Address(func_addr), req, render, Detail::Full)
        })?)
    };
    let answer = emulate(&parsed).map_err(|e| format!("emulation: {e}"))?;
    let mut rows = flatten(func_addr as i64, options, &answer);
    let first = answer["memory_written"]["offset"].as_u64().unwrap_or(0) as usize;
    if first > 0 {
        for r in rows.iter_mut().filter(|r| r.section == "memory_written") {
            if let Ok(i) = r.name.parse::<usize>() {
                r.name = (first + i).to_string();
            }
        }
    }
    let mut next = answer["memory_written"]["next_offset"].as_u64();
    while page_all && let Some(offset) = next {
        parsed["offset"] = Value::from(offset);
        let page = emulate(&parsed).map_err(|e| format!("emulation: {e}"))?;
        let ranges = page["memory_written"]["ranges"]
            .as_array()
            .cloned()
            .unwrap_or_default();
        for (i, range) in ranges.iter().enumerate() {
            rows.push(EmulationRow {
                func_addr: func_addr as i64,
                options: options.to_owned(),
                section: "memory_written".to_owned(),
                name: (offset as usize + i).to_string(),
                value: text_of(range),
                addr: addr_of(range),
            });
        }
        next = page["memory_written"]["next_offset"]
            .as_u64()
            .filter(|&n| n > offset);
    }
    if page_all {
        rows.retain(|r| {
            !(r.section == "memory_written" && (r.name == "next_offset" || r.name == "offset"))
        });
    }
    Ok(rows)
}

pub fn register(db: &mut Database, ctx: Rc<ZwordContext>) -> Result<()> {
    let def = generator_table::<EmulationRow>("emulation")
        .estimate_rows(|| 1_000_000)
        .generator(|| {
            Box::new(VecGen::<EmulationRow>::empty(|_, i| i as i64 + 1))
                as Box<dyn Generator<EmulationRow>>
        })
        .full_scan_error("emulation requires WHERE func_addr = <addr> [AND options = '<json>']")
        .column_i64("func_addr", |r| r.func_addr)
        .column_text("options", |r| r.options.clone())
        .column_text("section", |r| r.section.clone())
        .column_text("name", |r| r.name.clone())
        .column_text("value", |r| r.value.clone())
        .column("addr", ColumnType::Integer, |ctx, r| match r.addr {
            Some(a) => ctx.result_i64(a),
            None => ctx.result_null(),
        })
        .parametric_filter(
            ["func_addr", "options"],
            {
                let c = Rc::clone(&ctx);
                move |args| {
                    let rows = run(&c, args[0].as_i64() as u64, &args[1].as_text());
                    Box::new(VecGen::from_result(rows, |_, i| i as i64 + 1))
                        as Box<dyn Generator<EmulationRow>>
                }
            },
            50.0,
            100.0,
        )
        .parametric_filter(
            ["func_addr"],
            {
                let c = Rc::clone(&ctx);
                move |args| {
                    let rows = run(&c, args[0].as_i64() as u64, "");
                    Box::new(VecGen::from_result(rows, |_, i| i as i64 + 1))
                        as Box<dyn Generator<EmulationRow>>
                }
            },
            100.0,
            100.0,
        )
        .build()?;
    db.register_and_create_generator_table(&def)?;
    Ok(())
}
