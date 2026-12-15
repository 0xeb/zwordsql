// Copyright (c) 2024-2026 Elias Bachaalany
// SPDX-License-Identifier: LicenseRef-Human-Origin-Source-1.0
//
// This file is licensed under the Human-Origin Source License v1.0.
// See LICENSE.

use std::rc::Rc;

use anyhow::Result;
use libxsql::{Database, Generator, generator_table, set_vtab_error};
use zword::annotations;
use zword::onecall::Detail;
use zword::search::{self, ByteSearch, CodeSource, ConstSearch, InsnSearch, Paging, Scope};

use crate::context::ZwordContext;
use crate::tables::VecGen;

#[derive(Clone)]
struct ByteSearchRow {
    pattern: String,
    addr: i64,
    file_offset: i64,
    func_addr: i64,
    section: String,
    matched_bytes: String,
}

#[derive(Clone)]
struct InsnSearchRow {
    pattern: String,
    addr: i64,
    func_addr: i64,
    section: String,
    disasm: String,
    bytes: String,
}

#[derive(Clone)]
struct ConstSearchRow {
    query: String,
    constant_name: String,
    addr: i64,
    func_addr: i64,
    section: String,
    place: String,
    value_hex: String,
    disasm: String,
}

#[derive(Clone)]
struct GrepRow {
    pattern: String,
    entity_type: String,
    addr: i64,
    name: String,
    detail: String,
}

fn parse_hex(v: Option<&serde_json::Value>) -> i64 {
    v.and_then(|x| x.as_str())
        .and_then(|s| u64::from_str_radix(s.trim_start_matches("0x"), 16).ok())
        .unwrap_or(0) as i64
}

pub fn register(db: &mut Database, ctx: Rc<ZwordContext>) -> Result<()> {
    let bs_def = generator_table::<ByteSearchRow>("byte_search")
        .estimate_rows(|| 1_000_000)
        .generator(|| {
            Box::new(VecGen::<ByteSearchRow>::empty(|_, i| i as i64 + 1))
                as Box<dyn Generator<ByteSearchRow>>
        })
        .full_scan_error("byte_search requires WHERE pattern = '<hex with ?? wildcards>'")
        .column_text("pattern", |r| r.pattern.clone())
        .column_i64("addr", |r| r.addr)
        .column_i64("file_offset", |r| r.file_offset)
        .column_i64("func_addr", |r| r.func_addr)
        .column_text("section", |r| r.section.clone())
        .column_text("matched_bytes", |r| r.matched_bytes.clone())
        .parametric_filter(
            ["pattern"],
            {
                let c = Rc::clone(&ctx);
                move |args| {
                    let pattern = args[0].as_text();
                    let mut rows = Vec::new();
                    let req = ByteSearch {
                        pattern: pattern.clone(),
                        scope: Scope::Mapped,
                        paging: Paging {
                            limit: search::MAX_LIMIT,
                            detail: Detail::Brief,
                            build_functions: true,
                            ..Default::default()
                        },
                    };
                    match c.with_session(|s| search::search_bytes(s, &req)) {
                        Ok(val) => {
                            if let Some(hits) = val.get("hits").and_then(|v| v.as_array()) {
                                for hit in hits {
                                    rows.push(ByteSearchRow {
                                        pattern: pattern.clone(),
                                        addr: parse_hex(hit.get("address")),
                                        file_offset: hit
                                            .get("file_offset")
                                            .and_then(|v| v.as_i64())
                                            .unwrap_or(0),
                                        func_addr: parse_hex(
                                            hit.get("function")
                                                .and_then(|f| f.get("address"))
                                                .or_else(|| hit.get("function_address")),
                                        ),
                                        section: hit
                                            .get("section")
                                            .and_then(|v| v.as_str())
                                            .unwrap_or("")
                                            .to_owned(),
                                        matched_bytes: hit
                                            .get("bytes")
                                            .and_then(|v| v.as_str())
                                            .unwrap_or("")
                                            .to_owned(),
                                    });
                                }
                            }
                        }
                        Err(e) => set_vtab_error(e.to_string()),
                    }
                    Box::new(VecGen::new(rows, |_, i| i as i64 + 1))
                        as Box<dyn Generator<ByteSearchRow>>
                }
            },
            50.0,
            32.0,
        )
        .build()?;
    db.register_and_create_generator_table(&bs_def)?;

    let is_def = generator_table::<InsnSearchRow>("insn_search")
        .estimate_rows(|| 1_000_000)
        .generator(|| {
            Box::new(VecGen::<InsnSearchRow>::empty(|_, i| i as i64 + 1))
                as Box<dyn Generator<InsnSearchRow>>
        })
        .full_scan_error("insn_search requires WHERE pattern = '<e.g. call ->CreateFileW>'")
        .column_text("pattern", |r| r.pattern.clone())
        .column_i64("addr", |r| r.addr)
        .column_i64("func_addr", |r| r.func_addr)
        .column_text("section", |r| r.section.clone())
        .column_text("disasm", |r| r.disasm.clone())
        .column_text("bytes", |r| r.bytes.clone())
        .parametric_filter(
            ["pattern"],
            {
                let c = Rc::clone(&ctx);
                move |args| {
                    let pattern = args[0].as_text();
                    let mut rows = Vec::new();
                    let req = InsnSearch {
                        pattern: pattern.clone(),
                        source: CodeSource::Auto,
                        section: None,
                        paging: Paging {
                            limit: search::MAX_LIMIT,
                            detail: Detail::Brief,
                            build_functions: true,
                            ..Default::default()
                        },
                    };
                    match c.with_session(|s| search::search_instructions(s, &req)) {
                        Ok(val) => {
                            if let Some(hits) = val.get("hits").and_then(|v| v.as_array()) {
                                for hit in hits {
                                    let disasm = hit
                                        .get("instructions")
                                        .and_then(|v| v.as_array())
                                        .map(|arr| {
                                            arr.iter()
                                                .filter_map(|x| {
                                                    x.get("text")
                                                        .or_else(|| x.get("instruction"))
                                                        .and_then(|t| t.as_str())
                                                        .or_else(|| x.as_str())
                                                })
                                                .collect::<Vec<_>>()
                                                .join("; ")
                                        })
                                        .or_else(|| {
                                            hit.get("instruction")
                                                .and_then(|v| v.as_str())
                                                .map(str::to_owned)
                                        })
                                        .unwrap_or_default();
                                    rows.push(InsnSearchRow {
                                        pattern: pattern.clone(),
                                        addr: parse_hex(hit.get("address")),
                                        func_addr: parse_hex(
                                            hit.get("function")
                                                .and_then(|f| f.get("address"))
                                                .or_else(|| hit.get("function_address")),
                                        ),
                                        section: hit
                                            .get("section")
                                            .and_then(|v| v.as_str())
                                            .unwrap_or("")
                                            .to_owned(),
                                        disasm,
                                        bytes: hit
                                            .get("bytes")
                                            .and_then(|v| v.as_str())
                                            .unwrap_or("")
                                            .to_owned(),
                                    });
                                }
                            }
                        }
                        Err(e) => set_vtab_error(e.to_string()),
                    }
                    Box::new(VecGen::new(rows, |_, i| i as i64 + 1))
                        as Box<dyn Generator<InsnSearchRow>>
                }
            },
            60.0,
            32.0,
        )
        .build()?;
    db.register_and_create_generator_table(&is_def)?;

    let cs_def = generator_table::<ConstSearchRow>("const_search")
        .estimate_rows(|| 1_000_000)
        .generator({
            let c = Rc::clone(&ctx);
            move || run_const_search(&c, "*")
        })
        .column_text("query", |r| r.query.clone())
        .column_text("constant_name", |r| r.constant_name.clone())
        .column_i64("addr", |r| r.addr)
        .column_i64("func_addr", |r| r.func_addr)
        .column_text("section", |r| r.section.clone())
        .column_text("place", |r| r.place.clone())
        .column_text("value_hex", |r| r.value_hex.clone())
        .column_text("disasm", |r| r.disasm.clone())
        .parametric_filter(
            ["query"],
            {
                let c = Rc::clone(&ctx);
                move |args| run_const_search(&c, &args[0].as_text())
            },
            40.0,
            16.0,
        )
        .build()?;
    db.register_and_create_generator_table(&cs_def)?;

    let grep_def = generator_table::<GrepRow>("grep")
        .estimate_rows(|| 1_000_000)
        .generator(|| {
            Box::new(VecGen::<GrepRow>::empty(|_, i| i as i64 + 1)) as Box<dyn Generator<GrepRow>>
        })
        .full_scan_error("grep requires WHERE pattern = '<substring>'")
        .column_text("pattern", |r| r.pattern.clone())
        .column_text("entity_type", |r| r.entity_type.clone())
        .column_i64("addr", |r| r.addr)
        .column_text("name", |r| r.name.clone())
        .column_text("detail", |r| r.detail.clone())
        .parametric_filter(
            ["pattern"],
            {
                let c = Rc::clone(&ctx);
                move |args| {
                    let pattern = args[0].as_text();
                    let needle = pattern.to_ascii_lowercase();
                    let mut rows = Vec::new();
                    if let Ok(idx) = c.ensure_fn_index() {
                        let annots = c.load_annotations();
                        for i in 0..idx.len() {
                            let f = idx.function(i);
                            let name = c.display_func_name(&idx, annots.as_deref(), f.address);
                            if name.to_ascii_lowercase().contains(&needle) {
                                rows.push(GrepRow {
                                    pattern: pattern.clone(),
                                    entity_type: "func".to_owned(),
                                    addr: f.address as i64,
                                    name,
                                    detail: format!("size={}", f.end.saturating_sub(f.address)),
                                });
                            }
                        }
                        for i in 0..idx.name_count() {
                            let n = idx.name(i);
                            if n.name.to_ascii_lowercase().contains(&needle)
                                || n.detail
                                    .is_some_and(|d| d.to_ascii_lowercase().contains(&needle))
                            {
                                rows.push(GrepRow {
                                    pattern: pattern.clone(),
                                    entity_type: format!("{:?}", n.kind).to_lowercase(),
                                    addr: n.address as i64,
                                    name: n.name.to_owned(),
                                    detail: n.detail.unwrap_or("").to_owned(),
                                });
                            }
                        }
                    }
                    if let Ok(strs) = c.ensure_strings() {
                        for s in strs.iter() {
                            if s.text.to_ascii_lowercase().contains(&needle) {
                                rows.push(GrepRow {
                                    pattern: pattern.clone(),
                                    entity_type: "string".to_owned(),
                                    addr: s.address.unwrap_or(0) as i64,
                                    name: s.text.clone(),
                                    detail: s.section.clone().unwrap_or_default(),
                                });
                            }
                        }
                    }
                    if let Some(annots) = c.load_annotations() {
                        for kind in [
                            annotations::ADDRESS_COMMENT,
                            annotations::FUNCTION_COMMENT,
                            annotations::NOTE,
                            annotations::TAG,
                        ] {
                            for (k, entry) in annots.kind(kind) {
                                let text = entry
                                    .value
                                    .as_str()
                                    .map(str::to_owned)
                                    .unwrap_or_else(|| entry.value.to_string());
                                if k.to_ascii_lowercase().contains(&needle)
                                    || text.to_ascii_lowercase().contains(&needle)
                                {
                                    rows.push(GrepRow {
                                        pattern: pattern.clone(),
                                        entity_type: kind.to_owned(),
                                        addr: annotations::parse_address_key(k).unwrap_or(0) as i64,
                                        name: text,
                                        detail: k.to_owned(),
                                    });
                                }
                            }
                        }
                    }
                    Box::new(VecGen::new(rows, |_, i| i as i64 + 1)) as Box<dyn Generator<GrepRow>>
                }
            },
            30.0,
            32.0,
        )
        .build()?;
    db.register_and_create_generator_table(&grep_def)?;

    Ok(())
}

fn run_const_search(ctx: &ZwordContext, query: &str) -> Box<dyn Generator<ConstSearchRow>> {
    let mut rows = Vec::new();
    let is_numeric = query.starts_with("0x")
        || query.starts_with("0X")
        || (!query.is_empty() && query.chars().all(|c| c.is_ascii_digit()));
    let req = if query == "*" || query.is_empty() {
        let mut all = Vec::new();
        for family in ["aes", "crc32", "sha256", "sha1", "md5", "chacha", "rc4"] {
            let r = ConstSearch {
                name: Some(family.to_owned()),
                paging: Paging {
                    limit: 64,
                    detail: Detail::Brief,
                    build_functions: true,
                    ..Default::default()
                },
                ..Default::default()
            };
            if let Ok(val) = ctx.with_session(|s| search::search_constants(s, &r)) {
                collect_const_hits(&val, query, &mut all);
            }
        }
        return Box::new(VecGen::new(all, |_, i| i as i64 + 1));
    } else if is_numeric {
        ConstSearch {
            value: Some(query.to_owned()),
            paging: Paging {
                limit: search::MAX_LIMIT,
                detail: Detail::Brief,
                build_functions: true,
                ..Default::default()
            },
            ..Default::default()
        }
    } else {
        ConstSearch {
            name: Some(query.to_owned()),
            paging: Paging {
                limit: search::MAX_LIMIT,
                detail: Detail::Brief,
                build_functions: true,
                ..Default::default()
            },
            ..Default::default()
        }
    };

    match ctx.with_session(|s| search::search_constants(s, &req)) {
        Ok(val) => collect_const_hits(&val, query, &mut rows),
        Err(e) => set_vtab_error(e.to_string()),
    }
    Box::new(VecGen::new(rows, |_, i| i as i64 + 1))
}

fn collect_const_hits(val: &serde_json::Value, query: &str, out: &mut Vec<ConstSearchRow>) {
    if let Some(hits) = val.get("hits").and_then(|v| v.as_array()) {
        for hit in hits {
            out.push(ConstSearchRow {
                query: query.to_owned(),
                constant_name: hit
                    .get("constant")
                    .or_else(|| hit.get("name"))
                    .and_then(|v| v.as_str())
                    .unwrap_or("")
                    .to_owned(),
                addr: parse_hex(hit.get("address")),
                func_addr: parse_hex(
                    hit.get("function")
                        .and_then(|f| f.get("address"))
                        .or_else(|| hit.get("function_address")),
                ),
                section: hit
                    .get("section")
                    .and_then(|v| v.as_str())
                    .unwrap_or("")
                    .to_owned(),
                place: hit
                    .get("place")
                    .or_else(|| hit.get("kind"))
                    .and_then(|v| v.as_str())
                    .unwrap_or("")
                    .to_owned(),
                value_hex: hit
                    .get("value")
                    .and_then(|v| v.as_str())
                    .unwrap_or("")
                    .to_owned(),
                disasm: hit
                    .get("instruction")
                    .and_then(|v| v.as_str())
                    .unwrap_or("")
                    .to_owned(),
            });
        }
    }
}
