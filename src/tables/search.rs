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
use zword::search::{self, ByteSearch, CodeSource, ConstSearch, InsnSearch, Paging, Scope, known};

use crate::context::{ZwordContext, zword_refusal};
use crate::tables::{PagedGen, VecGen, read_failure};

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
                    let mut req = ByteSearch {
                        pattern: pattern.clone(),
                        scope: Scope::Mapped,
                        paging: paging(Detail::Brief),
                    };
                    let mut pages = SearchPages::new(Rc::clone(&c));
                    let fetch = move || {
                        let Some(hits) = pages.next(|s, cursor| {
                            req.paging.cursor = cursor;
                            search::search_bytes(s, &req)
                        })?
                        else {
                            return Ok(None);
                        };
                        Ok(Some(
                            hits.iter()
                                .map(|hit| ByteSearchRow {
                                    pattern: pattern.clone(),
                                    addr: parse_hex(hit.get("address")),
                                    file_offset: hit
                                        .get("file_offset")
                                        .and_then(|v| v.as_i64())
                                        .unwrap_or(0),
                                    func_addr: hit_function(hit),
                                    section: text_of(hit, "section"),
                                    matched_bytes: text_of(hit, "bytes"),
                                })
                                .collect(),
                        ))
                    };
                    Box::new(PagedGen::new(Box::new(fetch))) as Box<dyn Generator<ByteSearchRow>>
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
                    let mut req = InsnSearch {
                        pattern: pattern.clone(),
                        source: CodeSource::Auto,
                        section: None,
                        paging: paging(Detail::Full),
                    };
                    let mut pages = SearchPages::new(Rc::clone(&c));
                    let fetch = move || {
                        let Some(hits) = pages.next(|s, cursor| {
                            req.paging.cursor = cursor;
                            search::search_instructions(s, &req)
                        })?
                        else {
                            return Ok(None);
                        };
                        Ok(Some(
                            hits.iter()
                                .map(|hit| InsnSearchRow {
                                    pattern: pattern.clone(),
                                    addr: parse_hex(hit.get("address")),
                                    func_addr: hit_function(hit),
                                    section: text_of(hit, "section"),
                                    disasm: hit_code(hit, "text", "; "),
                                    bytes: hit_code(hit, "bytes", " "),
                                })
                                .collect(),
                        ))
                    };
                    Box::new(PagedGen::new(Box::new(fetch))) as Box<dyn Generator<InsnSearchRow>>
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
                    let needle = pattern.to_lowercase();
                    let mut rows = Vec::new();
                    if let Ok(idx) = c.ensure_fn_index() {
                        let annots = c.load_annotations();
                        for i in 0..idx.len() {
                            let f = idx.function(i);
                            let name = c.display_func_name(&idx, annots.as_deref(), f.address);
                            if name.to_lowercase().contains(&needle) {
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
                            if n.name.to_lowercase().contains(&needle)
                                || n.detail.is_some_and(|d| d.to_lowercase().contains(&needle))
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
                        for (key, _) in annots
                            .as_deref()
                            .into_iter()
                            .flat_map(|a| a.kind(annotations::GLOBAL_NAME))
                        {
                            let Some(addr) = annotations::parse_address_key(key) else {
                                continue;
                            };
                            let Some(name) = annots.as_deref().and_then(|a| a.global_name(addr))
                            else {
                                continue;
                            };
                            if name.to_lowercase().contains(&needle) {
                                rows.push(GrepRow {
                                    pattern: pattern.clone(),
                                    entity_type: "user_global".to_owned(),
                                    addr: addr as i64,
                                    name: name.to_owned(),
                                    detail: String::new(),
                                });
                            }
                        }
                    }
                    match c.strings_containing(&pattern) {
                        Ok(strs) => {
                            for s in strs {
                                rows.push(GrepRow {
                                    pattern: pattern.clone(),
                                    entity_type: "string".to_owned(),
                                    addr: s.address.unwrap_or(0) as i64,
                                    name: s.text,
                                    detail: s.section.unwrap_or_default(),
                                });
                            }
                        }
                        Err(e) => {
                            if let Some(message) = read_failure(&e) {
                                set_vtab_error(message);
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
                                if k.to_lowercase().contains(&needle)
                                    || text.to_lowercase().contains(&needle)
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

fn paging(detail: Detail) -> Paging {
    Paging {
        limit: search::MAX_LIMIT,
        detail,
        build_functions: true,
        ..Default::default()
    }
}

struct SearchPages {
    ctx: Rc<ZwordContext>,
    cursor: Option<String>,
    done: bool,
}

impl SearchPages {
    fn new(ctx: Rc<ZwordContext>) -> Self {
        Self {
            ctx,
            cursor: None,
            done: false,
        }
    }

    fn next(
        &mut self,
        mut call: impl FnMut(&zword::onecall::Session<'_>, Option<String>) -> Result<serde_json::Value>,
    ) -> std::result::Result<Option<Vec<serde_json::Value>>, String> {
        if self.done {
            return Ok(None);
        }
        loop {
            let answer = match self.ctx.with_session(|s| call(s, self.cursor.clone())) {
                Ok(answer) => answer,
                Err(e) => {
                    self.done = true;
                    return read_failure(&e).map_or(Ok(None), Err);
                }
            };
            if answer.get("status").and_then(|s| s.as_str()) == Some("preparing") {
                continue;
            }
            if let Some(message) = zword_refusal(&answer) {
                self.done = true;
                return Err(message);
            }
            self.cursor = answer
                .get("next_cursor")
                .and_then(|v| v.as_str())
                .map(str::to_owned);
            self.done = self.cursor.is_none();
            return Ok(Some(
                answer
                    .get("hits")
                    .and_then(|v| v.as_array())
                    .cloned()
                    .unwrap_or_default(),
            ));
        }
    }
}

fn text_of(hit: &serde_json::Value, key: &str) -> String {
    hit.get(key)
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .to_owned()
}

fn hit_function(hit: &serde_json::Value) -> i64 {
    parse_hex(
        hit.get("function")
            .or_else(|| hit.get("reached_in"))
            .and_then(|f| f.get("address")),
    )
}

fn hit_code(hit: &serde_json::Value, key: &str, sep: &str) -> String {
    match hit.get("instructions").and_then(|v| v.as_array()) {
        Some(insns) => insns
            .iter()
            .filter_map(|i| i.get(key).and_then(|v| v.as_str()))
            .collect::<Vec<_>>()
            .join(sep),
        None => text_of(hit, key),
    }
}

fn run_const_search(ctx: &Rc<ZwordContext>, query: &str) -> Box<dyn Generator<ConstSearchRow>> {
    let is_numeric = query.starts_with("0x")
        || query.starts_with("0X")
        || query.starts_with('-')
        || (!query.is_empty() && query.chars().all(|c| c.is_ascii_digit()));
    let requests: Vec<ConstSearch> = if query == "*" {
        known::KNOWN
            .iter()
            .map(|k| ConstSearch {
                name: Some(k.name.to_owned()),
                paging: paging(Detail::Full),
                ..Default::default()
            })
            .collect()
    } else if is_numeric {
        vec![ConstSearch {
            value: Some(query.to_owned()),
            paging: paging(Detail::Full),
            ..Default::default()
        }]
    } else {
        vec![ConstSearch {
            name: Some(query.to_owned()),
            paging: paging(Detail::Full),
            ..Default::default()
        }]
    };
    let query = query.to_owned();
    let mut requests = requests.into_iter();
    let mut current = requests.next();
    let mut pages = SearchPages::new(Rc::clone(ctx));
    let fetch = move || loop {
        let Some(req) = current.as_mut() else {
            return Ok(None);
        };
        let page = pages.next(|s, cursor| {
            req.paging.cursor = cursor;
            search::search_constants(s, req)
        })?;
        match page {
            Some(hits) => return Ok(Some(const_rows(&hits, &query))),
            None => {
                current = requests.next();
                pages = SearchPages::new(Rc::clone(&pages.ctx));
            }
        }
    };
    Box::new(PagedGen::new(Box::new(fetch)))
}

fn const_rows(hits: &[serde_json::Value], query: &str) -> Vec<ConstSearchRow> {
    hits.iter()
        .map(|hit| ConstSearchRow {
            query: query.to_owned(),
            constant_name: hit
                .get("label")
                .and_then(|l| l.get("name"))
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .to_owned(),
            addr: parse_hex(hit.get("address")),
            func_addr: hit_function(hit),
            section: text_of(hit, "section"),
            place: text_of(hit, "kind"),
            value_hex: hit
                .get("value")
                .or_else(|| hit.get("bytes"))
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .to_owned(),
            disasm: hit_code(hit, "text", "; "),
        })
        .collect()
}
