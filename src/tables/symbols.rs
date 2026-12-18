// Copyright (c) 2024-2026 Elias Bachaalany
// SPDX-License-Identifier: LicenseRef-Human-Origin-Source-1.0
//
// This file is licensed under the Human-Origin Source License v1.0.
// See LICENSE.

use std::collections::BTreeMap;
use std::rc::Rc;

use anyhow::Result;
use libxsql::{
    Database, FunctionContext, RowIterator, cached_table, set_vtab_error, vtab_interrupted,
};
use zword::annotations::{self, Edit};
use zword::function_index::{NameKind, evidence};
use zword::libsig;
use zword::pe_metadata;
use zword::pe_resources::{self, Limits as ResLimits, ResKey, ResourceReader};
use zword::symbols::{self, SymbolOutcome, SymbolQuery};

use crate::context::ZwordContext;
use crate::tables::VecRowIter;

#[derive(Clone)]
struct NameRow {
    addr: i64,
    name: String,
    kind: String,
    is_public: i32,
    detail: Option<String>,
}

#[derive(Clone)]
struct RawSymbolRow {
    table_name: String,
    sym_idx: i32,
    addr: i64,
    size: i64,
    name: String,
    demangled: String,
    kind: String,
    binding: String,
    role: String,
    section: String,
    library: String,
}

#[derive(Clone)]
struct EntryRow {
    ordinal: i64,
    addr: i64,
    name: String,
}

#[derive(Clone)]
struct ExportRow {
    ordinal: i64,
    addr: i64,
    name: String,
    forwarder: String,
}

#[derive(Clone)]
struct ImportRow {
    addr: i64,
    name: String,
    ordinal: i64,
    module: String,
    module_idx: i32,
    is_delay: i32,
}

#[derive(Clone)]
struct PeResourceRow {
    res_type: String,
    res_id: String,
    lang: String,
    rva: i64,
    size: i64,
    code_page: i32,
}

#[derive(Clone)]
struct CommentRow {
    addr: i64,
    comment: String,
    kind: String,
}

#[derive(Clone)]
struct BookmarkRow {
    addr: i64,
    description: String,
}

#[derive(Clone)]
struct SignatureRow {
    addr: i64,
    name: String,
    library: String,
    confidence: String,
    raw_json: String,
}

fn fmt_res_key(k: &ResKey) -> String {
    match k {
        ResKey::Id(id) => pe_resources::type_name(*id)
            .map(str::to_owned)
            .unwrap_or_else(|| id.to_string()),
        ResKey::Name(s) => s.clone(),
    }
}

fn emit_name_col(r: &NameRow, ctx: &mut FunctionContext<'_>, col: i32) {
    match col {
        0 => ctx.result_i64(r.addr),
        1 => ctx.result_text(&r.name),
        2 => ctx.result_text(&r.kind),
        3 => ctx.result_i32(r.is_public),
        4 => match &r.detail {
            Some(d) => ctx.result_text(d),
            None => ctx.result_null(),
        },
        _ => ctx.result_null(),
    }
}

pub fn register(db: &mut Database, ctx: Rc<ZwordContext>) -> Result<()> {
    let names_def = cached_table::<NameRow>("names")
        .no_shared_cache()
        .estimate_rows({
            let c = Rc::clone(&ctx);
            move || c.ensure_fn_index().map_or(1000, |i| i.name_count())
        })
        .cache_builder({
            let c = Rc::clone(&ctx);
            move |cache| {
                let Ok(idx) = c.ensure_fn_index() else {
                    set_vtab_error("failed to build FunctionIndex");
                    return;
                };
                for ord in 0..idx.name_count() {
                    if (ord & 511) == 0 && vtab_interrupted() {
                        break;
                    }
                    let n = idx.name(ord);
                    cache.push(NameRow {
                        addr: n.address as i64,
                        name: n.name.to_owned(),
                        kind: format!("{:?}", n.kind).to_lowercase(),
                        is_public: 1,
                        detail: n.detail.map(str::to_owned),
                    });
                }
                if let Some(annots) = c.load_annotations() {
                    for (k, entry) in annots.kind(annotations::FUNCTION_NAME) {
                        if let (Some(addr), Some(name)) =
                            (annotations::parse_address_key(k), entry.value.as_str())
                        {
                            cache.push(NameRow {
                                addr: addr as i64,
                                name: name.to_owned(),
                                kind: "user_function".to_owned(),
                                is_public: 1,
                                detail: Some("annotation".to_owned()),
                            });
                        }
                    }
                    for (k, entry) in annots.kind(annotations::GLOBAL_NAME) {
                        if let (Some(addr), Some(name)) =
                            (annotations::parse_address_key(k), entry.value.as_str())
                        {
                            cache.push(NameRow {
                                addr: addr as i64,
                                name: name.to_owned(),
                                kind: "user_global".to_owned(),
                                is_public: 1,
                                detail: Some("annotation".to_owned()),
                            });
                        }
                    }
                }
            }
        })
        .column_i64("addr", |r| r.addr)
        .column_text("name", |r| r.name.clone())
        .column_text("kind", |r| r.kind.clone())
        .column_int("is_public", |r| r.is_public)
        .column_text_nullable("detail", |r| r.detail.clone())
        .filter_eq_text(
            "name",
            {
                let c = Rc::clone(&ctx);
                move |wanted| {
                    let mut rows = Vec::new();
                    if let Ok(idx) = c.ensure_fn_index() {
                        for ord in idx.names_exact(wanted) {
                            let n = idx.name(ord);
                            rows.push(NameRow {
                                addr: n.address as i64,
                                name: n.name.to_owned(),
                                kind: format!("{:?}", n.kind).to_lowercase(),
                                is_public: 1,
                                detail: n.detail.map(str::to_owned),
                            });
                        }
                    }
                    if let Some(annots) = c.load_annotations()
                        && let Some((addr, is_fn)) = annots.named(wanted)
                    {
                        rows.push(NameRow {
                            addr: addr as i64,
                            name: wanted.to_owned(),
                            kind: if is_fn {
                                "user_function".to_owned()
                            } else {
                                "user_global".to_owned()
                            },
                            is_public: 1,
                            detail: Some("annotation".to_owned()),
                        });
                    }
                    Box::new(VecRowIter::new(rows, |_, i| i as i64 + 1, emit_name_col))
                        as Box<dyn RowIterator>
                }
            },
            3.0,
            1.0,
        )
        .index_on("addr", |r| r.addr)
        .build()?;
    db.register_and_create_cached_table(&names_def)?;

    let syms_def = cached_table::<RawSymbolRow>("symbols")
        .no_shared_cache()
        .cache_builder({
            let c = Rc::clone(&ctx);
            move |cache| {
                let query = SymbolQuery::default();
                let mut offset = 0usize;
                loop {
                    let Ok(SymbolOutcome::Page(page)) = symbols::page(
                        &c.store_root,
                        &c.binary_id,
                        &query,
                        offset,
                        symbols::MAX_SYMBOL_PAGE,
                    ) else {
                        break;
                    };
                    let next_offset = page.next_offset;
                    for s in page.symbols {
                        cache.push(RawSymbolRow {
                            table_name: s.table.to_owned(),
                            sym_idx: s.index as i32,
                            addr: s.address.unwrap_or(0) as i64,
                            size: s.size.unwrap_or(0) as i64,
                            name: s.name,
                            demangled: s.demangled.unwrap_or_default(),
                            kind: s.kind.to_owned(),
                            binding: s.binding.to_owned(),
                            role: format!("{:?}", s.role).to_lowercase(),
                            section: s.section.unwrap_or_default(),
                            library: s.library.unwrap_or_default(),
                        });
                    }
                    match next_offset {
                        Some(next) if next < 200_000 => offset = next,
                        _ => break,
                    }
                }
            }
        })
        .column_text("table_name", |r| r.table_name.clone())
        .column_int("sym_idx", |r| r.sym_idx)
        .column_i64("addr", |r| r.addr)
        .column_i64("size", |r| r.size)
        .column_text("name", |r| r.name.clone())
        .column_text("demangled", |r| r.demangled.clone())
        .column_text("kind", |r| r.kind.clone())
        .column_text("binding", |r| r.binding.clone())
        .column_text("role", |r| r.role.clone())
        .column_text("section", |r| r.section.clone())
        .column_text("library", |r| r.library.clone())
        .index_on("addr", |r| r.addr)
        .build()?;
    db.register_and_create_cached_table(&syms_def)?;

    let entries_def = cached_table::<EntryRow>("entries")
        .no_shared_cache()
        .cache_builder({
            let c = Rc::clone(&ctx);
            move |cache| {
                let mut ord = 0i64;
                if let Some(entry) = c.image.info.entry {
                    let name = c
                        .name_at(entry)
                        .unwrap_or_else(|| format!("entry_{entry:x}"));
                    cache.push(EntryRow {
                        ordinal: ord,
                        addr: entry as i64,
                        name,
                    });
                    ord += 1;
                }
                if let Ok(idx) = c.ensure_fn_index() {
                    let annots = c.load_annotations();
                    for i in 0..idx.len() {
                        let f = idx.function(i);
                        if f.has_evidence(evidence::EXPORT) && Some(f.address) != c.image.info.entry
                        {
                            cache.push(EntryRow {
                                ordinal: ord,
                                addr: f.address as i64,
                                name: c.display_func_name(&idx, annots.as_deref(), f.address),
                            });
                            ord += 1;
                        }
                    }
                }
            }
        })
        .rowid(|r| r.addr)
        .column_i64("ordinal", |r| r.ordinal)
        .column_i64("addr", |r| r.addr)
        .column_text("name", |r| r.name.clone())
        .index_on("addr", |r| r.addr)
        .build()?;
    db.register_and_create_cached_table(&entries_def)?;

    let exports_def = cached_table::<ExportRow>("exports")
        .no_shared_cache()
        .cache_builder({
            let c = Rc::clone(&ctx);
            move |cache| {
                if c.image.info.format == "pe" {
                    let mut offset = 0usize;
                    loop {
                        let Ok(page) =
                            pe_metadata::read_exports(&c.snapshot, offset, pe_metadata::MAX_PAGE)
                        else {
                            break;
                        };
                        for e in &page.records {
                            cache.push(ExportRow {
                                ordinal: i64::from(e.ordinal),
                                addr: e.target_address.unwrap_or(0) as i64,
                                name: e.name.as_ref().map(|s| s.text.clone()).unwrap_or_default(),
                                forwarder: e
                                    .forwarder
                                    .as_ref()
                                    .map(|s| s.text.clone())
                                    .unwrap_or_default(),
                            });
                        }
                        match page.next_offset {
                            Some(next) if next < 100_000 => offset = next,
                            _ => break,
                        }
                    }
                } else {
                    let query = SymbolQuery {
                        view: symbols::SymbolView::Exports,
                        ..Default::default()
                    };
                    let mut offset = 0usize;
                    loop {
                        let Ok(SymbolOutcome::Page(page)) = symbols::page(
                            &c.store_root,
                            &c.binary_id,
                            &query,
                            offset,
                            symbols::MAX_SYMBOL_PAGE,
                        ) else {
                            break;
                        };
                        let next_offset = page.next_offset;
                        for s in page.symbols {
                            cache.push(ExportRow {
                                ordinal: i64::from(s.index),
                                addr: s.address.unwrap_or(0) as i64,
                                name: s.name,
                                forwarder: String::new(),
                            });
                        }
                        match next_offset {
                            Some(next) if next < 100_000 => offset = next,
                            _ => break,
                        }
                    }
                }
            }
        })
        .column_i64("ordinal", |r| r.ordinal)
        .column_i64("addr", |r| r.addr)
        .column_text("name", |r| r.name.clone())
        .column_text("forwarder", |r| r.forwarder.clone())
        .index_on("addr", |r| r.addr)
        .build()?;
    db.register_and_create_cached_table(&exports_def)?;

    let imports_def = cached_table::<ImportRow>("imports")
        .no_shared_cache()
        .cache_builder({
            let c = Rc::clone(&ctx);
            move |cache| {
                let Ok(idx) = c.ensure_fn_index() else {
                    set_vtab_error("failed to build FunctionIndex");
                    return;
                };
                let mut delay_names: std::collections::HashSet<(String, String)> =
                    std::collections::HashSet::new();
                if c.image.info.format == "pe" {
                    let mut doff = 0usize;
                    while let Ok(dpage) =
                        pe_metadata::delay_imports(&c.snapshot, doff, pe_metadata::MAX_PAGE)
                    {
                        for rec in &dpage.records {
                            if let Some(nm) = &rec.name {
                                delay_names.insert((
                                    rec.library.text.to_ascii_lowercase(),
                                    nm.text.clone(),
                                ));
                            }
                        }
                        match dpage.next_offset {
                            Some(next) if next < 100_000 => doff = next,
                            _ => break,
                        }
                    }
                }
                let mut modules: BTreeMap<String, i32> = BTreeMap::new();
                for ord in 0..idx.name_count() {
                    let n = idx.name(ord);
                    if n.kind == NameKind::Import {
                        let module = n.detail.unwrap_or("").to_owned();
                        let next_id = modules.len() as i32;
                        let module_idx = *modules.entry(module.clone()).or_insert(next_id);
                        let is_delay = i32::from(
                            delay_names.contains(&(module.to_ascii_lowercase(), n.name.to_owned())),
                        );
                        cache.push(ImportRow {
                            addr: n.address as i64,
                            name: n.name.to_owned(),
                            ordinal: 0,
                            module,
                            module_idx,
                            is_delay,
                        });
                    }
                }
            }
        })
        .rowid(|r| r.addr)
        .column_i64("addr", |r| r.addr)
        .column_text("name", |r| r.name.clone())
        .column_i64("ordinal", |r| r.ordinal)
        .column_text("module", |r| r.module.clone())
        .column_int("module_idx", |r| r.module_idx)
        .column_int("is_delay", |r| r.is_delay)
        .index_on("addr", |r| r.addr)
        .build()?;
    db.register_and_create_cached_table(&imports_def)?;

    let res_def = cached_table::<PeResourceRow>("pe_resources")
        .no_shared_cache()
        .cache_builder({
            let c = Rc::clone(&ctx);
            move |cache| {
                if c.image.info.format != "pe" {
                    return;
                }
                let Ok(reader) = ResourceReader::open(&c.snapshot, ResLimits::default()) else {
                    return;
                };
                for e in &reader.tree.entries {
                    cache.push(PeResourceRow {
                        res_type: fmt_res_key(&e.type_key),
                        res_id: fmt_res_key(&e.name),
                        lang: fmt_res_key(&e.language),
                        rva: i64::from(e.data_rva),
                        size: i64::from(e.size),
                        code_page: e.codepage as i32,
                    });
                }
            }
        })
        .column_text("res_type", |r| r.res_type.clone())
        .column_text("res_id", |r| r.res_id.clone())
        .column_text("lang", |r| r.lang.clone())
        .column_i64("rva", |r| r.rva)
        .column_i64("size", |r| r.size)
        .column_int("code_page", |r| r.code_page)
        .build()?;
    db.register_and_create_cached_table(&res_def)?;

    let comments_def = cached_table::<CommentRow>("comments")
        .no_shared_cache()
        .cache_builder({
            let c = Rc::clone(&ctx);
            move |cache| {
                let Some(annots) = c.load_annotations() else {
                    return;
                };
                for kind in [annotations::ADDRESS_COMMENT, annotations::FUNCTION_COMMENT] {
                    for (k, entry) in annots.kind(kind) {
                        if let (Some(addr), Some(text)) =
                            (annotations::parse_address_key(k), entry.value.as_str())
                        {
                            cache.push(CommentRow {
                                addr: addr as i64,
                                comment: text.to_owned(),
                                kind: kind.to_owned(),
                            });
                        }
                    }
                }
            }
        })
        .rowid(|r| r.addr)
        .row_lookup({
            let c = Rc::clone(&ctx);
            move |rowid| {
                let addr = rowid as u64;
                let annots = c.load_annotations()?;
                for kind in [annotations::ADDRESS_COMMENT, annotations::FUNCTION_COMMENT] {
                    if let Some(text) = annots.comment(kind, addr) {
                        return Some(CommentRow {
                            addr: rowid,
                            comment: text.to_owned(),
                            kind: kind.to_owned(),
                        });
                    }
                }
                None
            }
        })
        .column_i64("addr", |r| r.addr)
        .column_text_rw("comment", |r| r.comment.clone(), {
            let c = Rc::clone(&ctx);
            move |row, new_text| {
                let edit = Edit::set(
                    &row.kind,
                    annotations::address_key(row.addr as u64),
                    serde_json::json!(new_text),
                );
                match c.apply_annotation(&[edit]) {
                    Ok(()) => {
                        row.comment = new_text.to_owned();
                        true
                    }
                    Err(e) => {
                        set_vtab_error(e.to_string());
                        false
                    }
                }
            }
        })
        .column_text("kind", |r| r.kind.clone())
        .insertable({
            let c = Rc::clone(&ctx);
            move |vals| {
                let addr = vals[0].as_i64() as u64;
                let comment = vals[1].as_text();
                let kind = if vals.len() > 2 && !vals[2].is_null() && !vals[2].as_text().is_empty()
                {
                    vals[2].as_text()
                } else {
                    annotations::ADDRESS_COMMENT.to_owned()
                };
                if kind != annotations::ADDRESS_COMMENT && kind != annotations::FUNCTION_COMMENT {
                    set_vtab_error(format!(
                        "comments.kind must be '{}' or '{}', not '{kind}'",
                        annotations::ADDRESS_COMMENT,
                        annotations::FUNCTION_COMMENT
                    ));
                    return false;
                }
                let edit = Edit::set(
                    &kind,
                    annotations::address_key(addr),
                    serde_json::json!(comment),
                );
                match c.apply_annotation(&[edit]) {
                    Ok(()) => true,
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
                let edit = Edit::remove(&row.kind, annotations::address_key(row.addr as u64));
                match c.apply_annotation(&[edit]) {
                    Ok(()) => true,
                    Err(e) => {
                        set_vtab_error(e.to_string());
                        false
                    }
                }
            }
        })
        .index_on("addr", |r| r.addr)
        .build()?;
    db.register_and_create_cached_table(&comments_def)?;

    let bm_def = cached_table::<BookmarkRow>("bookmarks")
        .no_shared_cache()
        .cache_builder({
            let c = Rc::clone(&ctx);
            move |cache| {
                let Some(annots) = c.load_annotations() else {
                    return;
                };
                for (k, entry) in annots.kind(annotations::NOTE) {
                    if let Some(rest) = k.strip_prefix("bookmark_")
                        && let Some(addr) = annotations::parse_address_key(rest)
                        && let Some(desc) = entry.value.as_str()
                    {
                        cache.push(BookmarkRow {
                            addr: addr as i64,
                            description: desc.to_owned(),
                        });
                    }
                }
            }
        })
        .rowid(|r| r.addr)
        .row_lookup({
            let c = Rc::clone(&ctx);
            move |rowid| {
                let annots = c.load_annotations()?;
                let key = format!("bookmark_{}", annotations::address_key(rowid as u64));
                let desc = annots.get(annotations::NOTE, &key)?.value.as_str()?;
                Some(BookmarkRow {
                    addr: rowid,
                    description: desc.to_owned(),
                })
            }
        })
        .column_i64("addr", |r| r.addr)
        .column_text_rw("description", |r| r.description.clone(), {
            let c = Rc::clone(&ctx);
            move |row, new_desc| {
                let key = format!("bookmark_{}", annotations::address_key(row.addr as u64));
                let edit = Edit::set(annotations::NOTE, key, serde_json::json!(new_desc));
                match c.apply_annotation(&[edit]) {
                    Ok(()) => {
                        row.description = new_desc.to_owned();
                        true
                    }
                    Err(e) => {
                        set_vtab_error(e.to_string());
                        false
                    }
                }
            }
        })
        .insertable({
            let c = Rc::clone(&ctx);
            move |vals| {
                let addr = vals[0].as_i64() as u64;
                let desc = vals[1].as_text();
                let key = format!("bookmark_{}", annotations::address_key(addr));
                let edit = Edit::set(annotations::NOTE, key, serde_json::json!(desc));
                match c.apply_annotation(&[edit]) {
                    Ok(()) => true,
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
                let key = format!("bookmark_{}", annotations::address_key(row.addr as u64));
                let edit = Edit::remove(annotations::NOTE, key);
                match c.apply_annotation(&[edit]) {
                    Ok(()) => true,
                    Err(e) => {
                        set_vtab_error(e.to_string());
                        false
                    }
                }
            }
        })
        .index_on("addr", |r| r.addr)
        .build()?;
    db.register_and_create_cached_table(&bm_def)?;

    let sigs_def = cached_table::<SignatureRow>("signatures")
        .no_shared_cache()
        .cache_builder({
            let c = Rc::clone(&ctx);
            move |cache| {
                let listing = libsig::Listing::default();
                let Ok(val) = c.with_session(|s| libsig::matches(s, &listing, false)) else {
                    return;
                };
                if let Some(arr) = val.get("matches").and_then(|x| x.as_array()) {
                    for m in arr {
                        let addr = m
                            .get("address")
                            .and_then(|x| x.as_str())
                            .and_then(|s| u64::from_str_radix(s.trim_start_matches("0x"), 16).ok())
                            .unwrap_or(0) as i64;
                        cache.push(SignatureRow {
                            addr,
                            name: m
                                .get("name")
                                .and_then(|x| x.as_str())
                                .unwrap_or("")
                                .to_owned(),
                            library: m
                                .get("library")
                                .or_else(|| m.get("set"))
                                .and_then(|x| x.as_str())
                                .unwrap_or("")
                                .to_owned(),
                            confidence: m
                                .get("confidence")
                                .and_then(|x| x.as_str())
                                .unwrap_or("")
                                .to_owned(),
                            raw_json: m.to_string(),
                        });
                    }
                }
            }
        })
        .column_i64("addr", |r| r.addr)
        .column_text("name", |r| r.name.clone())
        .column_text("library", |r| r.library.clone())
        .column_text("confidence", |r| r.confidence.clone())
        .column_text("raw_json", |r| r.raw_json.clone())
        .index_on("addr", |r| r.addr)
        .build()?;
    db.register_and_create_cached_table(&sigs_def)?;

    Ok(())
}
