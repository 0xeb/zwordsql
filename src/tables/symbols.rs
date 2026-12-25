// Copyright (c) 2024-2026 Elias Bachaalany
// SPDX-License-Identifier: LicenseRef-Human-Origin-Source-1.0
//
// This file is licensed under the Human-Origin Source License v1.0.
// See LICENSE.

use std::collections::BTreeMap;
use std::rc::Rc;

use anyhow::Result;
use libxsql::{
    ColumnType, Database, FunctionContext, RowIterator, cached_table, set_vtab_error,
    vtab_interrupted,
};
use zword::annotations::{self, AnnotationSet, Edit};
use zword::function_index::{FunctionIndex, Name, NameKind, evidence};
use zword::libsig;
use zword::pe_metadata;
use zword::pe_resources::{self, Limits as ResLimits, ResKey, ResourceReader};
use zword::symbols::{self, SymbolOutcome, SymbolQuery};
use zword::types::store as type_store;

use crate::context::{ZwordContext, zword_refusal};
use crate::tables::VecRowIter;

#[derive(Clone)]
struct NameRow {
    addr: i64,
    name: String,
    kind: String,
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
    ordinal: Option<i64>,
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
    status: String,
    name: String,
    library: String,
    confidence: String,
    raw_json: String,
}

fn fmt_res_key(k: &ResKey) -> String {
    match k {
        ResKey::Id(id) => id.to_string(),
        ResKey::Name(s) => s.clone(),
    }
}

fn fmt_res_type(k: &ResKey) -> String {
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
        3 => match &r.detail {
            Some(d) => ctx.result_text(d),
            None => ctx.result_null(),
        },
        _ => ctx.result_null(),
    }
}

fn index_name_at(idx: &FunctionIndex, addr: u64) -> Option<Name<'_>> {
    if let Some(f) = idx.at_entry(addr)
        && let Some(n) = idx.function_name(&f)
    {
        return Some(n);
    }
    (0..idx.name_count())
        .map(|ord| idx.name(ord))
        .find(|n| n.address == addr)
}

fn user_name_at(annots: &AnnotationSet, addr: u64) -> Option<(&str, &'static str)> {
    annots
        .function_name(addr)
        .map(|n| (n, "user_function"))
        .or_else(|| annots.global_name(addr).map(|n| (n, "user_global")))
        .or_else(|| crate::context::typed_name(annots, addr))
}

fn name_row(
    addr: u64,
    own: Option<Name<'_>>,
    user: Option<(&str, &'static str)>,
    is_function: bool,
) -> Option<NameRow> {
    match (user, own) {
        (Some((name, kind)), own) => Some(NameRow {
            addr: addr as i64,
            name: name.to_owned(),
            kind: kind.to_owned(),
            detail: own.map(|n| n.name.to_owned()),
        }),
        (None, Some(n)) => Some(NameRow {
            addr: addr as i64,
            name: n.name.to_owned(),
            kind: format!("{:?}", n.kind).to_lowercase(),
            detail: n.detail.map(str::to_owned),
        }),
        (None, None) if is_function => Some(NameRow {
            addr: addr as i64,
            name: format!("sub_{addr:x}"),
            kind: "function".to_owned(),
            detail: None,
        }),
        (None, None) => None,
    }
}

fn name_row_at(ctx: &ZwordContext, addr: u64) -> Option<NameRow> {
    let idx = ctx.ensure_fn_index().ok()?;
    let annots = ctx.load_annotations();
    let user = annots.as_deref().and_then(|a| user_name_at(a, addr));
    let is_function = idx.at_entry(addr).is_some();
    name_row(addr, index_name_at(&idx, addr), user, is_function)
}

fn set_user_name(ctx: &ZwordContext, addr: u64, name: &str) -> bool {
    if let Err(msg) = annotations::validate_name(name) {
        set_vtab_error(format!("names: {msg}"));
        return false;
    }
    if let Err(e) = ctx.require_in_binary(addr) {
        set_vtab_error(format!("names: {e}"));
        return false;
    }
    let is_function = ctx
        .ensure_fn_index()
        .is_ok_and(|idx| idx.at_entry(addr).is_some());
    let (kind, other) = if is_function {
        (annotations::FUNCTION_NAME, annotations::GLOBAL_NAME)
    } else {
        (annotations::GLOBAL_NAME, annotations::FUNCTION_NAME)
    };
    let key = annotations::address_key(addr);
    let mut edits = vec![Edit::set(kind, key.clone(), serde_json::json!(name))];
    let has_other = ctx.load_annotations().is_some_and(|a| {
        if is_function {
            a.global_name(addr).is_some()
        } else {
            a.function_name(addr).is_some()
        }
    });
    if has_other {
        edits.push(Edit::remove(other, key));
    }
    match ctx.apply_annotation(&edits) {
        Ok(()) => true,
        Err(e) => {
            set_vtab_error(format!("names: {e}"));
            false
        }
    }
}

const FUNCTION_COMMENT_ROWID_BIT: i64 = 1 << 62;

fn comment_rowid(addr: i64, kind: &str) -> i64 {
    if kind == annotations::FUNCTION_COMMENT {
        addr ^ FUNCTION_COMMENT_ROWID_BIT
    } else {
        addr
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
                let mut own: BTreeMap<u64, usize> = BTreeMap::new();
                for ord in 0..idx.name_count() {
                    if (ord & 511) == 0 && vtab_interrupted() {
                        return;
                    }
                    own.entry(idx.name(ord).address).or_insert(ord);
                }
                for (addr, ord) in &mut own {
                    if let Some(f) = idx.at_entry(*addr)
                        && let Some(n) = idx.function_name(&f)
                    {
                        *ord = n.ordinal;
                    }
                }
                let annots = c.load_annotations();
                let mut user: BTreeMap<u64, (&str, &'static str)> = BTreeMap::new();
                if let Some(a) = annots.as_deref() {
                    for kind in [
                        annotations::GLOBAL_NAME,
                        annotations::FUNCTION_NAME,
                        type_store::SIGNATURE,
                        type_store::GLOBAL,
                    ] {
                        for (k, _) in a.kind(kind) {
                            if let Some(addr) = annotations::parse_address_key(k)
                                && let Some(found) = user_name_at(a, addr)
                            {
                                user.insert(addr, found);
                            }
                        }
                    }
                }
                let functions: std::collections::BTreeSet<u64> =
                    (0..idx.len()).map(|o| idx.function(o).address).collect();
                let addrs: std::collections::BTreeSet<u64> = own
                    .keys()
                    .chain(user.keys())
                    .chain(functions.iter())
                    .copied()
                    .collect();
                cache.reserve(addrs.len());
                for addr in addrs {
                    let index_name = own.get(&addr).map(|&ord| idx.name(ord));
                    let is_function = functions.contains(&addr);
                    if let Some(row) =
                        name_row(addr, index_name, user.get(&addr).copied(), is_function)
                    {
                        cache.push(row);
                    }
                }
            }
        })
        .rowid(|r| r.addr)
        .row_lookup({
            let c = Rc::clone(&ctx);
            move |rowid| name_row_at(&c, rowid as u64)
        })
        .column_i64("addr", |r| r.addr)
        .column_text_rw("name", |r| r.name.clone(), {
            let c = Rc::clone(&ctx);
            move |row, new_name| {
                if set_user_name(&c, row.addr as u64, new_name) {
                    row.name = new_name.to_owned();
                    true
                } else {
                    false
                }
            }
        })
        .column_text("kind", |r| r.kind.clone())
        .column_text_nullable("detail", |r| r.detail.clone())
        .filter_eq_text(
            "name",
            {
                let c = Rc::clone(&ctx);
                move |wanted| {
                    let mut rows: Vec<NameRow> = Vec::new();
                    let mut seen = std::collections::BTreeSet::new();
                    let mut push = |addr: u64| {
                        if seen.insert(addr)
                            && let Some(row) = name_row_at(&c, addr)
                            && row.name == wanted
                        {
                            rows.push(row);
                        }
                    };
                    if let Some((addr, _)) = c.load_annotations().and_then(|a| a.named(wanted)) {
                        push(addr);
                    }
                    if let Some(addr) = wanted
                        .strip_prefix("sub_")
                        .and_then(|h| u64::from_str_radix(h, 16).ok())
                    {
                        push(addr);
                    }
                    if let Ok(idx) = c.ensure_fn_index() {
                        for ord in idx.names_exact(wanted) {
                            push(idx.name(ord).address);
                        }
                    }
                    Box::new(VecRowIter::new(rows, |r, _| r.addr, emit_name_col))
                        as Box<dyn RowIterator>
                }
            },
            3.0,
            1.0,
        )
        .insertable({
            let c = Rc::clone(&ctx);
            move |vals| {
                if vals.len() < 2 || vals[0].is_null() || vals[1].is_null() {
                    set_vtab_error("names: INSERT requires addr and name");
                    return false;
                }
                set_user_name(&c, vals[0].as_i64() as u64, &vals[1].as_text())
            }
        })
        .deletable({
            let c = Rc::clone(&ctx);
            move |row| {
                let addr = row.addr as u64;
                let key = annotations::address_key(addr);
                let mut edits = Vec::new();
                if let Some(a) = c.load_annotations() {
                    if a.function_name(addr).is_some() {
                        edits.push(Edit::remove(annotations::FUNCTION_NAME, key.clone()));
                    }
                    if a.global_name(addr).is_some() {
                        edits.push(Edit::remove(annotations::GLOBAL_NAME, key));
                    }
                }
                if edits.is_empty() {
                    let from = if row.kind == "signature" || row.kind == "typed_global" {
                        "a saved type (change it with apply_type)"
                    } else {
                        "the binary"
                    };
                    set_vtab_error(format!(
                        "names: {} at 0x{addr:x} comes from {from}; only names you gave can be removed",
                        row.name
                    ));
                    return false;
                }
                match c.apply_annotation(&edits) {
                    Ok(()) => true,
                    Err(e) => {
                        set_vtab_error(format!("names: {e}"));
                        false
                    }
                }
            }
        })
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
                        .ensure_fn_index()
                        .ok()
                        .filter(|idx| idx.at_entry(entry).is_some())
                        .map(|idx| {
                            c.display_func_name(&idx, c.load_annotations().as_deref(), entry)
                        })
                        .or_else(|| c.name_at(entry))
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
                            ordinal: n
                                .name
                                .strip_prefix("ordinal#")
                                .and_then(|o| o.parse::<i64>().ok()),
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
        .column("ordinal", ColumnType::Integer, |ctx, r| match r.ordinal {
            Some(o) => ctx.result_i64(o),
            None => ctx.result_null(),
        })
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
                        res_type: fmt_res_type(&e.type_key),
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
        .rowid(|r| comment_rowid(r.addr, &r.kind))
        .row_lookup({
            let c = Rc::clone(&ctx);
            move |rowid| {
                let annots = c.load_annotations()?;
                [
                    (annotations::ADDRESS_COMMENT, rowid),
                    (
                        annotations::FUNCTION_COMMENT,
                        rowid ^ FUNCTION_COMMENT_ROWID_BIT,
                    ),
                ]
                .into_iter()
                .find_map(|(kind, addr)| {
                    annots.comment(kind, addr as u64).map(|text| CommentRow {
                        addr,
                        comment: text.to_owned(),
                        kind: kind.to_owned(),
                    })
                })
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
                if let Err(e) = c.require_in_binary(addr) {
                    set_vtab_error(format!("comments: {e}"));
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
                if let Err(e) = c.require_in_binary(addr) {
                    set_vtab_error(format!("bookmarks: {e}"));
                    return false;
                }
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
                let mut listing = libsig::Listing {
                    limit: libsig::MAX_LIMIT,
                    ..Default::default()
                };
                loop {
                    let val = match c.with_session(|s| libsig::matches(s, &listing, false)) {
                        Ok(val) => val,
                        Err(e) => return set_vtab_error(e.to_string()),
                    };
                    if val.get("status").and_then(|s| s.as_str()) == Some("not_applied") {
                        return;
                    }
                    if let Some(message) = zword_refusal(&val) {
                        return set_vtab_error(message);
                    }
                    for m in val
                        .get("rows")
                        .and_then(|x| x.as_array())
                        .into_iter()
                        .flatten()
                    {
                        let text = |key: &str| {
                            m.get(key).and_then(|x| x.as_str()).unwrap_or("").to_owned()
                        };
                        cache.push(SignatureRow {
                            addr: m
                                .get("address")
                                .and_then(|x| x.as_str())
                                .and_then(|s| {
                                    u64::from_str_radix(s.trim_start_matches("0x"), 16).ok()
                                })
                                .unwrap_or(0) as i64,
                            status: text("status"),
                            name: text("name"),
                            library: text("set"),
                            confidence: text("confidence"),
                            raw_json: m.to_string(),
                        });
                    }
                    match val.get("next_offset").and_then(|x| x.as_u64()) {
                        Some(next) if next as usize > listing.offset => {
                            listing.offset = next as usize
                        }
                        _ => return,
                    }
                }
            }
        })
        .column_i64("addr", |r| r.addr)
        .column_text("status", |r| r.status.clone())
        .column_text("name", |r| r.name.clone())
        .column_text("library", |r| r.library.clone())
        .column_text("confidence", |r| r.confidence.clone())
        .column_text("raw_json", |r| r.raw_json.clone())
        .index_on("addr", |r| r.addr)
        .build()?;
    db.register_and_create_cached_table(&sigs_def)?;

    Ok(())
}
