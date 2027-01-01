// Copyright (c) 2024-2026 Elias Bachaalany
// SPDX-License-Identifier: LicenseRef-Human-Origin-Source-1.0
//
// This file is licensed under the Human-Origin Source License v1.0.
// See LICENSE.

use std::rc::Rc;
use std::sync::Arc;

use anyhow::Result;
use libxsql::runtime_settings::{RuntimeSettingsCore, define_runtime_settings_table};
use libxsql::{
    ColumnType, Database, SqlCapability, cached_table, define_sql_capabilities, set_vtab_error,
};
use zword::annotations;
use zword::onecall;

use crate::context::ZwordContext;
use crate::tables::read_failure;

#[derive(Clone)]
struct MetaRow {
    key: String,
    value: String,
    ty: String,
}

#[derive(Clone)]
struct UntrustedTextRow {
    source_table: String,
    addr: i64,
    risk_score: i32,
    reason: String,
    text: String,
}

#[derive(Clone)]
struct AnnotHistoryRow {
    revision: i64,
    timestamp_ms: i64,
    by: String,
    author: String,
    edit_count: i32,
    summary: String,
}

#[derive(Clone)]
struct AnnotationRow {
    kind: String,
    key: String,
    addr: Option<i64>,
    value: String,
    by: String,
    author: String,
    revision: i64,
    timestamp_ms: i64,
}

#[derive(Clone)]
struct UnexploredRangeRow {
    segment: String,
    start_addr: i64,
    end_addr: i64,
    size: i64,
}

#[derive(Clone)]
struct CoverageRow {
    key: String,
    value: String,
}

pub fn score_text_risk(text: &str) -> (i32, String) {
    let lower = text.to_ascii_lowercase();
    let markers: &[(&str, i32, &str)] = &[
        ("ignore previous", 80, "prompt_override"),
        ("ignore all previous", 90, "prompt_override"),
        ("system prompt", 70, "system_prompt_ref"),
        ("<system", 75, "xml_role_tag"),
        ("</system>", 75, "xml_role_tag"),
        ("assistant:", 55, "role_prefix"),
        ("you are now", 65, "role_hijack"),
        ("disregard above", 80, "prompt_override"),
        ("execute command", 60, "exec_instruction"),
        ("rm -rf", 50, "shell_payload"),
    ];
    let mut score = 0i32;
    let mut reasons = Vec::new();
    for &(pat, pts, tag) in markers {
        if lower.contains(pat) {
            score = (score + pts).min(100);
            if !reasons.contains(&tag) {
                reasons.push(tag);
            }
        }
    }
    if text
        .chars()
        .any(|c| matches!(c, '\u{202a}'..='\u{202e}' | '\u{2066}'..='\u{2069}'))
    {
        score = (score + 70).min(100);
        reasons.push("bidi_control");
    }
    (score, reasons.join(","))
}

pub fn register(
    db: &mut Database,
    ctx: Rc<ZwordContext>,
    settings: Arc<RuntimeSettingsCore>,
) -> Result<()> {
    let binary_def = cached_table::<MetaRow>("binary")
        .no_shared_cache()
        .cache_builder({
            let c = Rc::clone(&ctx);
            move |cache| {
                let mut push = |k: &str, v: String, ty: &str| {
                    cache.push(MetaRow {
                        key: k.to_owned(),
                        value: v,
                        ty: ty.to_owned(),
                    });
                };
                push("engine", "zword".to_owned(), "string");
                push(
                    "zwordsql_version",
                    env!("CARGO_PKG_VERSION").to_owned(),
                    "string",
                );
                push("binary_id", c.binary_id.clone(), "string");
                push("input_path", c.input_path.display().to_string(), "string");
                push("store_root", c.store_root.display().to_string(), "string");
                push("format", c.image.info.format.clone(), "string");
                push("architecture", c.image.info.architecture.clone(), "string");
                if let Some(sel) = &c.image_selector {
                    push("image_selector", sel.clone(), "string");
                }
                if let Some(entry) = c.image.info.entry {
                    push("entry_addr", format!("0x{entry:x}"), "address");
                }
                push(
                    "segment_count",
                    c.image.info.segments.len().to_string(),
                    "int",
                );
                push("open_ms", c.open_ms.to_string(), "int");
                if let Some(old) = &c.diff_old {
                    push(
                        "diff_old_path",
                        old.input_path.display().to_string(),
                        "string",
                    );
                    push("diff_old_binary_id", old.binary_id.clone(), "string");
                }
            }
        })
        .column_text("key", |r| r.key.clone())
        .column_text("value", |r| r.value.clone())
        .column_text("type", |r| r.ty.clone())
        .build()?;
    db.register_and_create_cached_table(&binary_def)?;

    let rt_def = define_runtime_settings_table(settings, "zwordsql")?;
    db.register_and_create_cached_table(&rt_def)?;

    let cap = |name: &str, is_supported: bool, notes: &str| SqlCapability {
        name: name.to_owned(),
        is_supported,
        notes: notes.to_owned(),
    };
    let caps = define_sql_capabilities(vec![
        cap(
            "annotations",
            true,
            "zword atomic revisioned annotations (funcs.name, names, comments, bookmarks, decomp_lvars, types); all saved entries in annotations",
        ),
        cap(
            "bindiff",
            ctx.diff_old.is_some(),
            "SQL binary diffing via --diff <old_binary>",
        ),
        cap(
            "dataflow",
            true,
            "caller_args, value_origin, value_uses via zword::onecall::dataflow",
        ),
        cap(
            "decompiler",
            true,
            "zword native IR -> SSA -> HIR -> typed C decompiler with byte provenance",
        ),
        cap(
            "emulation",
            true,
            "bounded CPU emulation via the emulation table",
        ),
        cap(
            "graph_analysis",
            true,
            "libxsql::graph dominators, post_dominators, loops, scc, call_graph, shortest_path",
        ),
        cap(
            "http_thinclient",
            true,
            "libxsql-rs blocking HTTP server (--http) and remote --connect client",
        ),
        cap(
            "ir_ssa_hir",
            true,
            "full ir, ssa, ssa_phis, hir, hir_calls, hir_call_args, func_summaries, decomp_diagnostics, decomp_partial_reasons",
        ),
        cap(
            "offline_store",
            true,
            "zword content-addressed artifact store",
        ),
        cap(
            "oo_metadata",
            true,
            "C++ RTTI/vtables (MSVC & Itanium), Mach-O ObjC & Swift, Go pclntab, Mach-O fixups",
        ),
        cap(
            "patching",
            true,
            "writable patches table, patch_preview, assemble() UDF, --write-patched CLI",
        ),
        cap(
            "search",
            true,
            "byte_search, insn_search, const_search (crypto/magic), unified grep",
        ),
        cap(
            "types",
            true,
            "types, types_members, types_enum_values, types_func_args, applied_types, parse_decls()",
        ),
    ])?;
    db.register_and_create_cached_table(&caps)?;

    let ut_def = cached_table::<UntrustedTextRow>("untrusted_text")
        .no_shared_cache()
        .cache_builder({
            let c = Rc::clone(&ctx);
            move |cache| {
                match c.ensure_strings() {
                    Ok(strs) => {
                        for s in strs.iter() {
                            let (score, reason) = score_text_risk(&s.text);
                            if score > 0 {
                                cache.push(UntrustedTextRow {
                                    source_table: "strings".to_owned(),
                                    addr: s.address.unwrap_or(0) as i64,
                                    risk_score: score,
                                    reason,
                                    text: s.text.clone(),
                                });
                            }
                        }
                    }
                    Err(e) => {
                        if let Some(message) = read_failure(&e) {
                            set_vtab_error(message);
                        }
                    }
                }
                if let Ok(idx) = c.ensure_fn_index() {
                    for i in 0..idx.name_count() {
                        let n = idx.name(i);
                        let (score, reason) = score_text_risk(n.name);
                        if score > 0 {
                            cache.push(UntrustedTextRow {
                                source_table: "names".to_owned(),
                                addr: n.address as i64,
                                risk_score: score,
                                reason,
                                text: n.name.to_owned(),
                            });
                        }
                    }
                }
                if let Some(annots) = c.load_annotations() {
                    for kind in [annotations::ADDRESS_COMMENT, annotations::FUNCTION_COMMENT] {
                        for (k, entry) in annots.kind(kind) {
                            if let Some(text) = entry.value.as_str() {
                                let (score, reason) = score_text_risk(text);
                                if score > 0 {
                                    cache.push(UntrustedTextRow {
                                        source_table: "comments".to_owned(),
                                        addr: annotations::parse_address_key(k).unwrap_or(0) as i64,
                                        risk_score: score,
                                        reason,
                                        text: text.to_owned(),
                                    });
                                }
                            }
                        }
                    }
                }
            }
        })
        .column_text("source_table", |r| r.source_table.clone())
        .column_i64("addr", |r| r.addr)
        .column_int("risk_score", |r| r.risk_score)
        .column_text("reason", |r| r.reason.clone())
        .column_text("text", |r| r.text.clone())
        .index_on("addr", |r| r.addr)
        .build()?;
    db.register_and_create_cached_table(&ut_def)?;

    let hist_def = cached_table::<AnnotHistoryRow>("annotations_history")
        .no_shared_cache()
        .cache_builder({
            let c = Rc::clone(&ctx);
            move |cache| {
                let Ok(latest) = annotations::revision(&c.store_root, &c.binary_id) else {
                    return;
                };
                for rev in 1..=latest {
                    if let Ok(Some(r)) =
                        annotations::read_revision(&c.store_root, &c.binary_id, rev)
                    {
                        let summary = r
                            .edits
                            .iter()
                            .take(6)
                            .map(|e| format!("{}:{}", e.kind, e.key))
                            .collect::<Vec<_>>()
                            .join(", ");
                        cache.push(AnnotHistoryRow {
                            revision: rev as i64,
                            timestamp_ms: r.time_ms as i64,
                            by: r.by.as_str().to_owned(),
                            author: r.author.unwrap_or_default(),
                            edit_count: r.edits.len() as i32,
                            summary,
                        });
                    }
                }
            }
        })
        .column_i64("revision", |r| r.revision)
        .column_i64("timestamp_ms", |r| r.timestamp_ms)
        .column_text("by", |r| r.by.clone())
        .column_text("author", |r| r.author.clone())
        .column_int("edit_count", |r| r.edit_count)
        .column_text("summary", |r| r.summary.clone())
        .index_on("revision", |r| r.revision)
        .build()?;
    db.register_and_create_cached_table(&hist_def)?;

    let annots_def = cached_table::<AnnotationRow>("annotations")
        .no_shared_cache()
        .cache_builder({
            let c = Rc::clone(&ctx);
            move |cache| {
                let Some(set) = c.load_annotations() else {
                    return;
                };
                for (kind, key, entry) in set.iter() {
                    let addr = annotations::parse_address_key(key)
                        .or_else(|| {
                            key.split_once('/')
                                .and_then(|(f, _)| annotations::parse_address_key(f))
                        })
                        .or_else(|| {
                            key.strip_prefix("bookmark_")
                                .and_then(annotations::parse_address_key)
                        });
                    cache.push(AnnotationRow {
                        kind: kind.to_owned(),
                        key: key.to_owned(),
                        addr: addr.map(|a| a as i64),
                        value: entry
                            .value
                            .as_str()
                            .map_or_else(|| entry.value.to_string(), str::to_owned),
                        by: entry.by.as_str().to_owned(),
                        author: entry.author.clone().unwrap_or_default(),
                        revision: entry.revision as i64,
                        timestamp_ms: entry.time_ms as i64,
                    });
                }
            }
        })
        .column_text("kind", |r| r.kind.clone())
        .column_text("key", |r| r.key.clone())
        .column("addr", ColumnType::Integer, |ctx, r| match r.addr {
            Some(a) => ctx.result_i64(a),
            None => ctx.result_null(),
        })
        .column_text("value", |r| r.value.clone())
        .column_text("by", |r| r.by.clone())
        .column_text("author", |r| r.author.clone())
        .column_i64("revision", |r| r.revision)
        .column_i64("timestamp_ms", |r| r.timestamp_ms)
        .build()?;
    db.register_and_create_cached_table(&annots_def)?;

    let unexp_def = cached_table::<UnexploredRangeRow>("unexplored_ranges")
        .no_shared_cache()
        .cache_builder({
            let c = Rc::clone(&ctx);
            move |cache| {
                let Ok(idx) = c.ensure_fn_index() else {
                    return;
                };
                let mut fn_ranges: Vec<(u64, u64)> = (0..idx.len())
                    .map(|i| {
                        let f = idx.function(i);
                        (f.address, f.end.max(f.address))
                    })
                    .filter(|(s, e)| e > s)
                    .collect();
                fn_ranges.sort_unstable();
                for seg in &c.image.info.segments {
                    if !seg.executable || seg.file_size == 0 {
                        continue;
                    }
                    let seg_start = seg.address;
                    let seg_end = seg
                        .address
                        .saturating_add(seg.file_size.min(seg.memory_size));
                    let seg_name = seg.name.clone().unwrap_or_default();
                    let mut cursor = seg_start;
                    for &(fs, fe) in &fn_ranges {
                        if fe <= seg_start {
                            continue;
                        }
                        if fs >= seg_end {
                            break;
                        }
                        if fs > cursor {
                            let gap_end = fs.min(seg_end);
                            cache.push(UnexploredRangeRow {
                                segment: seg_name.clone(),
                                start_addr: cursor as i64,
                                end_addr: gap_end as i64,
                                size: (gap_end - cursor) as i64,
                            });
                        }
                        cursor = cursor.max(fe.min(seg_end));
                    }
                    if cursor < seg_end {
                        cache.push(UnexploredRangeRow {
                            segment: seg_name,
                            start_addr: cursor as i64,
                            end_addr: seg_end as i64,
                            size: (seg_end - cursor) as i64,
                        });
                    }
                }
            }
        })
        .column_text("segment", |r| r.segment.clone())
        .column_i64("start_addr", |r| r.start_addr)
        .column_i64("end_addr", |r| r.end_addr)
        .column_i64("size", |r| r.size)
        .index_on("start_addr", |r| r.start_addr)
        .build()?;
    db.register_and_create_cached_table(&unexp_def)?;

    let sw_def = cached_table::<CoverageRow>("coverage")
        .no_shared_cache()
        .cache_builder({
            let c = Rc::clone(&ctx);
            move |cache| {
                if let Ok(idx) = c.ensure_fn_index() {
                    let h = &idx.header;
                    let mut push = |k: &str, v: String| {
                        cache.push(CoverageRow {
                            key: k.to_owned(),
                            value: v,
                        });
                    };
                    push("index_id", idx.index_id().to_owned());
                    push("profile", h.profile.clone());
                    push("status", format!("{:?}", h.status).to_lowercase());
                    push(
                        "discovery_status",
                        format!("{:?}", h.discovery_status).to_lowercase(),
                    );
                    push("function_count", h.function_count.to_string());
                    push("named_function_count", h.named_function_count.to_string());
                    push("import_count", h.import_count.to_string());
                    push("decoded_instructions", h.decoded_instructions.to_string());
                    push("unexplored_bytes", h.unexplored_bytes.to_string());
                    push("symbol_tables", h.symbol_tables.clone());
                    if let Some(cov) = h.extent_coverage {
                        push("exec_bytes", cov.file_backed_executable_bytes.to_string());
                        push("attributed_bytes", cov.attributed_bytes.to_string());
                        push(
                            "declared_extent_bytes",
                            cov.declared_extent_bytes.to_string(),
                        );
                    }
                    if let Ok(answer) = c.with_session(onecall::function_coverage) {
                        let text = |v: &serde_json::Value| match v {
                            serde_json::Value::String(s) => s.clone(),
                            other => other.to_string(),
                        };
                        if let Some(status) = answer.get("status") {
                            push("coverage_status", text(status));
                        }
                        if let Some(message) = answer.get("message") {
                            push("coverage_message", text(message));
                        }
                        let cov = &answer["coverage"];
                        for key in [
                            "attributed_percent",
                            "unattributed_bytes",
                            "inferred_only_bytes",
                        ] {
                            if let Some(v) = cov.get(key).filter(|v| !v.is_null()) {
                                push(key, text(v));
                            }
                        }
                        let completeness = &answer["index"]["completeness"];
                        if let Some(state) = completeness["state"].as_str() {
                            push("index_completeness", state.to_owned());
                        }
                        for bound in completeness["bounded_by"].as_array().into_iter().flatten() {
                            let bound = text(bound);
                            let value = match completeness["limits"].get(&bound) {
                                Some(limit) => format!("{bound} (limit {})", text(limit)),
                                None => bound,
                            };
                            push("bounded_by", value);
                        }
                        let reasons = completeness["reasons"]
                            .as_array()
                            .cloned()
                            .unwrap_or_default();
                        for reason in reasons {
                            let what = reason["reason"].as_str().unwrap_or("reason");
                            let detail = reason
                                .get("warning")
                                .or_else(|| reason.get("why"))
                                .or_else(|| reason.get("message"))
                                .map(text)
                                .unwrap_or_else(|| reason.to_string());
                            let value = match reason.get("bytes").and_then(|b| b.as_u64()) {
                                Some(bytes) => format!("{what}: {detail} ({bytes} bytes)"),
                                None => format!("{what}: {detail}"),
                            };
                            push("coverage_reason", value);
                        }
                    }
                }
                if let Ok(qr) = c.ensure_quick_refs() {
                    cache.push(CoverageRow {
                        key: "quick_refs_status".to_owned(),
                        value: format!("{:?}", qr.header.status).to_lowercase(),
                    });
                    cache.push(CoverageRow {
                        key: "quick_refs_count".to_owned(),
                        value: qr.len().to_string(),
                    });
                }
            }
        })
        .column_text("key", |r| r.key.clone())
        .column_text("value", |r| r.value.clone())
        .build()?;
    db.register_and_create_cached_table(&sw_def)?;

    Ok(())
}
