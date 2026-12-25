// Copyright (c) 2024-2026 Elias Bachaalany
// SPDX-License-Identifier: LicenseRef-Human-Origin-Source-1.0
//
// This file is licensed under the Human-Origin Source License v1.0.
// See LICENSE.

use std::rc::Rc;

use anyhow::Result;
use libxsql::{ColumnType, Database, Generator, cached_table, generator_table, set_vtab_error};
use zword::image::{MAX_MAPPED_BYTE_READ, Segment};
use zword::strings::StringRow;

use crate::context::ZwordContext;
use crate::tables::{VecGen, read_failure};

#[derive(Clone)]
struct ByteRow {
    addr: i64,
    value: i32,
}

pub fn register(db: &mut Database, ctx: Rc<ZwordContext>) -> Result<()> {
    let seg_def = cached_table::<Segment>("segments")
        .no_shared_cache()
        .estimate_rows({
            let c = Rc::clone(&ctx);
            move || c.image.info.segments.len()
        })
        .cache_builder({
            let c = Rc::clone(&ctx);
            move |cache| cache.extend(c.image.info.segments.iter().cloned())
        })
        .rowid(|r| r.address as i64)
        .column_text("name", |r| r.name.clone().unwrap_or_default())
        .column_i64("start_addr", |r| r.address as i64)
        .column_i64("end_addr", |r| {
            r.address.saturating_add(r.memory_size) as i64
        })
        .column_i64("size", |r| r.memory_size as i64)
        .column_int("perm", |r| {
            (if r.readable { 4 } else { 0 })
                | (if r.writable { 2 } else { 0 })
                | (if r.executable { 1 } else { 0 })
        })
        .column_text("perm_str", |r| {
            format!(
                "{}{}{}",
                if r.readable { 'r' } else { '-' },
                if r.writable { 'w' } else { '-' },
                if r.executable { 'x' } else { '-' }
            )
        })
        .column_i64("file_offset", |r| r.file_offset as i64)
        .column_i64("file_size", |r| r.file_size as i64)
        .build()?;
    db.register_and_create_cached_table(&seg_def)?;

    let strings_def = cached_table::<StringRow>("strings")
        .no_shared_cache()
        .estimate_rows({
            let c = Rc::clone(&ctx);
            move || c.ensure_strings().map_or(2000, |r| r.len())
        })
        .count({
            let c = Rc::clone(&ctx);
            move || c.ensure_strings().map_or(0, |r| r.len())
        })
        .cache_builder({
            let c = Rc::clone(&ctx);
            move |cache| match c.ensure_strings() {
                Ok(rows) => cache.extend(rows.iter().cloned()),
                Err(e) => set_vtab_error(e.to_string()),
            }
        })
        .rowid(|r| r.address.unwrap_or(r.file_offset) as i64)
        .column("addr", ColumnType::Integer, |ctx, r| match r.address {
            Some(a) => ctx.result_i64(a as i64),
            None => ctx.result_null(),
        })
        .column_i64("length", |r| r.byte_length as i64)
        .column_text("encoding", |r| format!("{:?}", r.encoding).to_lowercase())
        .column_text_nullable("section", |r| r.section.clone())
        .column_text("evidence", |r| format!("{:?}", r.evidence).to_lowercase())
        .column_text("confidence", |r| {
            format!("{:?}", r.confidence).to_lowercase()
        })
        .column_text("content", |r| r.text.clone())
        .index_on("addr", |r| r.address.map_or(i64::MIN, |a| a as i64))
        .build()?;
    db.register_and_create_cached_table(&strings_def)?;

    let bytes_def = generator_table::<ByteRow>("bytes")
        .estimate_rows(|| 1_000_000)
        .generator(|| {
            Box::new(VecGen::<ByteRow>::empty(|r, _| r.addr)) as Box<dyn Generator<ByteRow>>
        })
        .full_scan_error("bytes requires WHERE start_addr = <addr> AND n = <len>")
        .column_i64("addr", |r| r.addr)
        .column_int("value", |r| r.value)
        .hidden_column_i64("start_addr")
        .hidden_column_i64("n")
        .parametric_filter(
            ["start_addr", "n"],
            {
                let c = Rc::clone(&ctx);
                move |args| {
                    let mut failure = None;
                    let start = args[0].as_i64() as u64;
                    let req = if c.has_bytes_at(start) {
                        args[1].as_i64().max(0) as usize
                    } else {
                        0
                    };
                    let mut rows = Vec::with_capacity(req.min(65_536));
                    let mut offset = 0usize;
                    while offset < req {
                        let chunk = (req - offset).min(MAX_MAPPED_BYTE_READ);
                        match c.image.read_mapped_prefix(start + offset as u64, chunk) {
                            Ok(mapped) if !mapped.bytes.is_empty() => {
                                for (i, &b) in mapped.bytes.iter().enumerate() {
                                    rows.push(ByteRow {
                                        addr: (start + offset as u64 + i as u64) as i64,
                                        value: i32::from(b),
                                    });
                                }
                                if mapped.bytes.len() < chunk {
                                    break;
                                }
                                offset += mapped.bytes.len();
                            }
                            Ok(_) => break,
                            Err(e) => {
                                failure = read_failure(&e);
                                break;
                            }
                        }
                    }
                    Box::new(VecGen::new(rows, |r, _| r.addr).or_fail(failure))
                        as Box<dyn Generator<ByteRow>>
                }
            },
            5.0,
            64.0,
        )
        .build()?;
    db.register_and_create_generator_table(&bytes_def)?;

    Ok(())
}
