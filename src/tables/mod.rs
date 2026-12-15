// Copyright (c) 2024-2026 Elias Bachaalany
// SPDX-License-Identifier: LicenseRef-Human-Origin-Source-1.0
//
// This file is licensed under the Human-Origin Source License v1.0.
// See LICENSE.

pub mod bindiff;
pub mod code;
pub mod dataflow;
pub mod decompiler;
pub mod graph;
pub mod ir;
pub mod memory;
pub mod metadata;
pub mod oo;
pub mod patches;
pub mod search;
pub mod symbols;
pub mod types;
pub mod xrefs;

use std::rc::Rc;
use std::sync::Arc;

use anyhow::Result;
use libxsql::runtime_settings::RuntimeSettingsCore;
use libxsql::{Database, FunctionContext, Generator, RowIterator};

use crate::context::ZwordContext;

pub struct VecRowIter<T> {
    rows: Vec<T>,
    pos: Option<usize>,
    rowid_fn: fn(&T, usize) -> i64,
    col_fn: fn(&T, &mut FunctionContext<'_>, i32),
}

impl<T> VecRowIter<T> {
    pub fn new(
        rows: Vec<T>,
        rowid_fn: fn(&T, usize) -> i64,
        col_fn: fn(&T, &mut FunctionContext<'_>, i32),
    ) -> Self {
        Self {
            rows,
            pos: None,
            rowid_fn,
            col_fn,
        }
    }
}

impl<T> RowIterator for VecRowIter<T> {
    fn next(&mut self) -> libxsql::Result<bool> {
        let next = self.pos.map_or(0, |p| p + 1);
        if next < self.rows.len() {
            self.pos = Some(next);
            Ok(true)
        } else {
            self.pos = None;
            Ok(false)
        }
    }

    fn eof(&self) -> bool {
        self.pos.is_none_or(|p| p >= self.rows.len())
    }

    fn column(&self, ctx: &mut FunctionContext<'_>, col: i32) -> libxsql::Result<()> {
        if let Some(p) = self.pos
            && let Some(row) = self.rows.get(p)
        {
            (self.col_fn)(row, ctx, col);
        } else {
            ctx.result_null();
        }
        Ok(())
    }

    fn rowid(&self) -> i64 {
        let idx = self.pos.unwrap_or(0);
        self.rows.get(idx).map_or(0, |r| (self.rowid_fn)(r, idx))
    }
}

pub struct VecGen<T> {
    rows: Vec<T>,
    pos: Option<usize>,
    rowid_fn: fn(&T, usize) -> i64,
}

impl<T> VecGen<T> {
    pub fn new(rows: Vec<T>, rowid_fn: fn(&T, usize) -> i64) -> Self {
        Self {
            rows,
            pos: None,
            rowid_fn,
        }
    }

    pub fn empty(rowid_fn: fn(&T, usize) -> i64) -> Self {
        Self::new(Vec::new(), rowid_fn)
    }
}

impl<T> Generator<T> for VecGen<T> {
    fn next(&mut self) -> libxsql::Result<bool> {
        let next = self.pos.map_or(0, |p| p + 1);
        if next < self.rows.len() {
            self.pos = Some(next);
            Ok(true)
        } else {
            self.pos = None;
            Ok(false)
        }
    }

    fn current(&self) -> &T {
        &self.rows[self.pos.expect("current called on valid cursor")]
    }

    fn rowid(&self) -> i64 {
        let idx = self.pos.expect("rowid called on valid cursor");
        (self.rowid_fn)(&self.rows[idx], idx)
    }
}

pub fn register_all(
    db: &mut Database,
    ctx: Rc<ZwordContext>,
    settings: Arc<RuntimeSettingsCore>,
) -> Result<()> {
    metadata::register(db, Rc::clone(&ctx), settings)?;
    memory::register(db, Rc::clone(&ctx))?;
    symbols::register(db, Rc::clone(&ctx))?;
    code::register(db, Rc::clone(&ctx))?;
    graph::register(db, Rc::clone(&ctx))?;
    xrefs::register(db, Rc::clone(&ctx))?;
    ir::register(db, Rc::clone(&ctx))?;
    decompiler::register(db, Rc::clone(&ctx))?;
    types::register(db, Rc::clone(&ctx))?;
    search::register(db, Rc::clone(&ctx))?;
    patches::register(db, Rc::clone(&ctx))?;
    dataflow::register(db, Rc::clone(&ctx))?;
    oo::register(db, Rc::clone(&ctx))?;
    bindiff::register(db, ctx)?;
    Ok(())
}
