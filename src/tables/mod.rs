// Copyright (c) 2024-2026 Elias Bachaalany
// SPDX-License-Identifier: LicenseRef-Human-Origin-Source-1.0
//
// This file is licensed under the Human-Origin Source License v1.0.
// See LICENSE.

pub mod bindiff;
pub mod code;
pub mod dataflow;
pub mod decompiler;
pub mod emulation;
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

use crate::context::{NothingAt, ZwordContext};

pub fn read_failure(error: &anyhow::Error) -> Option<String> {
    (!error.is::<NothingAt>()).then(|| error.to_string())
}

pub fn read_rows<T>(rows: anyhow::Result<Vec<T>>) -> std::result::Result<Vec<T>, String> {
    rows.or_else(|e| read_failure(&e).map_or(Ok(Vec::new()), Err))
}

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
    error: Option<String>,
}

impl<T> VecGen<T> {
    pub fn new(rows: Vec<T>, rowid_fn: fn(&T, usize) -> i64) -> Self {
        Self {
            rows,
            pos: None,
            rowid_fn,
            error: None,
        }
    }

    pub fn empty(rowid_fn: fn(&T, usize) -> i64) -> Self {
        Self::new(Vec::new(), rowid_fn)
    }

    pub fn failed(message: impl Into<String>, rowid_fn: fn(&T, usize) -> i64) -> Self {
        Self {
            error: Some(message.into()),
            ..Self::empty(rowid_fn)
        }
    }

    pub fn or_fail(mut self, failure: Option<String>) -> Self {
        self.error = failure;
        self
    }

    pub fn from_result(
        result: std::result::Result<Vec<T>, String>,
        rowid_fn: fn(&T, usize) -> i64,
    ) -> Self {
        match result {
            Ok(rows) => Self::new(rows, rowid_fn),
            Err(message) => Self::failed(message, rowid_fn),
        }
    }
}

impl<T> Generator<T> for VecGen<T> {
    fn next(&mut self) -> libxsql::Result<bool> {
        if let Some(message) = self.error.take() {
            return Err(libxsql::Error::Message(message));
        }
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

pub type PageFetch<T> = Box<dyn FnMut() -> std::result::Result<Option<Vec<T>>, String>>;

pub struct PagedGen<T> {
    fetch: PageFetch<T>,
    rows: Vec<T>,
    pos: Option<usize>,
    read: i64,
    done: bool,
}

impl<T> PagedGen<T> {
    pub fn new(fetch: PageFetch<T>) -> Self {
        Self {
            fetch,
            rows: Vec::new(),
            pos: None,
            read: 0,
            done: false,
        }
    }
}

impl<T> Generator<T> for PagedGen<T> {
    fn next(&mut self) -> libxsql::Result<bool> {
        loop {
            let next = self.pos.map_or(0, |p| p + 1);
            if next < self.rows.len() {
                self.pos = Some(next);
                self.read += 1;
                return Ok(true);
            }
            if self.done {
                self.pos = None;
                return Ok(false);
            }
            match (self.fetch)() {
                Ok(Some(rows)) => {
                    self.rows = rows;
                    self.pos = None;
                }
                Ok(None) => self.done = true,
                Err(message) => {
                    self.done = true;
                    return Err(libxsql::Error::Message(message));
                }
            }
        }
    }

    fn current(&self) -> &T {
        &self.rows[self.pos.expect("current called on valid cursor")]
    }

    fn rowid(&self) -> i64 {
        self.read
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
    emulation::register(db, Rc::clone(&ctx))?;
    oo::register(db, Rc::clone(&ctx))?;
    bindiff::register(db, ctx)?;
    Ok(())
}
