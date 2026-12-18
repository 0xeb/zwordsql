// Copyright (c) 2024-2026 Elias Bachaalany
// SPDX-License-Identifier: LicenseRef-Human-Origin-Source-1.0
//
// This file is licensed under the Human-Origin Source License v1.0.
// See LICENSE.

use std::path::Path;
use std::rc::Rc;
use std::sync::Arc;

use anyhow::Result;
use libxsql::runtime_settings::{
    RuntimeSettingsCore, RuntimeSettingsCoreOptions, handle_common_runtime_pragma,
    parse_runtime_pragma,
};
use libxsql::{Database, ScriptOptions, ScriptResult, run_database_script};

use crate::context::ZwordContext;
use crate::{functions, tables, views};

pub struct QueryEngine {
    db: Database,
    ctx: Rc<ZwordContext>,
    settings: Arc<RuntimeSettingsCore>,
}

impl QueryEngine {
    pub fn open(
        binary_path: &Path,
        store_root: &Path,
        image_selector: Option<&str>,
        diff_old_path: Option<&Path>,
    ) -> Result<Self> {
        let mut ctx = ZwordContext::open(binary_path, store_root, image_selector)?;
        if let Some(old_path) = diff_old_path {
            let old_ctx = Rc::new(ZwordContext::open(old_path, store_root, image_selector)?);
            ctx = ctx.with_diff_old(old_ctx);
        }
        let ctx = Rc::new(ctx);
        let mut db = Database::open_memory()?;
        let settings = Arc::new(RuntimeSettingsCore::new(
            RuntimeSettingsCoreOptions::default(),
        ));

        tables::register_all(&mut db, Rc::clone(&ctx), Arc::clone(&settings))?;
        functions::register_all(&mut db, Rc::clone(&ctx))?;
        views::create_helper_views(&mut db)?;

        Ok(Self { db, ctx, settings })
    }

    pub fn context(&self) -> &ZwordContext {
        &self.ctx
    }

    pub fn db_mut(&mut self) -> &mut Database {
        &mut self.db
    }

    pub fn execute_script(&mut self, sql: &str) -> libxsql::Result<ScriptResult> {
        let snap = self.settings.snapshot();
        let options = ScriptOptions {
            continue_on_error: true,
            include_sql: false,
            timeout_ms: snap.query_timeout_ms.max(0) as u64,
            should_cancel: None,
            ..Default::default()
        };
        self.execute_script_with_options(sql, options)
    }

    pub fn execute_script_with_options(
        &mut self,
        sql: &str,
        mut options: ScriptOptions,
    ) -> libxsql::Result<ScriptResult> {
        let trimmed = sql.trim();
        let pragma = parse_runtime_pragma(trimmed, "zwordsql");
        let reply = handle_common_runtime_pragma(&pragma, "zwordsql", &self.settings);
        if reply.handled {
            if !reply.success {
                return Err(libxsql::Error::Message(reply.error));
            }
            let mut stmt = libxsql::StatementResult {
                statement_index: 0,
                success: true,
                sql: trimmed.to_owned(),
                ..Default::default()
            };
            if !reply.value.is_empty() {
                stmt.columns = vec![reply.name];
                stmt.rows = vec![vec![Some(reply.value)]];
                stmt.row_count = 1;
            }
            return Ok(ScriptResult {
                success: true,
                statement_count: 1,
                row_count_total: stmt.row_count,
                results: vec![stmt],
                ..Default::default()
            });
        }

        if options.timeout_ms == 0 {
            let snap = self.settings.snapshot();
            options.timeout_ms = snap.query_timeout_ms.max(0) as u64;
        }
        let _request = Request::begin(&self.ctx);
        Ok(run_database_script(&mut self.db, sql, options))
    }

    pub fn export_sql(&mut self, tables: &[String], output_path: &Path) -> libxsql::Result<()> {
        let _request = Request::begin(&self.ctx);
        libxsql::export_tables(&mut self.db, tables, output_path)
    }
}

struct Request<'a>(&'a ZwordContext);

impl<'a> Request<'a> {
    fn begin(ctx: &'a ZwordContext) -> Self {
        ctx.begin_request();
        Self(ctx)
    }
}

impl Drop for Request<'_> {
    fn drop(&mut self) {
        self.0.end_request();
    }
}
