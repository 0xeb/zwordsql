// Copyright (c) 2024-2026 Elias Bachaalany
// SPDX-License-Identifier: LicenseRef-Human-Origin-Source-1.0
//
// This file is licensed under the Human-Origin Source License v1.0.
// See LICENSE.

use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::mpsc::{self, Sender};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::Duration;

use anyhow::{Result, bail};
use libxsql::thinclient::{
    ClientConfig, HttpQueryServer, HttpQueryServerConfig, HttpQueryServerHandle, ThinClient,
    make_error_json,
};
use libxsql::{ScriptOptions, ScriptResult};

use crate::engine::QueryEngine;

const HELP_BODY: &str = "\
HTTP SQL Server (libxsql-rs thinclient)
Routes:
  POST /query[?format=json|jsonl|text|csv|tsv]   Execute SQL (body = SQL)
  GET  /status                                   Server & binary status
  GET  /help                                     This help
  POST /shutdown                                 Stop server

Tables:
  Metadata & Provenance: binary, runtime_settings, sql_capabilities, untrusted_text,
                         annotations, annotations_history, coverage, unexplored_ranges
  Memory & Symbols:      segments, strings, bytes, names (rw), symbols, entries, exports,
                         imports, pe_resources, comments (rw), bookmarks (rw), signatures
  Code, CFG & Graph:     funcs (rw), blocks, cfg_edges, dominators, post_dominators, loops,
                         scc, disasm_calls, disasm_loops, switch_tables, instructions,
                         instruction_operands, xrefs, data_refs, call_graph, shortest_path
  Semantic / Decompiler: ir, ssa, ssa_phis, hir, hir_calls, hir_call_args, pseudocode,
                         decomp_lvars (rw), decomp_diagnostics, decomp_partial_reasons,
                         func_summaries
  Types, Search, Patch:  types (rw), types_members, types_enum_values, types_func_args,
                         applied_types, byte_search, insn_search, const_search, grep,
                         patches (rw), patch_preview
  Zword Superpowers:     caller_args, value_origin, value_uses, emulation, cpp_classes,
                         cpp_bases, cpp_vtables, cpp_vtable_slots, objc_classes, objc_methods,
                         swift_types, go_funcs, macho_fixups, diff_funcs

Views: callers, callees, string_refs, entities, disasm_v_*, hir_v_*, types_v_*, v_*
UDFs:  hex, name_at, func_at, func_start, func_contains, disasm, disasm_range, disasm_func,
       decompile, xrefs_to, xrefs_from, gen_cfg_dot, resolve_data, parse_decls,
       apply_signatures, apply_type, assemble, text_risk, export_annotations, sweep";

fn help_text() -> String {
    format!("zwordsql v{} {HELP_BODY}", env!("CARGO_PKG_VERSION"))
}

type Job = (String, ScriptOptions, Sender<libxsql::Result<ScriptResult>>);

pub struct ServeOptions {
    pub binary_path: PathBuf,
    pub store_root: PathBuf,
    pub image_selector: Option<String>,
    pub diff_old: Option<PathBuf>,
    pub bind: String,
    pub port: u16,
    pub token: Option<String>,
    pub quiet: bool,
}

#[derive(Clone)]
pub struct DbClient {
    tx: Arc<Mutex<Option<Sender<Job>>>>,
}

impl DbClient {
    pub fn execute_script(&self, sql: &str, script_opts: &ScriptOptions) -> ScriptResult {
        let err_result = |msg: String| ScriptResult {
            success: false,
            statement_count: 1,
            first_error_index: Some(0),
            results: vec![libxsql::StatementResult {
                statement_index: 0,
                success: false,
                error: Some(msg),
                ..Default::default()
            }],
            ..Default::default()
        };
        let (reply_tx, reply_rx) = mpsc::channel::<libxsql::Result<ScriptResult>>();
        let sent = {
            let guard = self.tx.lock().expect("query channel lock");
            match guard.as_ref() {
                Some(tx) => tx
                    .send((sql.to_owned(), script_opts.clone(), reply_tx))
                    .is_ok(),
                None => false,
            }
        };
        if !sent {
            return err_result("db thread is gone".to_owned());
        }
        match reply_rx.recv() {
            Ok(Ok(res)) => res,
            Ok(Err(e)) => err_result(e.to_string()),
            Err(_) => err_result("db thread dropped reply".to_owned()),
        }
    }

    pub fn close(&self) {
        let mut guard = self.tx.lock().expect("query channel lock");
        guard.take();
    }
}

pub struct DbWorker {
    client: DbClient,
    status_fields: BTreeMap<String, String>,
    join: Option<thread::JoinHandle<()>>,
}

impl DbWorker {
    pub fn spawn(
        binary_path: PathBuf,
        store_root: PathBuf,
        image_selector: Option<String>,
        diff_old: Option<PathBuf>,
    ) -> Result<Self> {
        let (ready_tx, ready_rx) = mpsc::channel::<Result<BTreeMap<String, String>>>();
        let (tx, rx) = mpsc::channel::<Job>();

        let db_thread = thread::Builder::new()
            .name("zwordsql-db".to_owned())
            .spawn(move || {
                let mut engine = match QueryEngine::open(
                    &binary_path,
                    &store_root,
                    image_selector.as_deref(),
                    diff_old.as_deref(),
                ) {
                    Ok(e) => {
                        let mut meta = BTreeMap::new();
                        meta.insert("engine".to_owned(), "zword".to_owned());
                        meta.insert("version".to_owned(), env!("CARGO_PKG_VERSION").to_owned());
                        meta.insert("binary_id".to_owned(), e.context().binary_id.clone());
                        meta.insert("format".to_owned(), e.context().image.info.format.clone());
                        meta.insert(
                            "architecture".to_owned(),
                            e.context().image.info.architecture.clone(),
                        );
                        meta.insert(
                            "input".to_owned(),
                            e.context().input_path.display().to_string(),
                        );
                        let _ = ready_tx.send(Ok(meta));
                        e
                    }
                    Err(err) => {
                        let _ = ready_tx.send(Err(err));
                        return;
                    }
                };

                for (sql, script_opts, reply) in rx {
                    let res = engine.execute_script_with_options(&sql, script_opts);
                    let _ = reply.send(res);
                }
            })?;

        let status_fields = ready_rx
            .recv()
            .map_err(|_| anyhow::anyhow!("DB thread exited before startup"))??;

        Ok(Self {
            client: DbClient {
                tx: Arc::new(Mutex::new(Some(tx))),
            },
            status_fields,
            join: Some(db_thread),
        })
    }

    pub fn client(&self) -> DbClient {
        self.client.clone()
    }

    pub fn status_fields(&self) -> &BTreeMap<String, String> {
        &self.status_fields
    }

    pub fn shutdown(mut self) {
        self.client.close();
        if let Some(join) = self.join.take() {
            let _ = join.join();
        }
    }
}

pub fn start_http_server(
    bind: String,
    port: u16,
    token: Option<String>,
    status_fields: BTreeMap<String, String>,
    client: DbClient,
) -> Result<HttpQueryServerHandle> {
    type ScriptExecFn = Arc<dyn Fn(&str, &ScriptOptions) -> ScriptResult + Send + Sync>;
    let script_exec: ScriptExecFn = Arc::new(move |sql: &str, script_opts: &ScriptOptions| {
        client.execute_script(sql, script_opts)
    });

    let server = HttpQueryServer::new(
        HttpQueryServerConfig {
            tool_name: "zwordsql".to_owned(),
            help_text: help_text(),
            bind_address: bind,
            port,
            auth_token: token,
            status_fields,
            script_executor: Some(script_exec),
            ..Default::default()
        },
        move |_sql| Ok(make_error_json("script_executor handles /query")),
    );

    Ok(server.start()?)
}

pub fn serve(opts: ServeOptions) -> Result<()> {
    let worker = DbWorker::spawn(
        opts.binary_path,
        opts.store_root,
        opts.image_selector,
        opts.diff_old,
    )?;

    let auth = if opts.token.is_some() {
        " -H \"X-XSQL-Token: <token>\""
    } else {
        ""
    };
    let mut handle = start_http_server(
        opts.bind,
        opts.port,
        opts.token,
        worker.status_fields().clone(),
        worker.client(),
    )?;

    if !opts.quiet {
        eprintln!(
            "zwordsql v{} HTTP server listening on {}",
            env!("CARGO_PKG_VERSION"),
            handle.url()
        );
        eprintln!(
            "  curl -s{auth} {}/query --data-binary \"SELECT hex(addr), name, size FROM funcs LIMIT 10\"",
            handle.url()
        );
        eprintln!("  curl -s{auth} -X POST {}/shutdown", handle.url());
    }

    handle.join()?;
    drop(handle);
    worker.shutdown();
    Ok(())
}

fn parse_endpoint(raw: &str) -> Result<(String, u16)> {
    let trimmed = raw
        .trim()
        .trim_start_matches("http://")
        .trim_end_matches('/');
    let Some((host, port_str)) = trimmed.rsplit_once(':') else {
        bail!("--connect expects host:port (got `{raw}`)");
    };
    let port: u16 = port_str.parse()?;
    Ok((host.to_owned(), port))
}

pub fn remote_query(endpoint: &str, token: Option<String>, sql: &str) -> Result<String> {
    let (host, port) = parse_endpoint(endpoint)?;
    let client = ThinClient::new(ClientConfig {
        host,
        port,
        timeout: Duration::from_secs(60),
        token,
    });
    Ok(client.query(sql)?)
}
