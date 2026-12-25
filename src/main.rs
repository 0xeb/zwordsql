// Copyright (c) 2024-2026 Elias Bachaalany
// SPDX-License-Identifier: LicenseRef-Human-Origin-Source-1.0
//
// This file is licensed under the Human-Origin Source License v1.0.
// See LICENSE.

mod cli;
mod context;
mod engine;
mod functions;
mod http;
mod repl;
mod tables;
mod views;

use std::time::Instant;

use anyhow::{Result, bail};
use zword::annotations::{self, tools as annot_tools};
use zword::patch;

use crate::cli::{OutputFormat, parse_args, print_usage};
use crate::engine::QueryEngine;
use crate::http::ServeOptions;
use crate::repl::render_result;

fn run_bench(engine: &mut QueryEngine) -> Result<()> {
    let ctx = engine.context();
    println!(
        "=== zwordsql v{} benchmark: {} ===",
        env!("CARGO_PKG_VERSION"),
        ctx.input_path.display()
    );
    println!(
        "import + open image: {} ms (binary_id: {})\n",
        ctx.open_ms,
        &ctx.binary_id[..16]
    );

    let queries = [
        ("binary metadata", "SELECT key, value, type FROM binary;"),
        (
            "segments",
            "SELECT name, hex(start_addr) AS start, size, perm_str FROM segments;",
        ),
        (
            "function count",
            "SELECT COUNT(*) AS func_count, SUM(size) AS code_bytes FROM funcs;",
        ),
        (
            "imports by module (top 5)",
            "SELECT module, COUNT(*) AS cnt FROM imports GROUP BY module ORDER BY cnt DESC LIMIT 5;",
        ),
        (
            "strings by encoding",
            "SELECT encoding, COUNT(*) AS cnt FROM strings GROUP BY encoding ORDER BY cnt DESC;",
        ),
        (
            "xrefs by ref_type",
            "SELECT ref_type, is_code, COUNT(*) AS cnt FROM xrefs GROUP BY ref_type, is_code ORDER BY cnt DESC;",
        ),
        (
            "IR / SSA / HIR at entry",
            "SELECT (SELECT COUNT(*) FROM ir i, entries e WHERE e.ordinal=0 AND i.func_addr=e.addr) AS ir_rows, \
                    (SELECT COUNT(*) FROM ssa s, entries e WHERE e.ordinal=0 AND s.func_addr=e.addr) AS ssa_rows, \
                    (SELECT COUNT(*) FROM hir h, entries e WHERE e.ordinal=0 AND h.func_addr=e.addr) AS hir_rows;",
        ),
        (
            "func_summaries at entry",
            "SELECT hex(s.func_addr) AS addr, s.status, s.convention, s.param_count, s.call_count, s.if_count, s.loop_count \
             FROM func_summaries s, entries e WHERE e.ordinal = 0 AND s.func_addr = e.addr;",
        ),
        (
            "sql_capabilities",
            "SELECT name, is_supported, notes FROM sql_capabilities;",
        ),
    ];

    for (label, sql) in queries {
        println!("--- {label} ---");
        let t0 = Instant::now();
        let res = engine.execute_script(sql)?;
        let ms = t0.elapsed().as_millis();
        print!("{}", render_result(&res, OutputFormat::Table)?);
        println!("(elapsed: {ms} ms)\n");
    }

    Ok(())
}

fn main() -> Result<()> {
    let args: Vec<String> = std::env::args().collect();
    let opts = parse_args(&args)?;

    if opts.show_help || args.len() == 1 {
        print_usage();
        return Ok(());
    }
    if opts.show_version {
        println!(
            "zwordsql {} (zword engine + libxsql-rs)",
            env!("CARGO_PKG_VERSION")
        );
        return Ok(());
    }

    if let Some(endpoint) = &opts.connect {
        let sql = if let Some(q) = &opts.query {
            q.clone()
        } else if let Some(f) = &opts.file {
            std::fs::read_to_string(f)?
        } else {
            bail!("--connect requires -q <sql> or -f <file>");
        };
        let body = http::remote_query(endpoint, opts.token.clone(), &sql)?;
        let res = libxsql::json_to_script_result(&body);
        print!("{}", render_result(&res, opts.format)?);
        return script_exit(&res);
    }

    let Some(source) = opts.source.clone() else {
        print_usage();
        bail!("missing binary path (use -s <file>)");
    };

    if let Some(port) = opts.http_port {
        if opts.query.is_some() || opts.file.is_some() || opts.interactive {
            bail!("--http serves queries; it does not take -q, -f or -i");
        }
        if opts.export_path.is_some() || opts.bench {
            bail!("--http does not combine with --export or --bench");
        }
        if opts.sweep_limit.is_some()
            || opts.import_annotations.is_some()
            || opts.export_annotations.is_some()
            || opts.write_patched.is_some()
        {
            let engine = QueryEngine::open(
                &source,
                &opts.store,
                opts.image_selector.as_deref(),
                opts.diff_old.as_deref(),
            )?;
            open_time_steps(&engine, &opts)?;
        }
        return http::serve(ServeOptions {
            binary_path: source,
            store_root: opts.store,
            image_selector: opts.image_selector,
            diff_old: opts.diff_old,
            bind: opts.bind,
            port,
            token: opts.token,
            quiet: opts.quiet,
        });
    }

    let mut engine = QueryEngine::open(
        &source,
        &opts.store,
        opts.image_selector.as_deref(),
        opts.diff_old.as_deref(),
    )?;
    if !opts.quiet {
        eprintln!(
            "Opened {} ({} / {}, {} ms)",
            engine.context().input_path.display(),
            engine.context().image.info.format,
            engine.context().image.info.architecture,
            engine.context().open_ms
        );
    }

    open_time_steps(&engine, &opts)?;
    let only_steps = opts.query.is_none() && opts.file.is_none() && !opts.interactive;
    if only_steps && (opts.export_annotations.is_some() || opts.write_patched.is_some()) {
        return Ok(());
    }

    if let Some(export_path) = &opts.export_path {
        engine.export_sql(&opts.export_tables, export_path)?;
        if !opts.quiet {
            eprintln!("Exported SQL snapshot to {}", export_path.display());
        }
        return Ok(());
    }

    if opts.bench {
        return run_bench(&mut engine);
    }

    let mut failed = false;
    if let Some(sql) = &opts.query {
        let res = engine.execute_script(sql)?;
        print!("{}", render_result(&res, opts.format)?);
        failed |= !res.success;
    }

    if let Some(file) = &opts.file {
        let sql = std::fs::read_to_string(file)?;
        let res = engine.execute_script(&sql)?;
        print!("{}", render_result(&res, opts.format)?);
        failed |= !res.success;
    }

    if opts.interactive
        || (opts.query.is_none()
            && opts.file.is_none()
            && opts.import_annotations.is_none()
            && opts.sweep_limit.is_none())
    {
        repl::run_repl(&mut engine, opts.format)?;
    }

    if failed {
        std::process::exit(1);
    }
    Ok(())
}

fn script_exit(res: &libxsql::ScriptResult) -> Result<()> {
    if !res.success {
        std::process::exit(1);
    }
    Ok(())
}

fn open_time_steps(engine: &QueryEngine, opts: &cli::CliOptions) -> Result<()> {
    if let Some(limit) = opts.sweep_limit {
        let prog = engine.context().sweep(limit)?;
        if !opts.quiet {
            eprintln!(
                "Sweep {}: {}/{} candidates processed",
                prog.sweep_id,
                prog.candidate_count.saturating_sub(prog.pending),
                prog.candidate_count
            );
        }
    }

    if let Some(import_path) = &opts.import_annotations {
        let raw = std::fs::read_to_string(import_path)?;
        let doc: serde_json::Value = serde_json::from_str(&raw)?;
        let writer = annot_tools::Writer {
            by: annotations::Source::User,
            author: Some("zwordsql".to_owned()),
            expected_revision: None,
        };
        let res = annot_tools::import(
            &engine.context().store_root,
            &engine.context().binary_id,
            &doc,
            opts.import_replace,
            true,
            &writer,
        )?;
        if let Some(message) = context::zword_refusal(&res) {
            bail!("--import-annotations: {message}");
        }
        if !opts.quiet {
            eprintln!("Imported annotations: {res}");
        }
    }

    if let Some(export_path) = &opts.export_annotations {
        let mut f = std::fs::File::create(export_path)?;
        let (rev, count, _) = annot_tools::export_to(
            &engine.context().store_root,
            &engine.context().binary_id,
            &mut f,
        )?;
        if !opts.quiet {
            eprintln!(
                "Exported {count} annotation(s) (rev {rev}) to {}",
                export_path.display()
            );
        }
    }

    if let Some((set_name, out_path)) = &opts.write_patched {
        let ctx = engine.context();
        let (Some(stored), _) = patch::load(&ctx.store_root, &ctx.binary_id, set_name)? else {
            bail!("patch set `{set_name}` not found");
        };
        let input = match patch::read_input(&ctx.store_root, &ctx.binary_id, false)? {
            Ok(inp) => inp,
            Err(val) => bail!("cannot patch input: {val}"),
        };
        let applied = patch::apply_set(&input, &stored.set)
            .map_err(|(addr, msg)| anyhow::anyhow!("patch at 0x{addr:x} failed: {msg}"))?;
        std::fs::write(out_path, &applied.bytes)?;
        if !opts.quiet {
            eprintln!(
                "Wrote patched binary ({} bytes) to {}",
                applied.bytes.len(),
                out_path.display()
            );
        }
    }
    Ok(())
}
