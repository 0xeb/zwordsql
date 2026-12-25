// Copyright (c) 2024-2026 Elias Bachaalany
// SPDX-License-Identifier: LicenseRef-Human-Origin-Source-1.0
//
// This file is licensed under the Human-Origin Source License v1.0.
// See LICENSE.

use std::io::{self, BufRead, Write};

use anyhow::Result;
use libxsql::{
    ScriptResult, TablePrintOptions, TableStyle, print_table, script_result_to_csv,
    script_result_to_json, script_result_to_jsonl, script_result_to_tsv,
};

use crate::cli::OutputFormat;
use crate::engine::QueryEngine;

pub fn render_result(res: &ScriptResult, format: OutputFormat) -> Result<String> {
    match format {
        OutputFormat::Csv => Ok(script_result_to_csv(res)),
        OutputFormat::Tsv => Ok(script_result_to_tsv(res)),
        OutputFormat::Json => Ok(script_result_to_json(res)?),
        OutputFormat::Jsonl => Ok(script_result_to_jsonl(res)),
        OutputFormat::Table => {
            let mut out = String::new();
            if !res.parse_error.is_empty() {
                out.push_str(&format!("Error: {}\n", res.parse_error));
            }
            for stmt in &res.results {
                if let Some(err) = &stmt.error {
                    out.push_str(&format!("Error: {err}\n"));
                    continue;
                }
                if !stmt.columns.is_empty() {
                    let rows: Vec<Vec<String>> = stmt
                        .rows
                        .iter()
                        .map(|r| {
                            r.iter()
                                .map(|c| c.clone().unwrap_or_else(|| "NULL".to_owned()))
                                .collect()
                        })
                        .collect();
                    let opts = TablePrintOptions {
                        style: TableStyle::Boxed,
                        ..Default::default()
                    };
                    out.push_str(&print_table(&stmt.columns, &rows, opts));
                }
            }
            Ok(out)
        }
    }
}

pub fn run_repl(engine: &mut QueryEngine, mut format: OutputFormat) -> Result<()> {
    let stdin = io::stdin();
    let mut stdout = io::stdout();
    let mut buf = String::new();

    eprintln!("Type SQL queries (end with ';') or dot-commands (.help, .tables, .schema, .quit).");
    loop {
        let prompt = if buf.is_empty() {
            "zwordsql> "
        } else {
            "      ...> "
        };
        print!("{prompt}");
        stdout.flush()?;

        let mut line = String::new();
        if stdin.lock().read_line(&mut line)? == 0 {
            println!();
            break;
        }
        let trimmed = line.trim();
        if buf.is_empty() && trimmed.is_empty() {
            continue;
        }
        if buf.is_empty() && trimmed.starts_with('.') {
            if handle_dot_command(engine, trimmed, &mut format)? {
                break;
            }
            continue;
        }

        buf.push_str(&line);
        if buf.trim_end().ends_with(';') {
            let sql = std::mem::take(&mut buf);
            match engine.execute_script(&sql) {
                Ok(res) => print!("{}", render_result(&res, format)?),
                Err(err) => eprintln!("Error: {err}"),
            }
        }
    }
    Ok(())
}

fn handle_dot_command(
    engine: &mut QueryEngine,
    cmd: &str,
    format: &mut OutputFormat,
) -> Result<bool> {
    let mut parts = cmd.split_whitespace();
    let verb = parts.next().unwrap_or("");
    match verb {
        ".quit" | ".exit" | ".q" => return Ok(true),
        ".help" => {
            println!(
                "Dot-commands:\n\
  .tables              List all virtual tables and views\n\
  .schema [name]       Show each table's and view's columns\n\
  .format <fmt>        Set output format (table|csv|tsv|json|jsonl)\n\
  .info                Show binary metadata\n\
  .quit                Exit REPL"
            );
        }
        ".tables" => {
            let res = engine.execute_script(
                "SELECT type, name FROM sqlite_master WHERE type IN ('table','view') ORDER BY type, name;",
            )?;
            print!("{}", render_result(&res, *format)?);
        }
        ".schema" => {
            let filter = match parts.next() {
                Some(name) => format!("AND m.name = '{}'", name.replace('\'', "''")),
                None => String::new(),
            };
            let sql = format!(
                "SELECT m.type, m.name, \
                 group_concat(x.name || CASE WHEN x.hidden THEN ' (hidden)' ELSE '' END, ', ') AS columns \
                 FROM sqlite_master m, pragma_table_xinfo(m.name) x \
                 WHERE m.type IN ('table','view') {filter} \
                 GROUP BY m.type, m.name ORDER BY m.type, m.name;"
            );
            let res = engine.execute_script(&sql)?;
            print!("{}", render_result(&res, *format)?);
        }
        ".info" => {
            let res = engine.execute_script("SELECT key, value FROM binary;")?;
            print!("{}", render_result(&res, *format)?);
        }
        ".format" => match parts.next() {
            Some(f) => match OutputFormat::parse(f) {
                Ok(parsed) => {
                    *format = parsed;
                    println!("Format set to {f}");
                }
                Err(e) => eprintln!("{e}"),
            },
            None => println!("Current format: {}", format!("{format:?}").to_lowercase()),
        },
        other => eprintln!("Unknown dot-command `{other}` (try .help)"),
    }
    Ok(false)
}
