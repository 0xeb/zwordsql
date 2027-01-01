// Copyright (c) 2024-2026 Elias Bachaalany
// SPDX-License-Identifier: LicenseRef-Human-Origin-Source-1.0
//
// This file is licensed under the Human-Origin Source License v1.0.
// See LICENSE.

use std::path::PathBuf;

use anyhow::{Result, bail};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OutputFormat {
    Table,
    Csv,
    Tsv,
    Json,
    Jsonl,
}

impl OutputFormat {
    pub fn parse(text: &str) -> Result<Self> {
        match text.to_ascii_lowercase().as_str() {
            "table" | "text" => Ok(Self::Table),
            "csv" => Ok(Self::Csv),
            "tsv" => Ok(Self::Tsv),
            "json" => Ok(Self::Json),
            "jsonl" | "ndjson" => Ok(Self::Jsonl),
            other => bail!("unknown format `{other}` (expected table|csv|tsv|json|jsonl)"),
        }
    }
}

#[derive(Debug, Clone)]
pub struct CliOptions {
    pub source: Option<PathBuf>,
    pub image_selector: Option<String>,
    pub diff_old: Option<PathBuf>,
    pub connect: Option<String>,
    pub store: PathBuf,
    pub query: Option<String>,
    pub file: Option<PathBuf>,
    pub interactive: bool,
    pub http_port: Option<u16>,
    pub bind: String,
    pub token: Option<String>,
    pub export_path: Option<PathBuf>,
    pub export_tables: Vec<String>,
    pub export_annotations: Option<PathBuf>,
    pub import_annotations: Option<PathBuf>,
    pub import_replace: bool,
    pub write_patched: Option<(String, PathBuf)>,
    pub sweep_limit: Option<usize>,
    pub format: OutputFormat,
    pub quiet: bool,
    pub bench: bool,
    pub show_help: bool,
    pub show_version: bool,
}

impl Default for CliOptions {
    fn default() -> Self {
        Self {
            source: None,
            image_selector: None,
            diff_old: None,
            connect: None,
            store: PathBuf::from(".zword-store"),
            query: None,
            file: None,
            interactive: false,
            http_port: None,
            bind: "127.0.0.1".to_owned(),
            token: None,
            export_path: None,
            export_tables: Vec::new(),
            export_annotations: None,
            import_annotations: None,
            import_replace: false,
            write_patched: None,
            sweep_limit: None,
            format: OutputFormat::Table,
            quiet: false,
            bench: false,
            show_help: false,
            show_version: false,
        }
    }
}

pub fn print_usage() {
    eprintln!(
        "zwordsql v{} - SQL interface to Zword binary analysis\n\n\
Usage:\n\
  zwordsql -s <binary> [-q <sql>] [-f <file>] [-i] [--http [port]]\n\
  zwordsql --connect <host:port> [-q <sql>] [-f <file>]\n\n\
Options:\n\
  -s <file>                    Binary to analyze (PE, ELF, Mach-O, firmware, GBA, Vita, Wii U, etc.)\n\
  --image <sel>                Select embedded image: slice:N, fileset:N, dyld:N\n\
                               or a firmware view: firmware[:arch=,base=,entry=,map=,code=,vectors,abi=,child=]\n\
  --diff <old_binary>          Attach an older build to populate diff_funcs\n\
  --store <dir>                Zword artifact store directory (default: .zword-store)\n\
  --sweep [N]                  Sweep N candidates (default 1024) before querying\n\
  --connect <host:port>        Connect to a running zwordsql --http server\n\
  -q, -c <sql>                 Execute SQL query or semicolon-separated script\n\
  -f <file>                    Execute SQL script from file\n\
  -i                           Interactive REPL mode\n\
  --format <fmt>               Output format: table (default), csv, tsv, json, jsonl\n\
  --http [port]                Start HTTP REST server (default port: 8080)\n\
  --bind <addr>                HTTP bind address (default: 127.0.0.1)\n\
  --token <token>              Bearer auth token for the HTTP server / client\n\
  --export <file>              Export tables to a SQL file\n\
  --export-tables=LIST         Comma-separated table list for --export\n\
  --export-annotations <file>  Export zword annotations as JSON\n\
  --import-annotations <file>  Import zword annotations from JSON\n\
  --replace                    With --import-annotations: overwrite conflicting entries\n\
  --write-patched <set> <out>  Apply named patch set and write patched binary to <out>\n\
  --bench                      Run built-in benchmark queries\n\
  --quiet                      Suppress status banners\n\
  --version                    Show version\n\
  -h, --help                   Show this help\n\
\n\
A failed statement makes the run exit 1. With --http, --sweep and the annotation and\n\
patch options run first, then the server starts.",
        env!("CARGO_PKG_VERSION")
    );
}

pub fn parse_args(args: &[String]) -> Result<CliOptions> {
    let mut opts = CliOptions::default();
    let mut i = 1;
    while i < args.len() {
        let arg = args[i].as_str();
        match arg {
            "-h" | "--help" => {
                opts.show_help = true;
                return Ok(opts);
            }
            "--version" => {
                opts.show_version = true;
                return Ok(opts);
            }
            "-s" | "--source" => {
                i += 1;
                let v = args
                    .get(i)
                    .ok_or_else(|| anyhow::anyhow!("-s requires a path"))?;
                opts.source = Some(PathBuf::from(v));
            }
            "--image" => {
                i += 1;
                let v = args
                    .get(i)
                    .ok_or_else(|| anyhow::anyhow!("--image requires a selector"))?;
                opts.image_selector = Some(v.clone());
            }
            "--diff" => {
                i += 1;
                let v = args
                    .get(i)
                    .ok_or_else(|| anyhow::anyhow!("--diff requires an old binary path"))?;
                opts.diff_old = Some(PathBuf::from(v));
            }
            "--store" => {
                i += 1;
                let v = args
                    .get(i)
                    .ok_or_else(|| anyhow::anyhow!("--store requires a path"))?;
                opts.store = PathBuf::from(v);
            }
            "--connect" | "--url" => {
                i += 1;
                let v = args
                    .get(i)
                    .ok_or_else(|| anyhow::anyhow!("--connect requires host:port"))?;
                opts.connect = Some(v.clone());
            }
            "-q" | "-c" | "--query" => {
                i += 1;
                let v = args
                    .get(i)
                    .ok_or_else(|| anyhow::anyhow!("-q requires SQL"))?;
                opts.query = Some(v.clone());
            }
            "-f" | "--file" => {
                i += 1;
                let v = args
                    .get(i)
                    .ok_or_else(|| anyhow::anyhow!("-f requires a file"))?;
                opts.file = Some(PathBuf::from(v));
            }
            "-i" | "--interactive" => opts.interactive = true,
            "--quiet" => opts.quiet = true,
            "--bench" => opts.bench = true,
            "--replace" => opts.import_replace = true,
            "--format" => {
                i += 1;
                let v = args
                    .get(i)
                    .ok_or_else(|| anyhow::anyhow!("--format requires a value"))?;
                opts.format = OutputFormat::parse(v)?;
            }
            "--bind" => {
                i += 1;
                let v = args
                    .get(i)
                    .ok_or_else(|| anyhow::anyhow!("--bind requires an address"))?;
                opts.bind = v.clone();
            }
            "--token" => {
                i += 1;
                let v = args
                    .get(i)
                    .ok_or_else(|| anyhow::anyhow!("--token requires a value"))?;
                opts.token = Some(v.clone());
            }
            "--export" => {
                i += 1;
                let v = args
                    .get(i)
                    .ok_or_else(|| anyhow::anyhow!("--export requires a file"))?;
                opts.export_path = Some(PathBuf::from(v));
            }
            "--export-annotations" => {
                i += 1;
                let v = args
                    .get(i)
                    .ok_or_else(|| anyhow::anyhow!("--export-annotations requires a file"))?;
                opts.export_annotations = Some(PathBuf::from(v));
            }
            "--import-annotations" => {
                i += 1;
                let v = args
                    .get(i)
                    .ok_or_else(|| anyhow::anyhow!("--import-annotations requires a file"))?;
                opts.import_annotations = Some(PathBuf::from(v));
            }
            "--write-patched" => {
                i += 1;
                let set = args
                    .get(i)
                    .ok_or_else(|| anyhow::anyhow!("--write-patched requires <set> <out>"))?
                    .clone();
                i += 1;
                let out = args
                    .get(i)
                    .ok_or_else(|| anyhow::anyhow!("--write-patched requires <set> <out>"))?;
                opts.write_patched = Some((set, PathBuf::from(out)));
            }
            "--sweep" => {
                if let Some(next) = args.get(i + 1)
                    && let Ok(n) = next.parse::<usize>()
                {
                    opts.sweep_limit = Some(n);
                    i += 1;
                } else {
                    opts.sweep_limit = Some(1024);
                }
            }
            "--http" => {
                if let Some(next) = args.get(i + 1)
                    && let Ok(port) = next.parse::<u16>()
                {
                    opts.http_port = Some(port);
                    i += 1;
                } else {
                    opts.http_port = Some(8080);
                }
            }
            other if other.starts_with("--export-tables=") => {
                let list = &other["--export-tables=".len()..];
                if list != "*" {
                    opts.export_tables = list
                        .split(',')
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                        .map(str::to_owned)
                        .collect();
                }
            }
            other if other.starts_with('-') => bail!("unknown option `{other}`"),
            positional => {
                if opts.source.is_none() {
                    opts.source = Some(PathBuf::from(positional));
                } else if opts.query.is_none() {
                    opts.query = Some(positional.to_owned());
                } else {
                    bail!("unexpected positional argument `{positional}`");
                }
            }
        }
        i += 1;
    }
    Ok(opts)
}
