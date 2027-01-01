// Copyright (c) 2024-2026 Elias Bachaalany
// SPDX-License-Identifier: LicenseRef-Human-Origin-Source-1.0
//
// This file is licensed under the Human-Origin Source License v1.0.
// See LICENSE.

use std::cell::RefCell;
use std::path::{Path, PathBuf};
use std::rc::Rc;
use std::sync::Arc;
use std::time::Instant;

use anyhow::{Context, Result, bail};
use zword::analysis::{self, FunctionGraph, Limits};
use zword::annotations::{self, AnnotationSet, Edit, Source as AnnotSource, WriteOptions};
use zword::classes::{self, ClassModel};
use zword::decompile::callees::{self, CalleeNames};
use zword::decompile::pipeline::{self, Context as PipelineContext, Output as PipelineOutput};
use zword::discovery::DiscoveryLimits;
use zword::function_index::{Containing, FunctionIndex};
use zword::image::Image;
use zword::lookup::{self, OpenedImage};
use zword::native_view::ImageSource;
use zword::onecall::{self, Budget, DecompileOptions, IndexCache, Session, Subject};
use zword::quick_refs::{self, BuildOutcome, QuickRefs, Stored as RefStored};
use zword::raw_firmware_cli::{self, FirmwareArgs, Operation as FirmwareOperation};
use zword::ssa::{self, FunctionSsa};
use zword::store;
use zword::strings::{
    self, LoadedIndex as LoadedStrings, StringBuild, StringIndex, StringQuery, StringRow,
};
use zword::sweep::{self, SweepProgress};
use zword::types::store as type_store;

#[derive(Debug)]
pub struct NothingAt(pub String);

const ZWORD_MAX_STRING_FILTER: usize = 256;

impl std::fmt::Display for NothingAt {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for NothingAt {}

#[derive(Default)]
struct RequestScope {
    active: bool,
    annotations: Option<Arc<AnnotationSet>>,
    functions: Option<Arc<FunctionIndex>>,
    library_applied: Option<bool>,
}

pub struct ZwordContext {
    pub input_path: PathBuf,
    pub store_root: PathBuf,
    pub binary_id: String,
    pub snapshot: PathBuf,
    pub image_selector: Option<String>,
    pub image: Image,
    pub open_ms: u128,
    pub diff_old: Option<Rc<ZwordContext>>,
    engine: IndexCache,
    request: RefCell<RequestScope>,
}

impl ZwordContext {
    pub fn open(
        binary_path: &Path,
        store_root: &Path,
        image_selector: Option<&str>,
    ) -> Result<Self> {
        let t0 = Instant::now();
        std::fs::create_dir_all(store_root)
            .with_context(|| format!("create store dir {}", store_root.display()))?;
        let canonical = std::fs::canonicalize(binary_path)
            .with_context(|| format!("canonicalize {}", binary_path.display()))?;
        let target = onecall::import_path(store_root, &canonical, 4 * 1024 * 1024 * 1024)?;
        let mut binary_id = target.binary_id;
        let mut snapshot = match target.snapshot {
            Some(p) => p,
            None => store::open_snapshot(store_root, &binary_id)?,
        };
        if let Some(args) = image_selector.map(firmware_args).transpose()?.flatten() {
            let answer = raw_firmware_cli::run_operation(
                FirmwareOperation::Select,
                &snapshot,
                Some(&binary_id),
                None,
                store_root,
                &args,
            )?;
            let view = answer["binary_id"]
                .as_str()
                .with_context(|| format!("firmware select gave no view: {answer}"))?;
            snapshot = store::open_snapshot(store_root, view)?;
            binary_id = view.to_owned();
        }

        let image = open_selected_image(store_root, &snapshot, image_selector)?;

        Ok(Self {
            input_path: canonical,
            store_root: store_root.to_path_buf(),
            binary_id,
            snapshot,
            image_selector: image_selector.map(str::to_owned),
            image,
            open_ms: t0.elapsed().as_millis(),
            diff_old: None,
            engine: IndexCache::default(),
            request: RefCell::new(RequestScope::default()),
        })
    }

    pub fn begin_request(&self) {
        *self.request.borrow_mut() = RequestScope {
            active: true,
            ..RequestScope::default()
        };
        if let Some(old) = &self.diff_old {
            old.begin_request();
        }
    }

    pub fn end_request(&self) {
        *self.request.borrow_mut() = RequestScope::default();
        if let Some(old) = &self.diff_old {
            old.end_request();
        }
    }

    pub fn after_write(&self) {
        let mut scope = self.request.borrow_mut();
        scope.annotations = None;
        scope.functions = None;
        scope.library_applied = None;
    }

    pub fn with_diff_old(mut self, old: Rc<ZwordContext>) -> Self {
        self.diff_old = Some(old);
        self
    }

    pub fn with_session<T>(&self, f: impl FnOnce(&Session<'_>) -> Result<T>) -> Result<T> {
        let store_root = &self.store_root;
        let snapshot = &self.snapshot;
        let selector = self.image_selector.as_deref();
        let open = || {
            let img = open_selected_image(store_root, snapshot, selector)?;
            Ok((snapshot.clone(), OpenedImage::Image(Box::new(img))))
        };
        let mut session = Session::new(store_root, &self.binary_id, &open);
        session.cache = Some(&self.engine);
        session.budget = Budget::unbounded();
        f(&session)
    }

    pub fn write_with_session<T>(&self, f: impl FnOnce(&Session<'_>) -> Result<T>) -> Result<T> {
        let written = self.with_session(f);
        self.after_write();
        written
    }

    pub fn write_tool(
        &self,
        f: impl FnOnce(&Session<'_>) -> Result<serde_json::Value>,
    ) -> Result<serde_json::Value> {
        let answer = self.write_with_session(f)?;
        if let Some(message) = zword_refusal(&answer) {
            bail!("{message}");
        }
        Ok(answer)
    }

    pub fn sweep(&self, max_candidates: usize) -> Result<SweepProgress> {
        let prepared = sweep::prepare_sweep_with_snapshot(
            &self.store_root,
            &self.binary_id,
            DiscoveryLimits::default(),
            &self.snapshot,
        )?;
        let mut remaining = max_candidates.max(1);
        let mut processed = 0usize;
        loop {
            let mut progress = sweep::run_sweep_slice_with_snapshot(
                &self.store_root,
                &self.binary_id,
                &prepared.sweep_id,
                remaining.min(sweep::MAX_SWEEP_SLICE_CANDIDATES),
                &self.snapshot,
            )?;
            let done = progress.processed_this_call.unwrap_or(0);
            processed += done;
            remaining = remaining.saturating_sub(done);
            if remaining == 0 || done == 0 || progress.pending == 0 {
                progress.processed_this_call = Some(processed);
                return Ok(progress);
            }
        }
    }

    pub fn with_diff_sessions<T>(
        &self,
        f: impl FnOnce(&Session<'_>, &Session<'_>) -> Result<T>,
    ) -> Result<T> {
        let Some(old) = &self.diff_old else {
            bail!("diff_funcs requires launching zwordsql with --diff <old_binary>");
        };
        old.with_session(|old_sess| self.with_session(|new_sess| f(old_sess, new_sess)))
    }

    pub fn ensure_fn_index(&self) -> Result<Arc<FunctionIndex>> {
        if let Some(index) = &self.request.borrow().functions {
            return Ok(Arc::clone(index));
        }
        let index = self.with_session(|session| match session.function_index()? {
            Ok(index) => Ok(index),
            Err(answer) => bail!("function index unavailable: {answer}"),
        })?;
        let mut scope = self.request.borrow_mut();
        if scope.active {
            scope.functions = Some(Arc::clone(&index));
        }
        Ok(index)
    }

    pub fn ensure_quick_refs(&self) -> Result<Arc<QuickRefs>> {
        let fn_idx = self.ensure_fn_index()?;
        Ok(Arc::new(
            match quick_refs::load(&self.store_root, &self.binary_id, fn_idx.index_id())? {
                RefStored::Ready(qr) => qr,
                _ => match quick_refs::build(
                    &self.store_root,
                    &self.binary_id,
                    &self.snapshot,
                    &self.image,
                    &fn_idx,
                    None,
                    &|_| {},
                )? {
                    BuildOutcome::Ready(qr) => qr,
                    BuildOutcome::Preparing { .. } => {
                        bail!("quick_refs build returned Preparing unexpectedly")
                    }
                },
            },
        ))
    }

    fn ensure_string_index(&self) -> Result<StringIndex> {
        if let Some(index) = strings::find_index(&self.store_root, &self.binary_id)? {
            return Ok(index);
        }
        match strings::build_with_snapshot(&self.store_root, &self.binary_id, &self.snapshot)? {
            StringBuild::Built(index) => Ok(index),
            StringBuild::Unsupported(u) => {
                Err(NothingAt(format!("strings unsupported: {}", u.message)).into())
            }
        }
    }

    pub fn strings_count(&self) -> Result<usize> {
        Ok(self.ensure_string_index()?.metadata.coverage.strings)
    }

    pub fn strings_containing(&self, needle: &str) -> Result<Vec<StringRow>> {
        const FILTERED_PAGES: usize = 8;
        let folded = needle.to_lowercase();
        let by_rule = |rows: &[StringRow]| -> Vec<StringRow> {
            rows.iter()
                .filter(|s| s.text.to_lowercase().contains(&folded))
                .cloned()
                .collect()
        };
        if needle.is_empty() || needle.len() > ZWORD_MAX_STRING_FILTER {
            return Ok(by_rule(&self.ensure_strings()?));
        }
        let index = self.ensure_string_index()?;
        let query = StringQuery {
            contains: Some(needle.to_owned()),
            ignore_case: true,
            ..StringQuery::default()
        };
        let loaded: Option<LoadedStrings> =
            strings::load(&self.store_root, &self.binary_id, &index.index_id)?;
        let page_at = |offset: usize| match &loaded {
            Some(loaded) => loaded.page(&query, offset, strings::MAX_STRING_PAGE),
            None => strings::page(
                &self.store_root,
                &self.binary_id,
                &index.index_id,
                &query,
                offset,
                strings::MAX_STRING_PAGE,
            ),
        };
        let first = page_at(0)?;
        if first.total > FILTERED_PAGES * strings::MAX_STRING_PAGE {
            return Ok(by_rule(&self.ensure_strings()?));
        }
        let mut found = Vec::with_capacity(first.total);
        let mut next = first.next_offset;
        found.extend(first.strings);
        while let Some(offset) = next {
            let page = page_at(offset)?;
            found.extend(page.strings);
            next = page.next_offset;
        }
        Ok(found)
    }

    pub fn ensure_strings(&self) -> Result<Rc<Vec<StringRow>>> {
        let index = self.ensure_string_index()?;
        let query = StringQuery::default();
        let mut all = Vec::with_capacity(index.metadata.coverage.strings);
        let mut offset = 0usize;
        let loaded: Option<LoadedStrings> =
            strings::load(&self.store_root, &self.binary_id, &index.index_id)?;
        loop {
            let page = match &loaded {
                Some(loaded) => loaded.page(&query, offset, strings::MAX_STRING_PAGE)?,
                None => strings::page(
                    &self.store_root,
                    &self.binary_id,
                    &index.index_id,
                    &query,
                    offset,
                    strings::MAX_STRING_PAGE,
                )?,
            };
            all.extend(page.strings);
            match page.next_offset {
                Some(next) => offset = next,
                None => break,
            }
        }
        Ok(Rc::new(all))
    }

    pub fn load_annotations(&self) -> Option<Arc<AnnotationSet>> {
        if let Some(set) = &self.request.borrow().annotations {
            return Some(Arc::clone(set));
        }
        let set = annotations::load(&self.store_root, &self.binary_id).ok()?;
        let mut scope = self.request.borrow_mut();
        if scope.active {
            scope.annotations = Some(Arc::clone(&set));
        }
        Some(set)
    }

    pub fn user_name_at(&self, addr: u64) -> Option<String> {
        let annots = self.load_annotations()?;
        saved_name(&annots, addr).map(str::to_owned)
    }

    pub fn pseudocode_needs_saved_route(&self, entry: u64) -> bool {
        let Ok(index) = self.ensure_fn_index() else {
            return true;
        };
        if index.at_entry(entry).is_none() {
            return true;
        }
        let Some(set) = self.load_annotations() else {
            return true;
        };
        let prefix = format!("0x{entry:x}/");
        if set.kind(annotations::FUNCTION_NAME).next().is_some()
            || set.kind(annotations::GLOBAL_NAME).next().is_some()
            || set
                .prefixed(annotations::VARIABLE_NAME, &prefix)
                .next()
                .is_some()
            || set.kind(annotations::ADDRESS_COMMENT).next().is_some()
            || zword::types::present::has_types(&set)
        {
            return true;
        }
        self.library_applied()
    }

    fn library_applied(&self) -> bool {
        if let Some(applied) = self.request.borrow().library_applied {
            return applied;
        }
        let applied = !matches!(
            zword::libsig::present::load(&self.store_root, &self.binary_id),
            Ok(None)
        );
        let mut scope = self.request.borrow_mut();
        if scope.active {
            scope.library_applied = Some(applied);
        }
        applied
    }

    pub fn apply_annotation(&self, edits: &[Edit]) -> Result<()> {
        let opts = WriteOptions {
            by: AnnotSource::User,
            author: Some("zwordsql"),
            expected_revision: None,
        };
        let applied = annotations::apply(&self.store_root, &self.binary_id, edits, &opts);
        self.after_write();
        match applied? {
            annotations::Applied::Applied { .. } | annotations::Applied::Unchanged { .. } => Ok(()),
            annotations::Applied::Rejected { errors, .. } => bail!(
                "{}",
                errors
                    .iter()
                    .map(|e| e.message.as_str())
                    .collect::<Vec<_>>()
                    .join("; ")
            ),
            annotations::Applied::Conflict { revision, expected } => {
                bail!("annotations changed (revision {revision}, expected {expected}); retry")
            }
        }
    }

    pub fn ensure_callee_names(&self) -> Arc<CalleeNames> {
        let _ = self.ensure_fn_index();
        callees::for_binary(&self.store_root, &self.binary_id, Some(&self.image))
    }

    pub fn ensure_class_model(&self) -> Result<Arc<ClassModel>> {
        let idx = self.ensure_fn_index()?;
        let qr = self.ensure_quick_refs().ok();
        Ok(classes::model_for(
            &self.binary_id,
            &self.image,
            &idx,
            qr.as_deref(),
        ))
    }

    pub fn display_func_name(
        &self,
        idx: &FunctionIndex,
        annots: Option<&AnnotationSet>,
        addr: u64,
    ) -> String {
        if let Some(name) = annots.and_then(|a| {
            a.function_name(addr).or_else(|| {
                typed_name(a, addr)
                    .filter(|(_, kind)| *kind == "signature")
                    .map(|(n, _)| n)
            })
        }) {
            return name.to_owned();
        }
        if let Some(f) = idx.at_entry(addr)
            && let Some(n) = idx.function_name(&f)
        {
            return n.name.to_owned();
        }
        format!("sub_{addr:x}")
    }

    pub fn name_at(&self, addr: u64) -> Option<String> {
        let annots = self.load_annotations();
        if let Some(name) = annots.as_deref().and_then(|a| saved_name(a, addr)) {
            return Some(name.to_owned());
        }
        let idx = self.ensure_fn_index().ok()?;
        if let Some(f) = idx.at_entry(addr)
            && let Some(n) = idx.function_name(&f)
        {
            return Some(n.name.to_owned());
        }
        if let Some(n) = idx.import_at(addr) {
            return Some(n.name.to_owned());
        }
        None
    }

    pub fn containing_func(&self, addr: u64) -> Option<(u64, String)> {
        let idx = self.ensure_fn_index().ok()?;
        let annots = self.load_annotations();
        match idx.containing(addr) {
            Containing::Inside(f) => {
                let name = self.display_func_name(&idx, annots.as_deref(), f.address);
                Some((f.address, name))
            }
            _ => None,
        }
    }

    pub fn has_code_at(&self, addr: u64) -> bool {
        self.image.is_executable_address(addr)
    }

    pub fn require_code_at(&self, addr: u64) -> Result<()> {
        if self.has_code_at(addr) {
            Ok(())
        } else {
            Err(NothingAt(format!(
                "0x{addr:x} is not in file-backed executable memory"
            ))
            .into())
        }
    }

    pub fn has_bytes_at(&self, addr: u64) -> bool {
        self.image.info.segments.iter().any(|s| {
            let backed = s.file_size.min(s.memory_size);
            s.readable && addr >= s.address && addr - s.address < backed
        })
    }

    pub fn require_in_binary(&self, addr: u64) -> Result<()> {
        let inside = self
            .image
            .info
            .segments
            .iter()
            .any(|s| addr >= s.address && addr - s.address < s.memory_size);
        if !inside {
            bail!("0x{addr:x} is not in the binary: no segment contains it");
        }
        Ok(())
    }

    pub fn analyze_func(&self, entry: u64) -> Result<Rc<FunctionGraph>> {
        self.require_code_at(entry)?;
        const MAX_INSTRUCTIONS: usize = 65_536;
        const MAX_BLOCKS: usize = 4_096;
        let limits = Limits {
            max_instructions: MAX_INSTRUCTIONS,
            max_blocks: MAX_BLOCKS,
        };
        match analysis::analyze_function(&self.image, entry, limits) {
            Ok(graph) => Ok(Rc::new(graph)),
            Err(refused) if self.index_arm_mode(entry) => self
                .graph_in_index_mode(entry, MAX_INSTRUCTIONS, MAX_BLOCKS)
                .map(Rc::new)
                .with_context(|| format!("{refused}")),
            Err(refused) => Err(refused),
        }
    }

    fn index_arm_mode(&self, entry: u64) -> bool {
        self.ensure_fn_index()
            .ok()
            .and_then(|index| index.at_entry(entry))
            .is_some_and(|f| f.arm_mode().is_some())
    }

    fn graph_in_index_mode(
        &self,
        entry: u64,
        max_instructions: usize,
        max_blocks: usize,
    ) -> Result<FunctionGraph> {
        let artifact = self.route_graph_artifact(entry)?;
        store::load_function_graph(
            &self.store_root,
            &self.binary_id,
            entry,
            Some(&artifact),
            max_instructions,
            max_blocks,
        )
        .map(|(graph, _)| graph)
    }

    fn route_graph_artifact(&self, entry: u64) -> Result<String> {
        self.route_artifact(entry, "graph")
    }

    pub fn route_decompilation_artifact(&self, entry: u64) -> Result<String> {
        self.route_artifact(entry, "decompilation")
    }

    fn route_artifact(&self, entry: u64, part: &str) -> Result<String> {
        let answer = self.with_session(|session| {
            let opts = DecompileOptions {
                offset: 0,
                max_bytes: 4096,
                with_evidence: false,
                compact_evidence: false,
                assume_entry: false,
                tables_first: false,
            };
            onecall::decompile(session, &Subject::Address(entry), opts)
        })?;
        if let Some(message) = zword_refusal(&answer) {
            bail!("{message}");
        }
        answer[part]["artifact_id"]
            .as_str()
            .map(str::to_owned)
            .with_context(|| format!("Zword's decompile answer names no {part} artifact"))
    }

    pub fn pipeline_func(&self, entry: u64) -> Result<Rc<PipelineOutput>> {
        let graph = self.analyze_func(entry)?;
        let callees = self.ensure_callee_names();
        Ok(Rc::new(pipeline::run_with(
            &graph,
            &PipelineContext::current(),
            callees.as_ref(),
        )))
    }

    pub fn ssa_func(&self, entry: u64) -> Result<Rc<FunctionSsa>> {
        let out = self.pipeline_func(entry)?;
        Ok(Rc::new(ssa::build_ssa(&out.ir)))
    }

    pub fn pseudocode_lines(
        &self,
        addr: u64,
    ) -> Result<std::result::Result<Vec<PseudoLine>, serde_json::Value>> {
        self.require_code_at(addr)?;
        if !self.pseudocode_needs_saved_route(addr) {
            let out = self.pipeline_func(addr)?;
            return Ok(Ok(out
                .decompilation
                .lines
                .iter()
                .map(|l| PseudoLine {
                    text: l.text.clone(),
                    addr: l.source.as_ref().map(|s| s.address),
                    bytes: l
                        .source
                        .as_ref()
                        .map(|s| s.bytes.clone())
                        .unwrap_or_default(),
                })
                .collect()));
        }
        let mut lines = Vec::new();
        let mut offset = 0usize;
        loop {
            let page = self.decompile_page(addr, offset)?;
            let Some(rows) = page.get("lines").and_then(|v| v.as_array()) else {
                return Ok(match page.get("pseudocode").and_then(|v| v.as_str()) {
                    Some(text) if offset == 0 => Ok(text
                        .lines()
                        .map(|t| PseudoLine {
                            text: t.to_owned(),
                            addr: None,
                            bytes: String::new(),
                        })
                        .collect()),
                    _ if offset > 0 => Ok(lines),
                    _ => Err(page),
                });
            };
            for row in rows {
                let source = row.get("source");
                lines.push(PseudoLine {
                    text: row
                        .get("annotated_text")
                        .or_else(|| row.get("text"))
                        .and_then(|v| v.as_str())
                        .unwrap_or("")
                        .to_owned(),
                    addr: source
                        .and_then(|s| s.get("address"))
                        .and_then(|v| v.as_str())
                        .and_then(|s| u64::from_str_radix(s.trim_start_matches("0x"), 16).ok()),
                    bytes: source
                        .and_then(|s| s.get("bytes"))
                        .and_then(|v| v.as_str())
                        .unwrap_or("")
                        .to_owned(),
                });
            }
            match page.get("next_offset").and_then(|v| v.as_u64()) {
                Some(next) if next as usize > offset => offset = next as usize,
                _ => return Ok(Ok(lines)),
            }
        }
    }

    pub fn partial_reasons(&self, entry: u64) -> Result<serde_json::Value> {
        self.require_code_at(entry)?;
        let answer = self.with_session(|session| {
            let opts = DecompileOptions {
                offset: 0,
                max_bytes: 4096,
                with_evidence: false,
                compact_evidence: false,
                assume_entry: false,
                tables_first: false,
            };
            let raw = onecall::decompile(session, &Subject::Address(entry), opts)?;
            Ok(annotations::present::finish_in(
                session,
                raw,
                Some(4096),
                true,
                |v| v,
            ))
        })?;
        Ok(read_answer(answer)?["partial_reasons"].take())
    }

    fn decompile_page(&self, entry: u64, offset: usize) -> Result<serde_json::Value> {
        self.with_session(|session| {
            let opts = DecompileOptions {
                offset,
                max_bytes: 1024 * 1024,
                with_evidence: true,
                compact_evidence: false,
                assume_entry: false,
                tables_first: false,
            };
            let raw = onecall::decompile(session, &Subject::Address(entry), opts)?;
            Ok(annotations::present::finish_in(
                session,
                raw,
                Some(1024 * 1024),
                true,
                |v| v,
            ))
        })
    }
}

pub fn typed_name(annots: &AnnotationSet, addr: u64) -> Option<(&str, &'static str)> {
    let key = annotations::address_key(addr);
    let named = |kind: &str| {
        annots
            .get(kind, &key)
            .and_then(|e| e.value["name"].as_str())
            .filter(|n| !n.is_empty())
    };
    named(type_store::SIGNATURE)
        .map(|n| (n, "signature"))
        .or_else(|| named(type_store::GLOBAL).map(|n| (n, "typed_global")))
}

pub fn saved_name(annots: &AnnotationSet, addr: u64) -> Option<&str> {
    annots
        .function_name(addr)
        .or_else(|| annots.global_name(addr))
        .or_else(|| typed_name(annots, addr).map(|(n, _)| n))
}

pub fn zword_refusal(answer: &serde_json::Value) -> Option<String> {
    refusal(answer).map(|(_, message)| message)
}

pub fn read_answer(answer: serde_json::Value) -> Result<serde_json::Value> {
    match refusal(&answer) {
        None => Ok(answer),
        Some(("not_found" | "unsupported", message)) => Err(NothingAt(message).into()),
        Some((_, message)) => bail!("{message}"),
    }
}

fn refusal(answer: &serde_json::Value) -> Option<(&str, String)> {
    let status = answer.get("status").and_then(|s| s.as_str())?;
    if !matches!(
        status,
        "rejected"
            | "failed"
            | "conflict"
            | "unsupported"
            | "not_found"
            | "invalid"
            | "no_sets"
            | "busy"
    ) {
        return None;
    }
    let mut errors: Vec<String> = answer
        .get("errors")
        .and_then(|e| e.as_array())
        .into_iter()
        .flatten()
        .filter_map(|e| e.get("message").and_then(|m| m.as_str()).map(str::to_owned))
        .collect();
    errors.extend(
        answer
            .get("refused")
            .and_then(|r| r.as_array())
            .into_iter()
            .flatten()
            .filter_map(|r| {
                let reason = r.get("reason").and_then(|m| m.as_str())?;
                Some(match r.get("address").and_then(|a| a.as_str()) {
                    Some(address) => format!("{address}: {reason}"),
                    None => reason.to_owned(),
                })
            }),
    );
    let message = match (
        answer.get("message").and_then(|m| m.as_str()),
        errors.is_empty(),
    ) {
        (Some(m), true) => m.to_owned(),
        (Some(m), false) => format!("{m} ({})", errors.join("; ")),
        (None, false) => errors.join("; "),
        (None, true) => answer.to_string(),
    };
    Some((status, format!("{status}: {message}")))
}

pub struct PseudoLine {
    pub text: String,
    pub addr: Option<u64>,
    pub bytes: String,
}

fn firmware_args(selector: &str) -> Result<Option<FirmwareArgs>> {
    let options = match selector.strip_prefix("firmware") {
        Some("") => "",
        Some(rest) => match rest.strip_prefix(':') {
            Some(options) => options,
            None => return Ok(None),
        },
        None => return Ok(None),
    };
    let mut args = FirmwareArgs::default();
    for option in options.split(',').map(str::trim).filter(|o| !o.is_empty()) {
        let (key, value) = match option.split_once('=') {
            Some((key, value)) => (key.trim(), Some(value.trim().to_owned())),
            None => (option, None),
        };
        match (key, value) {
            ("arch", Some(v)) => args.arch = Some(v),
            ("base", Some(v)) => args.base = Some(v),
            ("entry", Some(v)) => args.entry.push(v),
            ("map", Some(v)) => args.map.push(v),
            ("code", Some(v)) => args.code.push(v),
            ("abi", Some(v)) => args.abi = Some(v),
            ("child", Some(v)) => {
                args.child = Some(
                    v.parse()
                        .with_context(|| format!("invalid firmware child `{v}`"))?,
                )
            }
            ("vectors", None) => args.vectors = true,
            _ => bail!(
                "unknown firmware option `{option}`: use arch=, base=, entry=, map=, code=, vectors, abi=, child="
            ),
        }
    }
    Ok(Some(args))
}

fn open_selected_image(
    store_root: &Path,
    snapshot: &Path,
    selector: Option<&str>,
) -> Result<Image> {
    if let Some(sel) = selector.filter(|s| firmware_args(s).ok().flatten().is_none()) {
        if let Some(rest) = sel.strip_prefix("slice:") {
            let idx: usize = rest
                .parse()
                .with_context(|| format!("invalid slice index `{rest}`"))?;
            let (img, _) = Image::open_macho_slice(snapshot, idx)?;
            return Ok(img);
        }
        if let Some(rest) = sel.strip_prefix("fileset:") {
            let ord: usize = rest
                .parse()
                .with_context(|| format!("invalid fileset ordinal `{rest}`"))?;
            return Image::open_fileset_image(snapshot, ord);
        }
        if let Some(rest) = sel.strip_prefix("dyld:") {
            let idx: u64 = rest
                .parse()
                .with_context(|| format!("invalid dyld image index `{rest}`"))?;
            return Image::open_dyld_image(snapshot, idx, &[]);
        }
        if let Ok(idx) = sel.parse::<usize>() {
            if let Ok((img, _)) = Image::open_macho_slice(snapshot, idx) {
                return Ok(img);
            }
            if let Ok(img) = Image::open_fileset_image(snapshot, idx) {
                return Ok(img);
            }
        }
    }
    let opened = lookup::open_image(snapshot, |p| ImageSource::resolve_in_store(store_root, p))?;
    match opened {
        OpenedImage::Image(img) => Ok(*img),
        OpenedImage::Unsupported(msg) => bail!("unsupported image: {msg}"),
    }
}
