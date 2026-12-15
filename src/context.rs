// Copyright (c) 2024-2026 Elias Bachaalany
// SPDX-License-Identifier: LicenseRef-Human-Origin-Source-1.0
//
// This file is licensed under the Human-Origin Source License v1.0.
// See LICENSE.

use std::cell::RefCell;
use std::collections::HashMap;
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
use zword::function_index::{self, Containing, FunctionIndex, Stored as FnStored};
use zword::image::Image;
use zword::lookup::{self, OpenedImage};
use zword::native_view::ImageSource;
use zword::onecall::{self, Budget, DecompileOptions, IndexCache, Session, Subject};
use zword::quick_refs::{self, BuildOutcome, QuickRefs, Stored as RefStored};
use zword::ssa::{self, FunctionSsa};
use zword::store;
use zword::strings::{self, LoadedIndex as LoadedStrings, StringBuild, StringQuery, StringRow};

pub struct ZwordContext {
    pub input_path: PathBuf,
    pub store_root: PathBuf,
    pub binary_id: String,
    pub snapshot: PathBuf,
    pub image_selector: Option<String>,
    pub image: Image,
    pub open_ms: u128,
    pub diff_old: Option<Rc<ZwordContext>>,
    index_cache: IndexCache,
    fn_index: RefCell<Option<Arc<FunctionIndex>>>,
    quick_refs: RefCell<Option<Arc<QuickRefs>>>,
    strings_rows: RefCell<Option<Rc<Vec<StringRow>>>>,
    annotations_cache: RefCell<Option<Arc<AnnotationSet>>>,
    callee_names: RefCell<Option<Arc<CalleeNames>>>,
    class_model: RefCell<Option<Arc<ClassModel>>>,
    graph_cache: RefCell<HashMap<u64, Rc<FunctionGraph>>>,
    pipeline_cache: RefCell<HashMap<u64, Rc<PipelineOutput>>>,
    ssa_cache: RefCell<HashMap<u64, Rc<FunctionSsa>>>,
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
        let snapshot = match target.snapshot {
            Some(p) => p,
            None => store::open_snapshot(store_root, &target.binary_id)?,
        };

        let image = open_selected_image(store_root, &snapshot, image_selector)?;

        Ok(Self {
            input_path: canonical,
            store_root: store_root.to_path_buf(),
            binary_id: target.binary_id,
            snapshot,
            image_selector: image_selector.map(str::to_owned),
            image,
            open_ms: t0.elapsed().as_millis(),
            diff_old: None,
            index_cache: IndexCache::default(),
            fn_index: RefCell::new(None),
            quick_refs: RefCell::new(None),
            strings_rows: RefCell::new(None),
            annotations_cache: RefCell::new(None),
            callee_names: RefCell::new(None),
            class_model: RefCell::new(None),
            graph_cache: RefCell::new(HashMap::new()),
            pipeline_cache: RefCell::new(HashMap::new()),
            ssa_cache: RefCell::new(HashMap::new()),
        })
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
        session.cache = Some(&self.index_cache);
        session.budget = Budget::unbounded();
        f(&session)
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
        if let Some(idx) = self.fn_index.borrow().as_ref() {
            return Ok(Arc::clone(idx));
        }
        let idx = match function_index::load(&self.store_root, &self.binary_id)? {
            FnStored::Ready(idx) => Arc::new(idx),
            _ => Arc::new(function_index::build(
                &self.store_root,
                &self.binary_id,
                &self.snapshot,
                &self.image,
            )?),
        };
        *self.fn_index.borrow_mut() = Some(Arc::clone(&idx));
        Ok(idx)
    }

    pub fn invalidate_fn_index(&self) {
        *self.fn_index.borrow_mut() = None;
        *self.quick_refs.borrow_mut() = None;
        *self.callee_names.borrow_mut() = None;
        *self.class_model.borrow_mut() = None;
    }

    pub fn ensure_quick_refs(&self) -> Result<Arc<QuickRefs>> {
        if let Some(qr) = self.quick_refs.borrow().as_ref() {
            return Ok(Arc::clone(qr));
        }
        let fn_idx = self.ensure_fn_index()?;
        let qr = match quick_refs::load(&self.store_root, &self.binary_id, fn_idx.index_id())? {
            RefStored::Ready(qr) => Arc::new(qr),
            _ => match quick_refs::build(
                &self.store_root,
                &self.binary_id,
                &self.snapshot,
                &self.image,
                &fn_idx,
                None,
                &|_| {},
            )? {
                BuildOutcome::Ready(qr) => Arc::new(qr),
                BuildOutcome::Preparing { .. } => {
                    bail!("quick_refs build returned Preparing unexpectedly")
                }
            },
        };
        *self.quick_refs.borrow_mut() = Some(Arc::clone(&qr));
        Ok(qr)
    }

    pub fn ensure_strings(&self) -> Result<Rc<Vec<StringRow>>> {
        if let Some(rows) = self.strings_rows.borrow().as_ref() {
            return Ok(Rc::clone(rows));
        }
        let index_id = match strings::find_index(&self.store_root, &self.binary_id)? {
            Some(idx) => idx.index_id,
            None => match strings::build_with_snapshot(
                &self.store_root,
                &self.binary_id,
                &self.snapshot,
            )? {
                StringBuild::Built(idx) => idx.index_id,
                StringBuild::Unsupported(u) => bail!("strings unsupported: {}", u.message),
            },
        };
        let loaded: LoadedStrings = strings::load(&self.store_root, &self.binary_id, &index_id)?
            .context("string index missing after build")?;
        let mut all = Vec::new();
        let query = StringQuery::default();
        let mut offset = 0usize;
        loop {
            let page = loaded.page(&query, offset, strings::MAX_STRING_PAGE)?;
            all.extend(page.strings);
            match page.next_offset {
                Some(next) => offset = next,
                None => break,
            }
        }
        let rc = Rc::new(all);
        *self.strings_rows.borrow_mut() = Some(Rc::clone(&rc));
        Ok(rc)
    }

    pub fn load_annotations(&self) -> Option<Arc<AnnotationSet>> {
        if let Some(cached) = self.annotations_cache.borrow().as_ref() {
            return Some(Arc::clone(cached));
        }
        let loaded = annotations::load(&self.store_root, &self.binary_id).ok()?;
        *self.annotations_cache.borrow_mut() = Some(Arc::clone(&loaded));
        Some(loaded)
    }

    pub fn invalidate_annotations(&self) {
        *self.annotations_cache.borrow_mut() = None;
        *self.callee_names.borrow_mut() = None;
        self.pipeline_cache.borrow_mut().clear();
    }

    pub fn apply_annotation(&self, edits: &[Edit]) -> Result<()> {
        let opts = WriteOptions {
            by: AnnotSource::User,
            author: Some("zwordsql"),
            expected_revision: None,
        };
        annotations::apply(&self.store_root, &self.binary_id, edits, &opts)?;
        self.invalidate_annotations();
        Ok(())
    }

    pub fn ensure_callee_names(&self) -> Arc<CalleeNames> {
        if let Some(cn) = self.callee_names.borrow().as_ref() {
            return Arc::clone(cn);
        }
        let _ = self.ensure_fn_index();
        let cn = callees::for_binary(&self.store_root, &self.binary_id, Some(&self.image));
        *self.callee_names.borrow_mut() = Some(Arc::clone(&cn));
        cn
    }

    pub fn ensure_class_model(&self) -> Result<Arc<ClassModel>> {
        if let Some(m) = self.class_model.borrow().as_ref() {
            return Ok(Arc::clone(m));
        }
        let idx = self.ensure_fn_index()?;
        let qr = self.ensure_quick_refs().ok();
        let m = classes::model_for(&self.binary_id, &self.image, &idx, qr.as_deref());
        *self.class_model.borrow_mut() = Some(Arc::clone(&m));
        Ok(m)
    }

    pub fn display_func_name(
        &self,
        idx: &FunctionIndex,
        annots: Option<&AnnotationSet>,
        addr: u64,
    ) -> String {
        if let Some(name) = annots.and_then(|a| a.function_name(addr)) {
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
        if let Some(name) = annots
            .as_deref()
            .and_then(|a| a.function_name(addr).or_else(|| a.global_name(addr)))
        {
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

    pub fn analyze_func(&self, entry: u64) -> Result<Rc<FunctionGraph>> {
        if let Some(g) = self.graph_cache.borrow().get(&entry) {
            return Ok(Rc::clone(g));
        }
        let limits = Limits {
            max_instructions: 65_536,
            max_blocks: 4_096,
        };
        let graph = Rc::new(analysis::analyze_function(&self.image, entry, limits)?);
        let mut cache = self.graph_cache.borrow_mut();
        if cache.len() >= 256 {
            cache.clear();
        }
        cache.insert(entry, Rc::clone(&graph));
        Ok(graph)
    }

    pub fn pipeline_func(&self, entry: u64) -> Result<Rc<PipelineOutput>> {
        if let Some(out) = self.pipeline_cache.borrow().get(&entry) {
            return Ok(Rc::clone(out));
        }
        let graph = self.analyze_func(entry)?;
        let callees = self.ensure_callee_names();
        let out = Rc::new(pipeline::run_with(
            &graph,
            &PipelineContext::current(),
            callees.as_ref(),
        ));
        let mut cache = self.pipeline_cache.borrow_mut();
        if cache.len() >= 64 {
            cache.clear();
        }
        cache.insert(entry, Rc::clone(&out));
        Ok(out)
    }

    pub fn ssa_func(&self, entry: u64) -> Result<Rc<FunctionSsa>> {
        if let Some(s) = self.ssa_cache.borrow().get(&entry) {
            return Ok(Rc::clone(s));
        }
        let out = self.pipeline_func(entry)?;
        let built = Rc::new(ssa::build_ssa(&out.ir));
        let mut cache = self.ssa_cache.borrow_mut();
        if cache.len() >= 64 {
            cache.clear();
        }
        cache.insert(entry, Rc::clone(&built));
        Ok(built)
    }

    pub fn decompile_func(&self, entry: u64) -> Result<serde_json::Value> {
        self.with_session(|session| {
            let opts = DecompileOptions {
                offset: 0,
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

fn open_selected_image(
    store_root: &Path,
    snapshot: &Path,
    selector: Option<&str>,
) -> Result<Image> {
    if let Some(sel) = selector {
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
