// Copyright (c) 2024-2026 Elias Bachaalany
// SPDX-License-Identifier: LicenseRef-Human-Origin-Source-1.0
//
// This file is licensed under the Human-Origin Source License v1.0.
// See LICENSE.

use std::rc::Rc;

use anyhow::Result;
use libxsql::{Database, cached_table};
use zword::classes::SlotTarget;
use zword::function_index::evidence;
use zword::macho_fixups::FixupTarget;
use zword::macho_meta_query;

use crate::context::ZwordContext;

#[derive(Clone)]
struct CppClassRow {
    class_idx: i32,
    name: String,
    raw_name: String,
    abi: String,
    source: String,
    kind: String,
    type_info_addr: i64,
    vtable_count: i32,
    base_count: i32,
}

#[derive(Clone)]
struct CppBaseRow {
    class_name: String,
    base_name: String,
    offset: i64,
    is_virtual: i32,
    is_public: i32,
    is_direct: i32,
    evidence_addr: i64,
}

#[derive(Clone)]
struct CppVtableRow {
    vtable_addr: i64,
    class_name: String,
    subobject_offset: i64,
    slot_count: i32,
    end_reason: String,
    source: String,
    store_count: i32,
}

#[derive(Clone)]
struct CppVtableSlotRow {
    vtable_addr: i64,
    class_name: String,
    slot_idx: i32,
    target_addr: i64,
    target_name: String,
    kind: String,
}

#[derive(Clone)]
struct ObjcClassRow {
    name: String,
    superclass: String,
    addr: i64,
    method_count: i32,
    ivar_count: i32,
}

#[derive(Clone)]
struct ObjcMethodRow {
    class_name: String,
    selector: String,
    types: String,
    imp_addr: i64,
    is_class_method: i32,
}

#[derive(Clone)]
struct SwiftTypeRow {
    name: String,
    kind: String,
    addr: i64,
    field_count: i32,
    method_count: i32,
}

#[derive(Clone)]
struct GoFuncRow {
    addr: i64,
    end_addr: i64,
    size: i64,
    name: String,
}

#[derive(Clone)]
struct MachoFixupRow {
    slot_addr: i64,
    kind: String,
    target_addr: i64,
    symbol: String,
    addend: i64,
}

fn load_macho_meta(
    ctx: &ZwordContext,
) -> Option<std::sync::Arc<std::result::Result<Option<macho_meta_query::ImageMetadata>, String>>> {
    if ctx.image.info.format != "macho" {
        return None;
    }
    Some(macho_meta_query::for_binary(&ctx.binary_id, &ctx.image))
}

pub fn register(db: &mut Database, ctx: Rc<ZwordContext>) -> Result<()> {
    let cls_def = cached_table::<CppClassRow>("cpp_classes")
        .no_shared_cache()
        .cache_builder({
            let c = Rc::clone(&ctx);
            move |cache| {
                let Ok(model) = c.ensure_class_model() else {
                    return;
                };
                let abi = format!("{:?}", model.abi).to_lowercase();
                for (i, cls) in model.classes.iter().enumerate() {
                    cache.push(CppClassRow {
                        class_idx: i as i32,
                        name: cls.name.clone(),
                        raw_name: cls.raw_name.clone().unwrap_or_default(),
                        abi: abi.clone(),
                        source: format!("{:?}", cls.source).to_lowercase(),
                        kind: cls.kind.unwrap_or("").to_owned(),
                        type_info_addr: cls.type_info.unwrap_or(0) as i64,
                        vtable_count: cls.vtables.len() as i32,
                        base_count: cls.bases.len() as i32,
                    });
                }
            }
        })
        .column_int("class_idx", |r| r.class_idx)
        .column_text("name", |r| r.name.clone())
        .column_text("raw_name", |r| r.raw_name.clone())
        .column_text("abi", |r| r.abi.clone())
        .column_text("source", |r| r.source.clone())
        .column_text("kind", |r| r.kind.clone())
        .column_i64("type_info_addr", |r| r.type_info_addr)
        .column_int("vtable_count", |r| r.vtable_count)
        .column_int("base_count", |r| r.base_count)
        .index_on("type_info_addr", |r| r.type_info_addr)
        .build()?;
    db.register_and_create_cached_table(&cls_def)?;

    let bases_def = cached_table::<CppBaseRow>("cpp_bases")
        .no_shared_cache()
        .cache_builder({
            let c = Rc::clone(&ctx);
            move |cache| {
                let Ok(model) = c.ensure_class_model() else {
                    return;
                };
                for cls in &model.classes {
                    for b in &cls.bases {
                        cache.push(CppBaseRow {
                            class_name: cls.name.clone(),
                            base_name: b.name.clone(),
                            offset: b.offset,
                            is_virtual: i32::from(b.virtual_base),
                            is_public: i32::from(b.public),
                            is_direct: i32::from(b.direct),
                            evidence_addr: b.evidence as i64,
                        });
                    }
                }
            }
        })
        .column_text("class_name", |r| r.class_name.clone())
        .column_text("base_name", |r| r.base_name.clone())
        .column_i64("offset", |r| r.offset)
        .column_int("is_virtual", |r| r.is_virtual)
        .column_int("is_public", |r| r.is_public)
        .column_int("is_direct", |r| r.is_direct)
        .column_i64("evidence_addr", |r| r.evidence_addr)
        .build()?;
    db.register_and_create_cached_table(&bases_def)?;

    let vt_def = cached_table::<CppVtableRow>("cpp_vtables")
        .no_shared_cache()
        .cache_builder({
            let c = Rc::clone(&ctx);
            move |cache| {
                let Ok(model) = c.ensure_class_model() else {
                    return;
                };
                for vt in &model.vtables {
                    cache.push(CppVtableRow {
                        vtable_addr: vt.address as i64,
                        class_name: vt.class_name(&model).into_owned(),
                        subobject_offset: vt.offset,
                        slot_count: vt.slots.len() as i32,
                        end_reason: vt.end.to_owned(),
                        source: format!("{:?}", vt.source).to_lowercase(),
                        store_count: vt.stores.len() as i32,
                    });
                }
            }
        })
        .column_i64("vtable_addr", |r| r.vtable_addr)
        .column_text("class_name", |r| r.class_name.clone())
        .column_i64("subobject_offset", |r| r.subobject_offset)
        .column_int("slot_count", |r| r.slot_count)
        .column_text("end_reason", |r| r.end_reason.clone())
        .column_text("source", |r| r.source.clone())
        .column_int("store_count", |r| r.store_count)
        .index_on("vtable_addr", |r| r.vtable_addr)
        .build()?;
    db.register_and_create_cached_table(&vt_def)?;

    let vts_def = cached_table::<CppVtableSlotRow>("cpp_vtable_slots")
        .no_shared_cache()
        .cache_builder({
            let c = Rc::clone(&ctx);
            move |cache| {
                let Ok(model) = c.ensure_class_model() else {
                    return;
                };
                for vt in &model.vtables {
                    let cname = vt.class_name(&model).into_owned();
                    for (idx, slot) in vt.slots.iter().enumerate() {
                        let (target_addr, target_name, kind) = match slot {
                            SlotTarget::Code(a) => {
                                let nm = c.name_at(*a).unwrap_or_else(|| format!("sub_{a:x}"));
                                (*a as i64, nm, "code")
                            }
                            SlotTarget::Import(sym) => (0, sym.clone(), "import"),
                            SlotTarget::Null => (0, String::new(), "null"),
                        };
                        cache.push(CppVtableSlotRow {
                            vtable_addr: vt.address as i64,
                            class_name: cname.clone(),
                            slot_idx: idx as i32,
                            target_addr,
                            target_name,
                            kind: kind.to_owned(),
                        });
                    }
                }
            }
        })
        .column_i64("vtable_addr", |r| r.vtable_addr)
        .column_text("class_name", |r| r.class_name.clone())
        .column_int("slot_idx", |r| r.slot_idx)
        .column_i64("target_addr", |r| r.target_addr)
        .column_text("target_name", |r| r.target_name.clone())
        .column_text("kind", |r| r.kind.clone())
        .index_on("vtable_addr", |r| r.vtable_addr)
        .index_on("target_addr", |r| r.target_addr)
        .build()?;
    db.register_and_create_cached_table(&vts_def)?;

    let objc_cls_def = cached_table::<ObjcClassRow>("objc_classes")
        .no_shared_cache()
        .cache_builder({
            let c = Rc::clone(&ctx);
            move |cache| {
                let Some(arc) = load_macho_meta(&c) else {
                    return;
                };
                let Ok(Some(md)) = arc.as_ref() else {
                    return;
                };
                for cls in &md.objc.classes {
                    cache.push(ObjcClassRow {
                        name: cls.name.clone().unwrap_or_default(),
                        superclass: cls.superclass.name().unwrap_or("").to_owned(),
                        addr: cls.address as i64,
                        method_count: (cls.methods.instance.len() + cls.methods.class.len()) as i32,
                        ivar_count: cls.ivars.len() as i32,
                    });
                }
            }
        })
        .column_text("name", |r| r.name.clone())
        .column_text("superclass", |r| r.superclass.clone())
        .column_i64("addr", |r| r.addr)
        .column_int("method_count", |r| r.method_count)
        .column_int("ivar_count", |r| r.ivar_count)
        .index_on("addr", |r| r.addr)
        .build()?;
    db.register_and_create_cached_table(&objc_cls_def)?;

    let objc_meth_def = cached_table::<ObjcMethodRow>("objc_methods")
        .no_shared_cache()
        .cache_builder({
            let c = Rc::clone(&ctx);
            move |cache| {
                let Some(arc) = load_macho_meta(&c) else {
                    return;
                };
                let Ok(Some(md)) = arc.as_ref() else {
                    return;
                };
                for cls in &md.objc.classes {
                    let cname = cls.name.clone().unwrap_or_default();
                    for m in &cls.methods.instance {
                        cache.push(ObjcMethodRow {
                            class_name: cname.clone(),
                            selector: m.selector.clone(),
                            types: m.types.clone().unwrap_or_default(),
                            imp_addr: m.imp.unwrap_or(0) as i64,
                            is_class_method: 0,
                        });
                    }
                    for m in &cls.methods.class {
                        cache.push(ObjcMethodRow {
                            class_name: cname.clone(),
                            selector: m.selector.clone(),
                            types: m.types.clone().unwrap_or_default(),
                            imp_addr: m.imp.unwrap_or(0) as i64,
                            is_class_method: 1,
                        });
                    }
                }
            }
        })
        .column_text("class_name", |r| r.class_name.clone())
        .column_text("selector", |r| r.selector.clone())
        .column_text("types", |r| r.types.clone())
        .column_i64("imp_addr", |r| r.imp_addr)
        .column_int("is_class_method", |r| r.is_class_method)
        .index_on("imp_addr", |r| r.imp_addr)
        .build()?;
    db.register_and_create_cached_table(&objc_meth_def)?;

    let swift_def = cached_table::<SwiftTypeRow>("swift_types")
        .no_shared_cache()
        .cache_builder({
            let c = Rc::clone(&ctx);
            move |cache| {
                let Some(arc) = load_macho_meta(&c) else {
                    return;
                };
                let Ok(Some(md)) = arc.as_ref() else {
                    return;
                };
                for t in &md.swift.types {
                    cache.push(SwiftTypeRow {
                        name: t
                            .qualified_name
                            .clone()
                            .or_else(|| t.name.clone())
                            .unwrap_or_default(),
                        kind: t.kind.to_owned(),
                        addr: t.address as i64,
                        field_count: t.fields.len() as i32,
                        method_count: t.vtable.len() as i32,
                    });
                }
            }
        })
        .column_text("name", |r| r.name.clone())
        .column_text("kind", |r| r.kind.clone())
        .column_i64("addr", |r| r.addr)
        .column_int("field_count", |r| r.field_count)
        .column_int("method_count", |r| r.method_count)
        .index_on("addr", |r| r.addr)
        .build()?;
    db.register_and_create_cached_table(&swift_def)?;

    let go_def = cached_table::<GoFuncRow>("go_funcs")
        .no_shared_cache()
        .cache_builder({
            let c = Rc::clone(&ctx);
            move |cache| {
                let Ok(idx) = c.ensure_fn_index() else {
                    return;
                };
                let annots = c.load_annotations();
                for i in 0..idx.len() {
                    let f = idx.function(i);
                    if f.has_evidence(evidence::GO_RUNTIME) {
                        cache.push(GoFuncRow {
                            addr: f.address as i64,
                            end_addr: f.end as i64,
                            size: f.end.saturating_sub(f.address) as i64,
                            name: c.display_func_name(&idx, annots.as_deref(), f.address),
                        });
                    }
                }
            }
        })
        .column_i64("addr", |r| r.addr)
        .column_i64("end_addr", |r| r.end_addr)
        .column_i64("size", |r| r.size)
        .column_text("name", |r| r.name.clone())
        .index_on("addr", |r| r.addr)
        .build()?;
    db.register_and_create_cached_table(&go_def)?;

    let fx_def = cached_table::<MachoFixupRow>("macho_fixups")
        .no_shared_cache()
        .cache_builder({
            let c = Rc::clone(&ctx);
            move |cache| {
                let Some(table) = c.image.macho_fixups() else {
                    return;
                };
                for fx in table.fixups.iter().take(100_000) {
                    let (kind, target_addr, symbol, addend) = match &fx.target {
                        FixupTarget::Rebase { target, .. } => {
                            ("rebase", *target as i64, String::new(), 0)
                        }
                        FixupTarget::Bind { import, addend } => {
                            let sym = table
                                .imports
                                .get(*import as usize)
                                .and_then(|i| i.name.clone())
                                .unwrap_or_default();
                            ("bind", 0, sym, *addend)
                        }
                        FixupTarget::OtherImage { offset, .. } => {
                            ("other_image", *offset as i64, String::new(), 0)
                        }
                        FixupTarget::NonPointer { value } => {
                            ("non_pointer", *value as i64, String::new(), 0)
                        }
                    };
                    cache.push(MachoFixupRow {
                        slot_addr: fx.location as i64,
                        kind: kind.to_owned(),
                        target_addr,
                        symbol,
                        addend,
                    });
                }
            }
        })
        .column_i64("slot_addr", |r| r.slot_addr)
        .column_text("kind", |r| r.kind.clone())
        .column_i64("target_addr", |r| r.target_addr)
        .column_text("symbol", |r| r.symbol.clone())
        .column_i64("addend", |r| r.addend)
        .index_on("slot_addr", |r| r.slot_addr)
        .build()?;
    db.register_and_create_cached_table(&fx_def)?;

    Ok(())
}
