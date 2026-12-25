// Copyright (c) 2024-2026 Elias Bachaalany
// SPDX-License-Identifier: LicenseRef-Human-Origin-Source-1.0
//
// This file is licensed under the Human-Origin Source License v1.0.
// See LICENSE.

use std::rc::Rc;

use anyhow::Result;
use libxsql::{ColumnType, Database, cached_table, set_vtab_error};
use zword::annotations;
use zword::types::{
    builtin,
    c::Resolver,
    layout,
    model::{Abi, DefKind, Ty, TypeDef},
    store as type_store,
    tools::{self as type_tools, Define},
};

use crate::context::{ZwordContext, zword_refusal};

#[derive(Clone)]
struct TypeRow {
    ordinal: i32,
    name: String,
    kind: String,
    size: Option<i64>,
    align: Option<i32>,
    member_count: i32,
    definition: String,
    provenance: String,
}

#[derive(Clone)]
struct TypeMemberRow {
    type_name: String,
    member_idx: i32,
    member_name: String,
    member_type: String,
    offset: i64,
    bit_offset: i32,
    bit_width: i32,
}

#[derive(Clone)]
struct TypeEnumRow {
    type_name: String,
    value_idx: i32,
    name: String,
    value: i64,
}

#[derive(Clone)]
struct TypeFuncArgRow {
    func_addr: i64,
    func_name: String,
    arg_idx: i32,
    arg_name: String,
    arg_type: String,
    calling_conv: Option<String>,
    return_type: String,
}

#[derive(Clone)]
struct AppliedTypeRow {
    addr: i64,
    kind: String,
    target_key: String,
    type_text: String,
    provenance: String,
}

fn format_ty(ty: &Ty) -> String {
    zword::types::c::render(ty, "").trim().to_owned()
}

struct StoredDefs(Vec<TypeDef>);

impl Resolver for StoredDefs {
    fn lookup(&self, kind: DefKind, name: &str) -> Option<TypeDef> {
        self.0
            .iter()
            .find(|d| d.kind == kind && d.name == name)
            .cloned()
    }
}

struct Layout {
    abi: Option<(Abi, builtin::BuiltinResolver)>,
    stored: StoredDefs,
}

impl Layout {
    fn new(ctx: &ZwordContext, defs: &[(TypeDef, String)]) -> Self {
        let config = ctx
            .load_annotations()
            .and_then(|a| type_store::config_of(&a))
            .or_else(|| type_store::abi_for(&ctx.image.info.format, &ctx.image.info.architecture));
        Self {
            abi: config.map(|(abi, platform)| {
                let builtin = builtin::builtin_resolver(platform, &abi);
                (abi, builtin)
            }),
            stored: StoredDefs(defs.iter().map(|(d, _)| d.clone()).collect()),
        }
    }

    fn size_align(&self, def: &TypeDef) -> Option<(u64, u32)> {
        let (abi, builtin) = self.abi.as_ref()?;
        let chain = builtin::Chain {
            first: &self.stored,
            then: builtin,
        };
        let ty = match def.kind {
            DefKind::Typedef => def.target.clone()?,
            kind => Ty::Named {
                kind,
                name: def.name.clone(),
            },
        };
        layout::size_align(&ty, abi, &chain)
    }
}

fn collect_type_defs(ctx: &ZwordContext) -> Vec<(zword::types::model::TypeDef, String)> {
    let Some(annots) = ctx.load_annotations() else {
        return Vec::new();
    };
    let mut defs = Vec::new();
    for kind in [
        DefKind::Struct,
        DefKind::Union,
        DefKind::Enum,
        DefKind::Typedef,
    ] {
        let annot_kind = type_store::def_kind_name(kind);
        for (name, entry) in annots.kind(annot_kind) {
            if let Ok(def) = type_store::def_from_json(kind, name, &entry.value) {
                let prov = type_store::provenance(&annots, &entry.value).to_owned();
                defs.push((def, prov));
            }
        }
    }
    defs
}

fn render_def(def: &zword::types::model::TypeDef) -> String {
    match def.kind {
        DefKind::Struct | DefKind::Union => {
            let kw = def.kind.keyword();
            let fields = def
                .fields
                .iter()
                .map(|f| format!("{} {};", format_ty(&f.ty), f.name))
                .collect::<Vec<_>>()
                .join(" ");
            format!("{kw} {} {{ {fields} }};", def.name)
        }
        DefKind::Enum => {
            let vals = def
                .enumerators
                .iter()
                .map(|(n, v)| format!("{n} = {v}"))
                .collect::<Vec<_>>()
                .join(", ");
            format!("enum {} {{ {vals} }};", def.name)
        }
        DefKind::Typedef => {
            let target = def
                .target
                .as_ref()
                .map(format_ty)
                .unwrap_or_else(|| "void".to_owned());
            format!("typedef {target} {};", def.name)
        }
    }
}

pub fn define_c_decls(
    ctx: &ZwordContext,
    c_decls: &str,
    replace: bool,
) -> Result<serde_json::Value> {
    let req = Define {
        c: c_decls.to_owned(),
        pack: None,
        replace,
        check: false,
    };
    let writer = annotations::tools::Writer {
        by: annotations::Source::User,
        author: Some("zwordsql".to_owned()),
        expected_revision: None,
    };
    ctx.write_with_session(|s| type_tools::define(s, &req, &writer))
}

pub fn register(db: &mut Database, ctx: Rc<ZwordContext>) -> Result<()> {
    let types_def = cached_table::<TypeRow>("types")
        .no_shared_cache()
        .cache_builder({
            let c = Rc::clone(&ctx);
            move |cache| {
                let defs = collect_type_defs(&c);
                let layout = Layout::new(&c, &defs);
                for (i, (def, prov)) in defs.into_iter().enumerate() {
                    let member_count = match def.kind {
                        DefKind::Enum => def.enumerators.len() as i32,
                        _ => def.fields.len() as i32,
                    };
                    let (size, align) = match (def.size, def.align) {
                        (Some(s), Some(a)) => (Some(s as i64), Some(a as i32)),
                        _ => layout
                            .size_align(&def)
                            .map_or((None, None), |(s, a)| (Some(s as i64), Some(a as i32))),
                    };
                    cache.push(TypeRow {
                        ordinal: (i + 1) as i32,
                        name: def.name.clone(),
                        kind: def.kind.keyword().to_owned(),
                        size,
                        align,
                        member_count,
                        definition: render_def(&def),
                        provenance: prov,
                    });
                }
            }
        })
        .column_int("ordinal", |r| r.ordinal)
        .column_text("name", |r| r.name.clone())
        .column_text("kind", |r| r.kind.clone())
        .column("size", ColumnType::Integer, |ctx, r| match r.size {
            Some(s) => ctx.result_i64(s),
            None => ctx.result_null(),
        })
        .column("align", ColumnType::Integer, |ctx, r| match r.align {
            Some(a) => ctx.result_int(a),
            None => ctx.result_null(),
        })
        .column_int("member_count", |r| r.member_count)
        .column_text("definition", |r| r.definition.clone())
        .column_text("provenance", |r| r.provenance.clone())
        .insertable({
            let c = Rc::clone(&ctx);
            move |vals| {
                let decl = if vals.len() > 6 && !vals[6].is_null() {
                    vals[6].as_text()
                } else {
                    vals[1].as_text()
                };
                match define_c_decls(&c, &decl, true) {
                    Ok(v) => {
                        if let Some(msg) = zword_refusal(&v) {
                            set_vtab_error(msg);
                            false
                        } else {
                            true
                        }
                    }
                    Err(e) => {
                        set_vtab_error(e.to_string());
                        false
                    }
                }
            }
        })
        .build()?;
    db.register_and_create_cached_table(&types_def)?;

    let members_def = cached_table::<TypeMemberRow>("types_members")
        .no_shared_cache()
        .cache_builder({
            let c = Rc::clone(&ctx);
            move |cache| {
                for (def, _) in collect_type_defs(&c) {
                    if matches!(def.kind, DefKind::Struct | DefKind::Union) {
                        for (idx, field) in def.fields.iter().enumerate() {
                            let (bit_offset, bit_width) = field
                                .bits
                                .map(|(bo, bw)| (bo as i32, bw as i32))
                                .unwrap_or((-1, -1));
                            cache.push(TypeMemberRow {
                                type_name: def.name.clone(),
                                member_idx: idx as i32,
                                member_name: field.name.clone(),
                                member_type: format_ty(&field.ty),
                                offset: field.offset as i64,
                                bit_offset,
                                bit_width,
                            });
                        }
                    }
                }
            }
        })
        .column_text("type_name", |r| r.type_name.clone())
        .column_int("member_idx", |r| r.member_idx)
        .column_text("member_name", |r| r.member_name.clone())
        .column_text("member_type", |r| r.member_type.clone())
        .column_i64("offset", |r| r.offset)
        .column_int("bit_offset", |r| r.bit_offset)
        .column_int("bit_width", |r| r.bit_width)
        .build()?;
    db.register_and_create_cached_table(&members_def)?;

    let enums_def = cached_table::<TypeEnumRow>("types_enum_values")
        .no_shared_cache()
        .cache_builder({
            let c = Rc::clone(&ctx);
            move |cache| {
                for (def, _) in collect_type_defs(&c) {
                    if def.kind == DefKind::Enum {
                        for (idx, (name, val)) in def.enumerators.iter().enumerate() {
                            cache.push(TypeEnumRow {
                                type_name: def.name.clone(),
                                value_idx: idx as i32,
                                name: name.clone(),
                                value: *val,
                            });
                        }
                    }
                }
            }
        })
        .column_text("type_name", |r| r.type_name.clone())
        .column_int("value_idx", |r| r.value_idx)
        .column_text("name", |r| r.name.clone())
        .column_i64("value", |r| r.value)
        .build()?;
    db.register_and_create_cached_table(&enums_def)?;

    let fargs_def = cached_table::<TypeFuncArgRow>("types_func_args")
        .no_shared_cache()
        .cache_builder({
            let c = Rc::clone(&ctx);
            move |cache| {
                let Some(annots) = c.load_annotations() else {
                    return;
                };
                for (key, entry) in annots.kind("type.function_signature") {
                    let Some(addr) = annotations::parse_address_key(key) else {
                        continue;
                    };
                    let unpacked = type_store::unpack(&entry.value);
                    let Ok(sig) = type_store::signature_from_json(unpacked.as_ref()) else {
                        continue;
                    };
                    let func_name = c.name_at(addr).unwrap_or_else(|| format!("sub_{addr:x}"));
                    let ret = format_ty(&sig.ret());
                    let cc = sig.calling_convention.clone();
                    for (idx, (pname, pty)) in sig.params.iter().enumerate() {
                        cache.push(TypeFuncArgRow {
                            func_addr: addr as i64,
                            func_name: func_name.clone(),
                            arg_idx: idx as i32,
                            arg_name: pname.clone(),
                            arg_type: format_ty(pty),
                            calling_conv: cc.clone(),
                            return_type: ret.clone(),
                        });
                    }
                }
            }
        })
        .column_i64("func_addr", |r| r.func_addr)
        .column_text("func_name", |r| r.func_name.clone())
        .column_int("arg_idx", |r| r.arg_idx)
        .column_text("arg_name", |r| r.arg_name.clone())
        .column_text("arg_type", |r| r.arg_type.clone())
        .column("calling_conv", ColumnType::Text, |ctx, r| {
            match &r.calling_conv {
                Some(cc) => ctx.result_text(cc),
                None => ctx.result_null(),
            }
        })
        .column_text("return_type", |r| r.return_type.clone())
        .index_on("func_addr", |r| r.func_addr)
        .build()?;
    db.register_and_create_cached_table(&fargs_def)?;

    let applied_def = cached_table::<AppliedTypeRow>("applied_types")
        .no_shared_cache()
        .cache_builder({
            let c = Rc::clone(&ctx);
            move |cache| {
                let Some(annots) = c.load_annotations() else {
                    return;
                };
                for kind in ["type.function_signature", "type.global", "type.variable"] {
                    for (key, entry) in annots.kind(kind) {
                        let addr = annotations::parse_address_key(key)
                            .or_else(|| annotations::parse_variable_key(key).map(|(a, _)| a))
                            .unwrap_or(0);
                        let prov = type_store::provenance(&annots, &entry.value).to_owned();
                        let unpacked = type_store::unpack(&entry.value);
                        cache.push(AppliedTypeRow {
                            addr: addr as i64,
                            kind: kind.to_owned(),
                            target_key: key.to_owned(),
                            type_text: unpacked.to_string(),
                            provenance: prov,
                        });
                    }
                }
            }
        })
        .column_i64("addr", |r| r.addr)
        .column_text("kind", |r| r.kind.clone())
        .column_text("target_key", |r| r.target_key.clone())
        .column_text("type_text", |r| r.type_text.clone())
        .column_text("provenance", |r| r.provenance.clone())
        .index_on("addr", |r| r.addr)
        .build()?;
    db.register_and_create_cached_table(&applied_def)?;

    Ok(())
}
