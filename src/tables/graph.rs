// Copyright (c) 2024-2026 Elias Bachaalany
// SPDX-License-Identifier: LicenseRef-Human-Origin-Source-1.0
//
// This file is licensed under the Human-Origin Source License v1.0.
// See LICENSE.

use std::collections::{HashMap, HashSet, VecDeque};
use std::rc::Rc;

use anyhow::Result;
use libxsql::{Database, Generator, generator_table};
use zword::quick_refs::RefKind;

use crate::context::ZwordContext;
use crate::tables::{VecGen, read_failure};

#[derive(Clone)]
struct CallGraphRow {
    root_addr: i64,
    from_addr: i64,
    from_name: String,
    to_addr: i64,
    to_name: String,
    depth: i32,
}

#[derive(Clone)]
struct ShortestPathRow {
    from_addr: i64,
    to_addr: i64,
    step: i32,
    node_addr: i64,
    node_name: String,
}

fn build_call_adj(ctx: &ZwordContext) -> Result<HashMap<u64, Vec<u64>>> {
    let idx = ctx.ensure_fn_index()?;
    let qr = ctx.ensure_quick_refs()?;
    let mut adj: HashMap<u64, Vec<u64>> = HashMap::new();
    for ord in 0..qr.len() {
        let row = qr.row(ord);
        if matches!(
            row.kind,
            RefKind::Call | RefKind::IndirectCallSlot | RefKind::Jump | RefKind::IndirectJumpSlot
        ) && let Some(f_ord) = row.function
        {
            let caller = idx.function(f_ord as usize).address;
            if caller != row.target {
                adj.entry(caller).or_default().push(row.target);
            }
        }
    }
    for targets in adj.values_mut() {
        targets.sort_unstable();
        targets.dedup();
    }
    Ok(adj)
}

pub fn register(db: &mut Database, ctx: Rc<ZwordContext>) -> Result<()> {
    let cg_def = generator_table::<CallGraphRow>("call_graph")
        .estimate_rows(|| 1_000_000)
        .generator(|| {
            Box::new(VecGen::<CallGraphRow>::empty(|_, i| i as i64 + 1))
                as Box<dyn Generator<CallGraphRow>>
        })
        .full_scan_error("call_graph requires WHERE root_addr = <addr> [AND max_depth = <n>]")
        .column_i64("root_addr", |r| r.root_addr)
        .column_i64("from_addr", |r| r.from_addr)
        .column_text("from_name", |r| r.from_name.clone())
        .column_i64("to_addr", |r| r.to_addr)
        .column_text("to_name", |r| r.to_name.clone())
        .column_int("depth", |r| r.depth)
        .hidden_column_int("max_depth")
        .parametric_filter(
            ["root_addr"],
            {
                let c = Rc::clone(&ctx);
                move |args| walk_call_graph(&c, args[0].as_i64() as u64, 4)
            },
            30.0,
            64.0,
        )
        .parametric_filter(
            ["root_addr", "max_depth"],
            {
                let c = Rc::clone(&ctx);
                move |args| {
                    let depth = args[1].as_i32().clamp(1, 32);
                    walk_call_graph(&c, args[0].as_i64() as u64, depth)
                }
            },
            25.0,
            64.0,
        )
        .build()?;
    db.register_and_create_generator_table(&cg_def)?;

    let sp_def = generator_table::<ShortestPathRow>("shortest_path")
        .estimate_rows(|| 1_000_000)
        .generator(|| {
            Box::new(VecGen::<ShortestPathRow>::empty(|r, _| i64::from(r.step)))
                as Box<dyn Generator<ShortestPathRow>>
        })
        .full_scan_error("shortest_path requires WHERE from_addr = <src> AND to_addr = <dst>")
        .column_i64("from_addr", |r| r.from_addr)
        .column_i64("to_addr", |r| r.to_addr)
        .column_int("step", |r| r.step)
        .column_i64("node_addr", |r| r.node_addr)
        .column_text("node_name", |r| r.node_name.clone())
        .parametric_filter(
            ["from_addr", "to_addr"],
            {
                let c = Rc::clone(&ctx);
                move |args| {
                    let mut failure = None;
                    let src = args[0].as_i64() as u64;
                    let dst = args[1].as_i64() as u64;
                    let mut rows = Vec::new();
                    match build_call_adj(&c) {
                        Ok(adj) => {
                            let mut parent: HashMap<u64, u64> = HashMap::new();
                            let mut visited: HashSet<u64> = HashSet::new();
                            let mut q = VecDeque::new();
                            visited.insert(src);
                            q.push_back(src);
                            let mut found = src == dst;
                            while !found && let Some(cur) = q.pop_front() {
                                if let Some(nexts) = adj.get(&cur) {
                                    for &nxt in nexts {
                                        if visited.insert(nxt) {
                                            parent.insert(nxt, cur);
                                            if nxt == dst {
                                                found = true;
                                                break;
                                            }
                                            q.push_back(nxt);
                                        }
                                    }
                                }
                            }
                            if found {
                                let mut path = vec![dst];
                                let mut cur = dst;
                                while cur != src {
                                    if let Some(&p) = parent.get(&cur) {
                                        path.push(p);
                                        cur = p;
                                    } else {
                                        break;
                                    }
                                }
                                path.reverse();
                                for (step, addr) in path.into_iter().enumerate() {
                                    let name =
                                        c.name_at(addr).unwrap_or_else(|| format!("sub_{addr:x}"));
                                    rows.push(ShortestPathRow {
                                        from_addr: src as i64,
                                        to_addr: dst as i64,
                                        step: step as i32,
                                        node_addr: addr as i64,
                                        node_name: name,
                                    });
                                }
                            }
                        }
                        Err(e) => failure = read_failure(&e),
                    }
                    Box::new(VecGen::new(rows, |r, _| i64::from(r.step)).or_fail(failure))
                        as Box<dyn Generator<ShortestPathRow>>
                }
            },
            30.0,
            8.0,
        )
        .build()?;
    db.register_and_create_generator_table(&sp_def)?;

    Ok(())
}

fn walk_call_graph(
    ctx: &ZwordContext,
    root: u64,
    max_depth: i32,
) -> Box<dyn Generator<CallGraphRow>> {
    let mut failure = None;
    let mut rows = Vec::new();
    match build_call_adj(ctx) {
        Ok(adj) => {
            let mut visited: HashSet<u64> = HashSet::new();
            let mut q: VecDeque<(u64, i32)> = VecDeque::new();
            visited.insert(root);
            q.push_back((root, 0));
            const MAX_EDGES: usize = 8192;
            while let Some((cur, depth)) = q.pop_front() {
                if depth >= max_depth || rows.len() >= MAX_EDGES {
                    continue;
                }
                let from_name = ctx.name_at(cur).unwrap_or_else(|| format!("sub_{cur:x}"));
                if let Some(nexts) = adj.get(&cur) {
                    for &nxt in nexts {
                        if rows.len() >= MAX_EDGES {
                            break;
                        }
                        let to_name = ctx.name_at(nxt).unwrap_or_else(|| format!("sub_{nxt:x}"));
                        rows.push(CallGraphRow {
                            root_addr: root as i64,
                            from_addr: cur as i64,
                            from_name: from_name.clone(),
                            to_addr: nxt as i64,
                            to_name,
                            depth: depth + 1,
                        });
                        if visited.insert(nxt) {
                            q.push_back((nxt, depth + 1));
                        }
                    }
                }
            }
        }
        Err(e) => failure = read_failure(&e),
    }
    Box::new(VecGen::new(rows, |_, i| i as i64 + 1).or_fail(failure))
}
