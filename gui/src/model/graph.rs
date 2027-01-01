//! Control-flow graph construction and a compact layered auto-layout.
use super::disasm::{Disasm, Item};

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum EdgeKind {
    True,
    False,
    Jump,
    Fall,
}

#[derive(Clone, Debug)]
pub struct Block {
    pub label: String,
    pub start_rva: u64,
    /// Item range in `Disasm::items` (excluding the label).
    pub first: usize,
    pub last: usize,
}

#[derive(Clone, Debug, Default)]
pub struct Cfg {
    pub blocks: Vec<Block>,
    pub edges: Vec<(usize, usize, EdgeKind)>,
}

pub fn build_cfg(d: &Disasm) -> Cfg {
    let mut blocks: Vec<Block> = vec![];
    for (i, it) in d.items.iter().enumerate().take(d.own.end).skip(d.own.start) {
        match it {
            Item::Label(n, r) => {
                if let Some(b) = blocks.last_mut() {
                    b.last = i;
                }
                blocks.push(Block { label: n.clone(), start_rva: *r, first: i + 1, last: d.own.end });
            }
            Item::Insn(x) => {
                if blocks.is_empty() {
                    blocks.push(Block { label: "entry".into(), start_rva: x.rva, first: i, last: d.own.end });
                }
            }
            _ => {}
        }
    }
    let mut c = Cfg { blocks, edges: vec![] };
    for bi in 0..c.blocks.len() {
        let b = c.blocks[bi].clone();
        let Some(Item::Insn(last)) = d.items[b.first..b.last].iter().rev().find(|i| matches!(i, Item::Insn(_))) else { continue };
        let target_block = last.local_to.and_then(|t| {
            // a label item index maps to the block that starts right after it
            c.blocks.iter().position(|bb| bb.first == t + 1 || (bb.first <= t && t < bb.last))
        });
        let fall = if bi + 1 < c.blocks.len() { Some(bi + 1) } else { None };
        let m = last.mnem.to_ascii_lowercase();
        if last.is_ret {
        } else if m == "jmp" {
            if let Some(t) = target_block {
                c.edges.push((bi, t, EdgeKind::Jump));
            }
        } else if last.is_branch {
            if let Some(t) = target_block {
                c.edges.push((bi, t, EdgeKind::True));
            }
            if let Some(f) = fall {
                c.edges.push((bi, f, EdgeKind::False));
            }
        } else if let Some(f) = fall {
            c.edges.push((bi, f, EdgeKind::Fall));
        }
    }
    c
}

/// Layered layout. `sizes[i]` = (w,h); returns top-left positions.
pub fn layout(sizes: &[(f32, f32)], edges: &[(usize, usize)], hgap: f32, vgap: f32) -> Vec<(f32, f32)> {
    let n = sizes.len();
    if n == 0 {
        return vec![];
    }
    let mut out_adj = vec![vec![]; n];
    for &(a, b) in edges {
        if a != b {
            out_adj[a].push(b);
        }
    }
    // DFS to drop back edges
    let mut state = vec![0u8; n];
    let mut dag: Vec<(usize, usize)> = vec![];
    let mut order = vec![];
    for root in 0..n {
        if state[root] != 0 {
            continue;
        }
        let mut stack = vec![(root, 0usize)];
        state[root] = 1;
        while let Some((u, i)) = stack.pop() {
            if i < out_adj[u].len() {
                stack.push((u, i + 1));
                let v = out_adj[u][i];
                match state[v] {
                    0 => {
                        state[v] = 1;
                        dag.push((u, v));
                        stack.push((v, 0));
                    }
                    2 => dag.push((u, v)),
                    _ => {} // back edge
                }
            } else {
                state[u] = 2;
                order.push(u);
            }
        }
    }
    order.reverse(); // topological
    let mut layer = vec![0usize; n];
    let mut dag_out = vec![vec![]; n];
    for &(a, b) in &dag {
        dag_out[a].push(b);
    }
    for &u in &order {
        for &v in &dag_out[u] {
            layer[v] = layer[v].max(layer[u] + 1);
        }
    }
    let nl = layer.iter().max().copied().unwrap_or(0) + 1;
    let mut rows: Vec<Vec<usize>> = vec![vec![]; nl];
    for &u in &order {
        rows[layer[u]].push(u);
    }
    let mut preds = vec![vec![]; n];
    for &(a, b) in &dag {
        preds[b].push(a);
    }
    let mut x = vec![0f32; n];
    for sweep in 0..4 {
        let mut pos = vec![0f32; n];
        for r in &rows {
            for (i, &u) in r.iter().enumerate() {
                pos[u] = i as f32;
            }
        }
        let range: Vec<usize> = if sweep % 2 == 0 { (1..nl).collect() } else { (0..nl.saturating_sub(1)).rev().collect() };
        for l in range {
            let key = |u: usize| -> f32 {
                let nb: Vec<usize> = if sweep % 2 == 0 { preds[u].clone() } else { dag_out[u].clone() };
                if nb.is_empty() { pos[u] } else { nb.iter().map(|&p| pos[p]).sum::<f32>() / nb.len() as f32 }
            };
            rows[l].sort_by(|&a, &b| key(a).partial_cmp(&key(b)).unwrap_or(std::cmp::Ordering::Equal));
            for (i, &u) in rows[l].iter().enumerate() {
                pos[u] = i as f32;
            }
        }
    }
    // x placement: pull towards parents, then resolve overlaps
    for pass in 0..3 {
        for r in &rows {
            let mut want: Vec<f32> = r.iter().map(|&u| {
                let nb = if pass % 2 == 0 { &preds[u] } else { &dag_out[u] };
                if nb.is_empty() { x[u] } else { nb.iter().map(|&p| x[p] + sizes[p].0 / 2.0).sum::<f32>() / nb.len() as f32 - sizes[u].0 / 2.0 }
            }).collect();
            let mut cursor = f32::MIN;
            for (i, &u) in r.iter().enumerate() {
                if want[i] < cursor {
                    want[i] = cursor;
                }
                x[u] = want[i];
                cursor = want[i] + sizes[u].0 + hgap;
            }
        }
    }
    let minx = x.iter().cloned().fold(f32::MAX, f32::min);
    let mut y = 0f32;
    let mut res = vec![(0.0, 0.0); n];
    for r in &rows {
        let h = r.iter().map(|&u| sizes[u].1).fold(0.0, f32::max);
        for &u in r {
            res[u] = (x[u] - minx, y);
        }
        y += h + vgap;
    }
    res
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn layout_layers_and_no_overlap() {
        let s = vec![(10.0, 5.0); 4];
        let p = layout(&s, &[(0, 1), (0, 2), (1, 3), (2, 3), (3, 0)], 4.0, 4.0);
        assert!(p[1].1 > p[0].1 && p[3].1 > p[1].1);
        assert!((p[1].0 - p[2].0).abs() >= 10.0);
    }
}
