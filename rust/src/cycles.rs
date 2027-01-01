//! Cycle detection — iterative Tarjan-pruned port of circular_deps.py's DFS
//! `find_simple_cycles`, preserving exact cycle normalization and ordering
//! without stack overflows or quadratic DAG traversals.

use pyo3::prelude::*;
use std::collections::{HashMap, HashSet, VecDeque};

const MAX_DFS_STEPS: usize = 5_000_000;
const MAX_UNIQUE_CYCLES: usize = 10_000;

/// Compute iterative Tarjan SCCs on integer-indexed adjacency lists.
fn tarjan_scc(n: usize, adj: &[Vec<usize>]) -> Vec<Vec<usize>> {
    let mut index_of = vec![usize::MAX; n];
    let mut low = vec![0usize; n];
    let mut on_stack = vec![false; n];
    let mut tarjan_stack: Vec<usize> = Vec::new();
    let mut components: Vec<Vec<usize>> = Vec::new();
    let mut counter: usize = 0;

    for start in 0..n {
        if index_of[start] != usize::MAX {
            continue;
        }
        let mut work: Vec<(usize, usize)> = vec![(start, 0)];
        index_of[start] = counter;
        low[start] = counter;
        counter += 1;
        tarjan_stack.push(start);
        on_stack[start] = true;

        while let Some((node, next_idx)) = work.last_mut() {
            let u = *node;
            if *next_idx < adj[u].len() {
                let v = adj[u][*next_idx];
                *next_idx += 1;
                if index_of[v] == usize::MAX {
                    index_of[v] = counter;
                    low[v] = counter;
                    counter += 1;
                    tarjan_stack.push(v);
                    on_stack[v] = true;
                    work.push((v, 0));
                } else if on_stack[v] && index_of[v] < low[u] {
                    low[u] = index_of[v];
                }
            } else {
                let u_low = low[u];
                let u_idx = index_of[u];
                work.pop();
                if let Some((parent, _)) = work.last() {
                    if u_low < low[*parent] {
                        low[*parent] = u_low;
                    }
                }
                if u_low == u_idx {
                    let mut comp = Vec::new();
                    while let Some(member) = tarjan_stack.pop() {
                        on_stack[member] = false;
                        comp.push(member);
                        if member == u {
                            break;
                        }
                    }
                    components.push(comp);
                }
            }
        }
    }

    components
}

/// Find circular dependency cycles using iterative DFS pruned by Tarjan SCCs.
///
/// Preserves the exact deterministic output of Python's `find_simple_cycles`
/// while skipping acyclic subgraphs in O(V + E), avoiding recursion stack
/// overflows, and bounding work on huge dense cyclic graphs.
#[pyfunction]
pub fn find_cycles(
    edges: Vec<(String, String)>,
    modules: Vec<String>,
) -> Vec<Vec<String>> {
    // Collect all nodes (modules + any edge endpoints) in sorted deterministic order
    let mut node_set: HashSet<String> = modules.iter().cloned().collect();
    for (from, to) in &edges {
        node_set.insert(from.clone());
        node_set.insert(to.clone());
    }
    let mut nodes: Vec<String> = node_set.into_iter().collect();
    nodes.sort();
    let n = nodes.len();
    if n == 0 || edges.is_empty() {
        return Vec::new();
    }

    let node_to_id: HashMap<&str, usize> = nodes
        .iter()
        .enumerate()
        .map(|(i, s)| (s.as_str(), i))
        .collect();

    let mut adj: Vec<Vec<usize>> = vec![Vec::new(); n];
    for (from, to) in &edges {
        let u = node_to_id[from.as_str()];
        let v = node_to_id[to.as_str()];
        adj[u].push(v);
    }
    for neighbors in &mut adj {
        neighbors.sort_unstable();
        neighbors.dedup();
    }

    // Identify cyclic SCCs (size >= 2 or self-loop) in O(V + E)
    let sccs = tarjan_scc(n, &adj);
    let mut scc_id = vec![usize::MAX; n];
    let mut in_cyclic_scc = vec![false; n];
    let mut any_cyclic = false;
    for (cid, comp) in sccs.iter().enumerate() {
        for &u in comp {
            scc_id[u] = cid;
        }
        let is_cyclic = comp.len() > 1
            || (comp.len() == 1 && adj[comp[0]].binary_search(&comp[0]).is_ok());
        if is_cyclic {
            any_cyclic = true;
            for &u in comp {
                in_cyclic_scc[u] = true;
            }
        }
    }
    if !any_cyclic {
        return Vec::new();
    }

    // Reverse BFS to find nodes that can reach at least one cyclic SCC
    let mut rev_adj: Vec<Vec<usize>> = vec![Vec::new(); n];
    for (u, neighbors) in adj.iter().enumerate() {
        for &v in neighbors {
            rev_adj[v].push(u);
        }
    }
    let mut can_reach_cycle = vec![false; n];
    let mut queue = VecDeque::new();
    for u in 0..n {
        if in_cyclic_scc[u] {
            can_reach_cycle[u] = true;
            queue.push_back(u);
        }
    }
    while let Some(u) = queue.pop_front() {
        for &prev in &rev_adj[u] {
            if !can_reach_cycle[prev] {
                can_reach_cycle[prev] = true;
                queue.push_back(prev);
            }
        }
    }

    // Filter adjacency to only edges that can reach a cycle (sorted order preserved)
    let pruned_adj: Vec<Vec<usize>> = adj
        .into_iter()
        .map(|neighbors| {
            neighbors
                .into_iter()
                .filter(|&v| can_reach_cycle[v])
                .collect()
        })
        .collect();

    // A chordless simple-cycle SCC with no outgoing cyclic edges contains
    // exactly one cycle regardless of entry node; exploring it once suffices.
    let mut pure_sink_cycle_scc = vec![false; sccs.len()];
    for (cid, comp) in sccs.iter().enumerate() {
        if comp.is_empty() || !in_cyclic_scc[comp[0]] {
            continue;
        }
        if comp.iter().all(|&u| pruned_adj[u].len() == 1 && scc_id[pruned_adj[u][0]] == cid) {
            pure_sink_cycle_scc[cid] = true;
        }
    }

    let mut start_ids: Vec<usize> = modules
        .iter()
        .filter_map(|m| node_to_id.get(m.as_str()).copied())
        .filter(|&u| can_reach_cycle[u])
        .collect();
    start_ids.sort_unstable();
    start_ids.dedup();

    let mut unique: Vec<Vec<usize>> = Vec::new();
    let mut seen_sorted: HashSet<Vec<usize>> = HashSet::new();
    let mut finished_sink_cycles = vec![false; sccs.len()];

    let mut visited_stamp = vec![0u32; n];
    let mut on_path = vec![false; n];
    let mut stamp: u32 = 0;
    let mut total_steps: usize = 0;
    let mut path: Vec<usize> = Vec::new();
    let mut stack: Vec<(usize, usize)> = Vec::new();

    'roots: for start_node in start_ids {
        if finished_sink_cycles[scc_id[start_node]] {
            continue;
        }
        stamp = stamp.wrapping_add(1);
        if stamp == 0 {
            visited_stamp.fill(0);
            stamp = 1;
        }
        path.clear();
        stack.clear();

        path.push(start_node);
        on_path[start_node] = true;
        stack.push((start_node, 0));

        while let Some((u, next_idx)) = stack.last_mut() {
            let cur = *u;
            if *next_idx < pruned_adj[cur].len() {
                let v = pruned_adj[cur][*next_idx];
                *next_idx += 1;
                total_steps += 1;
                if total_steps > MAX_DFS_STEPS {
                    for &p in &path {
                        on_path[p] = false;
                    }
                    break 'roots;
                }
                if on_path[v] {
                    if let Some(cycle_start) = path.iter().position(|&x| x == v) {
                        let slice = &path[cycle_start..];
                        // Since node IDs follow lexicographic order, min ID == min string
                        let mut min_idx = 0;
                        let mut min_val = slice[0];
                        for (i, &val) in slice.iter().enumerate().skip(1) {
                            if val < min_val {
                                min_val = val;
                                min_idx = i;
                            }
                        }
                        let mut normalized = Vec::with_capacity(slice.len());
                        normalized.extend_from_slice(&slice[min_idx..]);
                        normalized.extend_from_slice(&slice[..min_idx]);
                        let mut sort_key = normalized.clone();
                        sort_key.sort_unstable();
                        if seen_sorted.insert(sort_key) {
                            unique.push(normalized);
                            if unique.len() >= MAX_UNIQUE_CYCLES {
                                for &p in &path {
                                    on_path[p] = false;
                                }
                                break 'roots;
                            }
                        }
                    }
                } else if visited_stamp[v] != stamp {
                    // Skipping just one vertex of a larger component can hide
                    // back edges reached through a different entry in this walk.
                    if finished_sink_cycles[scc_id[v]] {
                        continue;
                    }
                    path.push(v);
                    on_path[v] = true;
                    stack.push((v, 0));
                }
            } else {
                stack.pop();
                path.pop();
                on_path[cur] = false;
                visited_stamp[cur] = stamp;
                if pure_sink_cycle_scc[scc_id[cur]] {
                    finished_sink_cycles[scc_id[cur]] = true;
                }
            }
        }
    }

    unique
        .into_iter()
        .map(|cycle| cycle.into_iter().map(|id| nodes[id].clone()).collect())
        .collect()
}
