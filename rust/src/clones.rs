//! Fast clone detection — replaces clones.py's O(n²) SequenceMatcher.
//! Implements Python's SequenceMatcher (Ratcliff/Obershelp) algorithm in Rust
//! with a `b2j` position index and iterative block splitting.

use pyo3::prelude::*;
use rayon::prelude::*;
use std::collections::HashMap;

const DEFAULT_MAX_BUCKET: usize = 250;

/// Build character -> sorted indices map matching Python difflib's `b2j`.
fn build_b2j(b: &[char]) -> HashMap<char, Vec<usize>> {
    let mut b2j: HashMap<char, Vec<usize>> = HashMap::new();
    for (idx, &ch) in b.iter().enumerate() {
        b2j.entry(ch).or_default().push(idx);
    }
    b2j
}

/// Find the longest common substring between a[a_lo..a_hi] and b[b_lo..b_hi].
/// Returns (a_start, b_start, length). Matches Python's find_longest_match.
fn find_longest_match(
    a: &[char],
    b2j: &HashMap<char, Vec<usize>>,
    a_lo: usize,
    a_hi: usize,
    b_lo: usize,
    b_hi: usize,
) -> (usize, usize, usize) {
    let mut best_a = a_lo;
    let mut best_b = b_lo;
    let mut best_size: usize = 0;

    let mut j2len: HashMap<usize, usize> = HashMap::new();
    let mut new_j2len: HashMap<usize, usize> = HashMap::new();

    for i in a_lo..a_hi {
        new_j2len.clear();
        if let Some(indices) = b2j.get(&a[i]) {
            let start_pos = indices.partition_point(|&j| j < b_lo);
            for &j in &indices[start_pos..] {
                if j >= b_hi {
                    break;
                }
                let k = if j > b_lo {
                    j2len.get(&(j - 1)).copied().unwrap_or(0) + 1
                } else {
                    1
                };
                new_j2len.insert(j, k);
                if k > best_size {
                    best_a = i + 1 - k;
                    best_b = j + 1 - k;
                    best_size = k;
                }
            }
        }
        std::mem::swap(&mut j2len, &mut new_j2len);
    }

    (best_a, best_b, best_size)
}

/// Get matching blocks (Ratcliff/Obershelp) — iterative longest common substring.
/// Returns list of (a_idx, b_idx, size) triples.
fn get_matching_blocks(a: &[char], b: &[char]) -> Vec<(usize, usize, usize)> {
    let b2j = build_b2j(b);
    let mut blocks = Vec::new();
    let mut queue = vec![(0usize, a.len(), 0usize, b.len())];

    while let Some((a_lo, a_hi, b_lo, b_hi)) = queue.pop() {
        let (ai, bj, size) = find_longest_match(a, &b2j, a_lo, a_hi, b_lo, b_hi);
        if size > 0 {
            blocks.push((ai, bj, size));
            if a_lo < ai && b_lo < bj {
                queue.push((a_lo, ai, b_lo, bj));
            }
            if ai + size < a_hi && bj + size < b_hi {
                queue.push((ai + size, a_hi, bj + size, b_hi));
            }
        }
    }

    blocks.sort_unstable();
    blocks.push((a.len(), b.len(), 0));
    blocks
}

/// Compute similarity ratio using Ratcliff/Obershelp (matches Python SequenceMatcher.ratio() exactly).
fn similarity_ratio(a: &str, b: &str) -> f64 {
    if a == b {
        return 1.0;
    }
    let a_chars: Vec<char> = a.chars().collect();
    let b_chars: Vec<char> = b.chars().collect();
    let total = a_chars.len() + b_chars.len();
    if total == 0 {
        return 1.0;
    }
    let blocks = get_matching_blocks(&a_chars, &b_chars);
    let matching: usize = blocks.iter().map(|(_, _, size)| size).sum();
    (2.0 * matching as f64) / total as f64
}

/// Compute similarity ratio between two strings (equivalent to difflib.SequenceMatcher.ratio()).
#[pyfunction]
pub fn compute_similarity(a: &str, b: &str) -> f64 {
    similarity_ratio(a, b)
}

/// Detect clone pairs from a list of normalized code fragments.
///
/// Args:
///     fragments: List of (index, normalized_text, bucket_key) tuples.
///     threshold: Minimum similarity to report as a clone pair.
///
/// Returns:
///     List of (idx_a, idx_b, similarity) tuples above threshold.
#[pyfunction]
#[pyo3(signature = (fragments, threshold = 0.90))]
pub fn detect_clone_pairs(
    fragments: Vec<(usize, String, String)>,
    threshold: f64,
) -> Vec<(usize, usize, f64)> {
    let mut buckets: HashMap<String, Vec<(usize, String, usize)>> = HashMap::new();

    for (idx, text, key) in fragments {
        let char_len = text.chars().count();
        buckets.entry(key).or_default().push((idx, text, char_len));
    }

    let results: Vec<Vec<(usize, usize, f64)>> = buckets
        .into_values()
        .filter(|bucket| bucket.len() >= 2 && bucket.len() <= DEFAULT_MAX_BUCKET)
        .collect::<Vec<_>>()
        .par_iter()
        .map(|bucket| {
            let mut pairs = Vec::new();
            for i in 0..bucket.len() {
                let len_i = bucket[i].2;
                for j in (i + 1)..bucket.len() {
                    let len_j = bucket[j].2;
                    let total = len_i + len_j;
                    if total > 0 {
                        let upper_bound = (2.0 * len_i.min(len_j) as f64) / total as f64;
                        if upper_bound < threshold {
                            continue;
                        }
                    }
                    let sim = similarity_ratio(&bucket[i].1, &bucket[j].1);
                    if sim >= threshold {
                        pairs.push((bucket[i].0, bucket[j].0, sim));
                    }
                }
            }
            pairs
        })
        .collect();

    results.into_iter().flatten().collect()
}
