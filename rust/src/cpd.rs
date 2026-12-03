//! Fast rolling-hash multi-language copy-paste detector (CPD).

use pyo3::prelude::*;
use pyo3::{
    create_exception,
    exceptions::{PyRuntimeError, PyValueError},
};
use std::collections::{HashMap, HashSet};

const MAX_INDEX_TOKENS: usize = 2_000_000;
const MAX_VERIFICATION_WORK: usize = 10_000_000;
const MAX_BLOCK_PAIRS: usize = 50_000;
const BASE: u64 = 1_315_423_911;
const WORK_LIMIT_MESSAGE: &str = "Duplication matching exceeded its candidate verification limit";
const BLOCK_LIMIT_MESSAGE: &str = "Duplication matching exceeded its block pair limit";

create_exception!(skylos_fast, DuplicationLimitExceeded, PyRuntimeError);

type TokenizedFile = (Vec<u64>, Vec<u32>);
type Position = (usize, usize);
type TokenMatch = (usize, usize, usize, usize, usize);

fn pow_wrapping(mut base: u64, mut exp: usize) -> u64 {
    let mut result: u64 = 1;
    while exp > 0 {
        if exp & 1 == 1 {
            result = result.wrapping_mul(base);
        }
        base = base.wrapping_mul(base);
        exp >>= 1;
    }
    result
}

fn rolling_hashes(tokens: &[u64], window: usize) -> Vec<u64> {
    if tokens.len() < window || window == 0 {
        return Vec::new();
    }
    let count = tokens.len() - window + 1;
    let power = pow_wrapping(BASE, window - 1);
    let mut digest: u64 = 0;
    for &tok in &tokens[..window] {
        digest = digest.wrapping_mul(BASE).wrapping_add(tok);
    }
    let mut hashes = Vec::with_capacity(count);
    hashes.push(digest);
    for start in 1..count {
        let leaving = tokens[start - 1].wrapping_mul(power);
        digest = digest
            .wrapping_sub(leaving)
            .wrapping_mul(BASE)
            .wrapping_add(tokens[start + window - 1]);
        hashes.push(digest);
    }
    hashes
}

fn count_distinct_lines(lines: &[u32]) -> usize {
    let unique: HashSet<u32> = lines.iter().copied().collect();
    unique.len()
}

fn spend_work(remaining: &mut usize, units: usize) -> PyResult<()> {
    *remaining = remaining
        .checked_sub(units)
        .ok_or_else(|| DuplicationLimitExceeded::new_err(WORK_LIMIT_MESSAGE))?;
    Ok(())
}

fn matching_prefix(
    a: &[u64],
    b: &[u64],
    window: usize,
    limit: usize,
    budget: &mut usize,
) -> PyResult<usize> {
    spend_work(budget, window)?;
    if a[..window] != b[..window] {
        return Ok(0);
    }
    let mut len = window;
    while len < limit {
        spend_work(budget, 1)?;
        if a[len] != b[len] {
            break;
        }
        len += 1;
    }
    Ok(len)
}

fn match_length(
    files: &[TokenizedFile],
    (f1, p1): Position,
    (f2, p2): Position,
    window: usize,
    budget: &mut usize,
) -> PyResult<usize> {
    let a = &files[f1].0;
    let b = &files[f2].0;
    let gap = if f1 == f2 { Some(p2 - p1) } else { None };
    let limit = (a.len() - p1).min(b.len() - p2).min(gap.unwrap_or(usize::MAX));
    let left_matches = p1 > 0 && p2 > 0 && a[p1 - 1] == b[p2 - 1];
    if limit < window || (left_matches && gap != Some(limit)) {
        return Ok(0);
    }
    let len = matching_prefix(&a[p1..], &b[p2..], window, limit, budget)?;
    if left_matches && gap != Some(len) {
        return Ok(0);
    }
    Ok(len)
}

fn validate_input(files: &[TokenizedFile], min_tokens: usize, min_lines: usize) -> PyResult<()> {
    if min_tokens == 0 || min_lines == 0 {
        return Err(PyValueError::new_err(
            "Duplication matching requires positive token and line thresholds",
        ));
    }
    if files.iter().any(|(tokens, lines)| tokens.len() != lines.len()) {
        return Err(PyValueError::new_err(
            "Each token requires a corresponding line number",
        ));
    }
    if files.iter().map(|(tokens, _)| tokens.len()).sum::<usize>() > MAX_INDEX_TOKENS {
        return Err(DuplicationLimitExceeded::new_err(
            "Duplication matching exceeded its token index limit",
        ));
    }
    Ok(())
}

/// Find maximal duplicated token spans across tokenized files.
///
/// Each file entry is `(token_ids, line_numbers)`.
/// Returns `(file_a, start_pos_a, file_b, start_pos_b, token_len)`.
#[pyfunction]
#[pyo3(signature = (
    files,
    min_tokens = 50,
    min_lines = 10,
    max_work = MAX_VERIFICATION_WORK,
    max_blocks = MAX_BLOCK_PAIRS,
))]
pub fn find_duplicated_blocks(
    files: Vec<TokenizedFile>,
    min_tokens: usize,
    min_lines: usize,
    max_work: usize,
    max_blocks: usize,
) -> PyResult<Vec<TokenMatch>> {
    validate_input(&files, min_tokens, min_lines)?;

    let mut buckets: HashMap<u64, Vec<Position>> = HashMap::new();
    let mut bucket_order = Vec::new();
    for (file_idx, (tokens, _)) in files.iter().enumerate() {
        for (pos, digest) in rolling_hashes(tokens, min_tokens).into_iter().enumerate() {
            buckets
                .entry(digest)
                .or_insert_with(|| {
                    bucket_order.push(digest);
                    Vec::new()
                })
                .push((file_idx, pos));
        }
    }

    let mut matches = Vec::new();
    let mut budget = max_work;

    for digest in bucket_order {
        let bucket = &buckets[&digest];
        let candidate_count = bucket.len().saturating_mul(bucket.len().saturating_sub(1)) / 2;
        spend_work(&mut budget, candidate_count)?;
        for (i, &(f1, p1)) in bucket.iter().enumerate() {
            for &(f2, p2) in &bucket[(i + 1)..] {
                let len = match_length(&files, (f1, p1), (f2, p2), min_tokens, &mut budget)?;
                if len < min_tokens {
                    continue;
                }
                let lines_a = &files[f1].1;
                let lines_b = &files[f2].1;
                if count_distinct_lines(&lines_a[p1..p1 + len]) < min_lines
                    || count_distinct_lines(&lines_b[p2..p2 + len]) < min_lines
                {
                    continue;
                }
                matches.push((f1, p1, f2, p2, len));
                if matches.len() > max_blocks {
                    return Err(DuplicationLimitExceeded::new_err(BLOCK_LIMIT_MESSAGE));
                }
            }
        }
    }

    Ok(matches)
}
