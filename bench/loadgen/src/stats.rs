//! Percentile / jitter helpers.

use serde_json::{json, Value};

/// Percentile of an ascending-sorted slice (nearest-rank).
pub fn percentile(sorted: &[u64], p: f64) -> u64 {
    if sorted.is_empty() {
        return 0;
    }
    let rank = ((p / 100.0) * sorted.len() as f64).ceil() as usize;
    sorted[rank.clamp(1, sorted.len()) - 1]
}

fn us(ns: u64) -> f64 {
    ns as f64 / 1000.0
}

/// Summary of nanosecond samples, reported in microseconds.
pub fn summarize(samples: &mut [u64]) -> Value {
    samples.sort_unstable();
    let n = samples.len();
    let mean = if n == 0 {
        0.0
    } else {
        samples.iter().map(|&v| v as f64).sum::<f64>() / n as f64
    };
    json!({
        "count": n,
        "min_us": us(samples.first().copied().unwrap_or(0)),
        "mean_us": mean / 1000.0,
        "p50_us": us(percentile(samples, 50.0)),
        "p95_us": us(percentile(samples, 95.0)),
        "p99_us": us(percentile(samples, 99.0)),
        "p99_9_us": us(percentile(samples, 99.9)),
        "max_us": us(samples.last().copied().unwrap_or(0)),
    })
}
