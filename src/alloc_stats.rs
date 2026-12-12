//! Heap allocation counter used by the benchmark harness (`--features alloc-stats`).
//!
//! The counter wraps the system allocator and tracks the number of `alloc`/`realloc` calls
//! and the requested bytes. Sending `SIGUSR1` to the process prints a snapshot to stderr as
//! `ALLOC_STATS allocs=<n> bytes=<n>`, so a benchmark can diff two snapshots and report the
//! allocations performed during the measurement window.

use std::alloc::{GlobalAlloc, Layout, System};
use std::sync::atomic::{AtomicU64, Ordering};

pub struct CountingAlloc;

static ALLOCS: AtomicU64 = AtomicU64::new(0);
static BYTES: AtomicU64 = AtomicU64::new(0);

// SAFETY: every method forwards to `System` unchanged; the counters are only bookkeeping.
unsafe impl GlobalAlloc for CountingAlloc {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        ALLOCS.fetch_add(1, Ordering::Relaxed);
        BYTES.fetch_add(layout.size() as u64, Ordering::Relaxed);
        System.alloc(layout)
    }

    unsafe fn alloc_zeroed(&self, layout: Layout) -> *mut u8 {
        ALLOCS.fetch_add(1, Ordering::Relaxed);
        BYTES.fetch_add(layout.size() as u64, Ordering::Relaxed);
        System.alloc_zeroed(layout)
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        System.dealloc(ptr, layout)
    }

    unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, new_size: usize) -> *mut u8 {
        ALLOCS.fetch_add(1, Ordering::Relaxed);
        BYTES.fetch_add(new_size as u64, Ordering::Relaxed);
        System.realloc(ptr, layout, new_size)
    }
}

/// Current `(allocation count, requested bytes)`.
pub fn snapshot() -> (u64, u64) {
    (
        ALLOCS.load(Ordering::Relaxed),
        BYTES.load(Ordering::Relaxed),
    )
}

/// Print a snapshot on every `SIGUSR1`.
#[cfg(unix)]
pub fn spawn_signal_reporter() {
    tokio::spawn(async {
        let Ok(mut sig) =
            tokio::signal::unix::signal(tokio::signal::unix::SignalKind::user_defined1())
        else {
            return;
        };
        while sig.recv().await.is_some() {
            let (allocs, bytes) = snapshot();
            eprintln!("ALLOC_STATS allocs={allocs} bytes={bytes}");
        }
    });
}

#[cfg(not(unix))]
pub fn spawn_signal_reporter() {}
