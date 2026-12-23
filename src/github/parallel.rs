//! A small bounded worker pool with ordered results.

use std::sync::atomic::{AtomicUsize, Ordering};
use std::thread;

/// Concurrent GitHub requests, on both sides of the token proxy. Enough to hide
/// round-trip latency, and far below GitHub's secondary limit on concurrency.
pub(crate) const WORKERS: usize = 6;

/// Apply `f` to every item on up to [`WORKERS`] threads. Results come back in
/// input order whatever order the work finished in.
pub(crate) fn parallel_map<T: Sync, R: Send>(items: &[T], f: impl Fn(&T) -> R + Sync) -> Vec<R> {
    let next = AtomicUsize::new(0);
    let work = || {
        let mut done = Vec::new();
        loop {
            let index = next.fetch_add(1, Ordering::Relaxed);
            let Some(item) = items.get(index) else {
                return done;
            };
            done.push((index, f(item)));
        }
    };
    let mut done: Vec<(usize, R)> = Vec::with_capacity(items.len());
    thread::scope(|scope| {
        let mut workers = Vec::new();
        for _ in 0..WORKERS.min(items.len()) {
            workers.push(scope.spawn(work));
        }
        for worker in workers {
            done.extend(worker.join().expect("lookup worker panicked"));
        }
    });
    done.sort_unstable_by_key(|(index, _)| *index);
    done.into_iter().map(|(_, result)| result).collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    #[test]
    fn keeps_input_order_and_bounds_concurrency() {
        let (running, peak) = (AtomicUsize::new(0), AtomicUsize::new(0));
        let items: Vec<u64> = (0..40).collect();
        let out = parallel_map(&items, |&i| {
            peak.fetch_max(running.fetch_add(1, Ordering::SeqCst) + 1, Ordering::SeqCst);
            // Later items finish first within a batch.
            thread::sleep(Duration::from_millis(12 - i % 6 * 2));
            running.fetch_sub(1, Ordering::SeqCst);
            i * 2
        });
        assert_eq!(out, items.iter().map(|i| i * 2).collect::<Vec<_>>());
        let peak = peak.load(Ordering::SeqCst);
        assert!((2..=WORKERS).contains(&peak), "peak concurrency was {peak}");
    }

    #[test]
    fn empty_input_spawns_nothing() {
        let none: [u8; 0] = [];
        assert_eq!(parallel_map(&none, |_| 0).len(), 0);
    }
}
