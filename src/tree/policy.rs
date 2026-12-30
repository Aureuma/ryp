//! How much work runs ahead of the one ordered stream. Nothing here changes a byte of the format.

use crate::platform;

/// Files up to this size are read or written as a whole by a worker. Larger ones are streamed.
const SMALL_FILE: usize = 256 * 1024;
const TASKS: usize = 32;
const PLAINTEXT_BYTES: usize = 8 * 1024 * 1024;
const HANDLES: usize = 32;
/// Handles besides those of workers: standard streams, input, output and stage, and one per level.
const REQUIRED_HANDLES: usize = 32 + super::LIMITS.depth;

/// Tasks, plaintext bytes and handles that work ahead of the stream may hold together.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Credits {
    pub tasks: usize,
    pub bytes: usize,
    pub handles: usize,
}

#[derive(Clone, Copy, Debug)]
pub struct Policy {
    /// Zero does everything on the thread that reads or writes the stream.
    pub workers: usize,
    pub small_file: usize,
    pub credits: Credits,
}

/// More only wait for the locks of the filesystem.
const MAX_WORKERS: usize = 4;

impl Policy {
    /// `default_workers` is the number that was measured to be useful for this direction.
    /// `RYP_TREE_WORKERS` overrides it in tests and benchmarks.
    pub fn new(default_workers: usize) -> Policy {
        let handles = platform::raise_handle_limit();
        let cores = std::thread::available_parallelism().map_or(1, |cores| cores.get());
        let workers = std::env::var("RYP_TREE_WORKERS")
            .ok()
            .and_then(|workers| workers.parse().ok())
            .map(|workers: usize| workers.min(MAX_WORKERS))
            .unwrap_or(if cores == 1 { 0 } else { default_workers });
        let roomy = handles >= REQUIRED_HANDLES + HANDLES;
        Policy::with_workers(if roomy { workers } else { 0 })
    }

    pub fn with_workers(workers: usize) -> Policy {
        Policy {
            workers,
            small_file: SMALL_FILE,
            credits: Credits {
                tasks: TASKS,
                bytes: PLAINTEXT_BYTES,
                handles: HANDLES,
            },
        }
    }
}
