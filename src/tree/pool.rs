//! A few threads that run independent tasks. Tasks never wait for each other.

use std::collections::VecDeque;
use std::io;
use std::sync::{Arc, Condvar, Mutex, MutexGuard};
use std::thread::{Builder, JoinHandle};

struct Queue<J> {
    jobs: VecDeque<J>,
    idle: usize,
    closed: bool,
}

struct Shared<J> {
    queue: Mutex<Queue<J>>,
    ready: Condvar,
    run: Box<dyn Fn(J) + Send + Sync>,
}

impl<J> Shared<J> {
    fn lock(&self) -> MutexGuard<'_, Queue<J>> {
        self.queue
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    fn work(&self) {
        let mut queue = self.lock();
        loop {
            if let Some(job) = queue.jobs.pop_front() {
                drop(queue);
                (self.run)(job);
                queue = self.lock();
            } else if queue.closed {
                return;
            } else {
                queue.idle += 1;
                queue = self
                    .ready
                    .wait(queue)
                    .unwrap_or_else(|poisoned| poisoned.into_inner());
                queue.idle -= 1;
            }
        }
    }
}

/// Dropping the pool discards tasks that have not started and joins every thread.
pub struct Pool<J: Send + 'static> {
    shared: Arc<Shared<J>>,
    threads: Vec<JoinHandle<()>>,
    limit: usize,
}

impl<J: Send + 'static> Pool<J> {
    pub fn new(limit: usize, run: impl Fn(J) + Send + Sync + 'static) -> Pool<J> {
        assert!(limit > 0);
        Pool {
            shared: Arc::new(Shared {
                queue: Mutex::new(Queue {
                    jobs: VecDeque::new(),
                    idle: 0,
                    closed: false,
                }),
                ready: Condvar::new(),
                run: Box::new(run),
            }),
            threads: Vec::with_capacity(limit),
            limit,
        }
    }

    /// Never waits. The caller bounds the queue with credits. Threads start when there is work for them.
    pub fn submit(&mut self, job: J) -> io::Result<()> {
        let mut queue = self.shared.lock();
        queue.jobs.push_back(job);
        let short = queue.jobs.len() > queue.idle;
        drop(queue);
        self.shared.ready.notify_one();
        if short && self.threads.len() < self.limit {
            let shared = Arc::clone(&self.shared);
            match Builder::new()
                .name("files".into())
                .spawn(move || shared.work())
            {
                Ok(thread) => self.threads.push(thread),
                Err(error) if self.threads.is_empty() => return Err(error),
                Err(_) => self.limit = self.threads.len(),
            }
        }
        Ok(())
    }

    /// Runs what is queued and joins every thread.
    pub fn finish(mut self) {
        self.join();
    }

    fn join(&mut self) {
        self.shared.lock().closed = true;
        self.shared.ready.notify_all();
        for thread in self.threads.drain(..) {
            // The task that panicked has reported itself through its ticket or pass.
            thread.join().ok();
        }
    }
}

impl<J: Send + 'static> Drop for Pool<J> {
    fn drop(&mut self) {
        let discarded = std::mem::take(&mut self.shared.lock().jobs);
        drop(discarded);
        self.join();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Barrier;
    use std::sync::atomic::{AtomicUsize, Ordering::SeqCst};
    use std::sync::mpsc::{Sender, channel};
    use std::time::Duration;

    #[test]
    fn tasks_overlap_on_as_many_threads_as_there_are() {
        for workers in [1, 2, 4] {
            // Every task waits until all of them run at once, which only works on `workers` threads.
            let barrier = Arc::new(Barrier::new(workers));
            let (done, finished) = channel();
            let mut pool = Pool::new(workers, move |done: Sender<()>| {
                barrier.wait();
                done.send(()).unwrap();
            });
            for _ in 0..workers * 3 {
                pool.submit(done.clone()).unwrap();
            }
            for _ in 0..workers * 3 {
                finished
                    .recv_timeout(Duration::from_secs(20))
                    .expect("tasks do not overlap");
            }
            assert_eq!(pool.threads.len(), workers);
            pool.finish();
        }
    }

    #[test]
    fn threads_start_only_for_work_and_all_of_them_end() {
        let count = Arc::new(AtomicUsize::new(0));
        let shared = Arc::clone(&count);
        let mut pool = Pool::new(4, move |_: ()| {
            shared.fetch_add(1, SeqCst);
        });
        assert_eq!(pool.threads.len(), 0);
        for _ in 0..100 {
            pool.submit(()).unwrap();
        }
        pool.finish();
        assert_eq!(count.load(SeqCst), 100);
        // The threads held the only other reference.
        assert_eq!(Arc::strong_count(&count), 1);
    }

    #[test]
    fn dropping_discards_what_has_not_started_and_waits_for_the_rest() {
        let (started, is_running) = channel();
        let (release, wait) = channel::<()>();
        let wait = Mutex::new(wait);
        let count = Arc::new(AtomicUsize::new(0));
        let shared = Arc::clone(&count);
        let mut pool = Pool::new(1, move |_: Arc<()>| {
            started.send(()).unwrap();
            wait.lock().unwrap().recv().unwrap();
            shared.fetch_add(1, SeqCst);
        });
        let job = Arc::new(());
        for _ in 0..3 {
            pool.submit(Arc::clone(&job)).unwrap();
        }
        is_running.recv().unwrap();
        let dropping = std::thread::spawn(move || drop(pool));
        // The two waiting tasks go while the first one still runs.
        while Arc::strong_count(&job) > 2 {
            std::thread::yield_now();
        }
        assert_eq!(count.load(SeqCst), 0);
        release.send(()).unwrap();
        dropping.join().unwrap();
        assert_eq!(count.load(SeqCst), 1);
        assert_eq!(Arc::strong_count(&job), 1);
    }

    #[test]
    fn a_panic_does_not_block_the_end() {
        let mut pool = Pool::new(2, |fail: bool| {
            if fail {
                std::panic::resume_unwind(Box::new("without a message"));
            }
        });
        for fail in [true, false, true, true, false] {
            pool.submit(fail).unwrap();
        }
        drop(pool);
    }
}
