//! Bounds on work that runs ahead of the stream.
//!
//! `Window` hands out numbered tickets, takes results in any order and returns them in the order of
//! the tickets. `Gate` has the same bounds without an order. Both keep the first error and wake
//! everyone who waits. A ticket or pass that is dropped unfinished counts as an error, so a panic in a
//! worker cannot look like success. Credits are reserved in stream order and released by the stream or
//! by a worker, never by the one who waits for them, so the oldest task can always finish.
//!
//! Waking a thread costs more than a small file. The reader is woken only for the result that is next,
//! and a producer only when it fits and half of the tasks are done, which happens without its help.

use std::collections::VecDeque;
use std::sync::{Arc, Condvar, Mutex, MutexGuard};

use anyhow::anyhow;

use super::policy::Credits;

/// The other side has stopped. Its error, if any, is reported there.
#[derive(Debug, PartialEq, Eq)]
pub struct Stopped;

impl Credits {
    fn fits(&self, more: Credits, limit: Credits) -> bool {
        self.tasks + more.tasks <= limit.tasks
            && self.bytes + more.bytes <= limit.bytes
            && self.handles + more.handles <= limit.handles
    }

    fn add(&mut self, more: Credits) {
        self.tasks += more.tasks;
        self.bytes += more.bytes;
        self.handles += more.handles;
    }

    fn subtract(&mut self, less: Credits) {
        self.tasks -= less.tasks;
        self.bytes -= less.bytes;
        self.handles -= less.handles;
    }
}

/// Who waits for what. There is one producer.
fn may_wake(wanted: Option<Credits>, used: Credits, limit: Credits) -> bool {
    wanted.is_some_and(|wanted| used.tasks <= limit.tasks / 2 && used.fits(wanted, limit))
}

fn unfinished() -> anyhow::Error {
    anyhow!("A worker thread stopped unexpectedly")
}

struct WindowState<T> {
    /// Results from `first` on. `None` is still in work.
    slots: VecDeque<Option<(T, Credits)>>,
    first: u64,
    used: Credits,
    wanted: Option<Credits>,
    closed: bool,
    stopped: bool,
    error: Option<anyhow::Error>,
}

struct WindowShared<T> {
    limit: Credits,
    state: Mutex<WindowState<T>>,
    space: Condvar,
    ready: Condvar,
}

impl<T> WindowShared<T> {
    fn lock(&self) -> MutexGuard<'_, WindowState<T>> {
        self.state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    fn fail(&self, error: anyhow::Error) {
        let mut state = self.lock();
        if !state.stopped {
            state.stopped = true;
            state.error = Some(error);
        }
        self.wake_all(state);
    }

    fn wake_all(&self, state: MutexGuard<'_, WindowState<T>>) {
        drop(state);
        self.space.notify_all();
        self.ready.notify_all();
    }

    /// After a change of credits or results.
    fn wake(&self, state: MutexGuard<'_, WindowState<T>>) {
        let producer = may_wake(state.wanted, state.used, self.limit);
        let reader = matches!(state.slots.front(), Some(Some(_)));
        drop(state);
        if producer {
            self.space.notify_one();
        }
        if reader {
            self.ready.notify_one();
        }
    }
}

pub struct Window<T>(Arc<WindowShared<T>>);

impl<T> Clone for Window<T> {
    fn clone(&self) -> Self {
        Window(Arc::clone(&self.0))
    }
}

impl<T> Window<T> {
    pub fn new(limit: Credits) -> Window<T> {
        Window(Arc::new(WindowShared {
            limit,
            state: Mutex::new(WindowState {
                slots: VecDeque::with_capacity(limit.tasks),
                first: 0,
                used: Credits::default(),
                wanted: None,
                closed: false,
                stopped: false,
                error: None,
            }),
            space: Condvar::new(),
            ready: Condvar::new(),
        }))
    }

    /// Waits until the credits are free and takes the next place in the order. One task is added.
    pub fn reserve(&self, bytes: usize, handles: usize) -> Result<Ticket<T>, Stopped> {
        let held = Credits {
            tasks: 1,
            bytes,
            handles,
        };
        debug_assert!(Credits::default().fits(held, self.0.limit));
        let mut state = self.0.lock();
        while !state.stopped && !state.used.fits(held, self.0.limit) {
            state.wanted = Some(held);
            state = self
                .0
                .space
                .wait(state)
                .unwrap_or_else(|poisoned| poisoned.into_inner());
        }
        state.wanted = None;
        if state.stopped {
            return Err(Stopped);
        }
        state.used.add(held);
        state.slots.push_back(None);
        Ok(Ticket {
            ordinal: state.first + state.slots.len() as u64 - 1,
            held,
            window: Some(self.clone()),
        })
    }

    /// No more tickets follow.
    pub fn close(&self) {
        let mut state = self.0.lock();
        state.closed = true;
        self.0.wake_all(state);
    }

    pub fn fail(&self, error: anyhow::Error) {
        self.0.fail(error);
    }

    /// The reader has gone. Everyone who waits gets `Stopped`, and results in the window are dropped.
    pub fn stop(&self) {
        let mut state = self.0.lock();
        state.stopped = true;
        let dropped = std::mem::take(&mut state.slots);
        self.0.wake_all(state);
        drop(dropped);
    }

    /// Waits for the next result in order. `None` after the last one. An error of any task is
    /// returned at once, even if earlier results are missing.
    pub fn take(&self) -> anyhow::Result<Option<(T, Hold<T>)>> {
        let mut state = self.0.lock();
        loop {
            if state.stopped {
                return Err(state
                    .error
                    .take()
                    .unwrap_or_else(|| anyhow!("The work was cancelled")));
            }
            match state.slots.front() {
                Some(Some(_)) => {
                    let (value, held) = state.slots.pop_front().flatten().unwrap();
                    state.first += 1;
                    let window = self.clone();
                    return Ok(Some((value, Hold { held, window })));
                }
                None if state.closed => return Ok(None),
                _ => {
                    state = self
                        .0
                        .ready
                        .wait(state)
                        .unwrap_or_else(|poisoned| poisoned.into_inner());
                }
            }
        }
    }

    fn release(&self, credits: Credits) {
        let mut state = self.0.lock();
        state.used.subtract(credits);
        self.0.wake(state);
    }

    #[cfg(test)]
    pub fn used(&self) -> Credits {
        self.0.lock().used
    }
}

/// A place in the order and the credits for it.
pub struct Ticket<T> {
    ordinal: u64,
    held: Credits,
    window: Option<Window<T>>,
}

impl<T> Ticket<T> {
    /// Stores the result. Of the credits it keeps the task and what the result still needs.
    pub fn complete(mut self, value: T, bytes: usize, handles: usize) {
        let window = self.window.take().unwrap();
        let kept = Credits {
            tasks: 1,
            bytes,
            handles,
        };
        let mut state = window.0.lock();
        state.used.subtract(self.held);
        state.used.add(kept);
        if state.stopped {
            return;
        }
        let index = (self.ordinal - state.first) as usize;
        state.slots[index] = Some((value, kept));
        window.0.wake(state);
    }

    pub fn fail(mut self, error: anyhow::Error) {
        self.window.take().unwrap().fail(error);
    }
}

impl<T> Drop for Ticket<T> {
    fn drop(&mut self) {
        if let Some(window) = self.window.take() {
            window.fail(unfinished());
        }
    }
}

/// Credits of a result that is being consumed.
pub struct Hold<T> {
    held: Credits,
    window: Window<T>,
}

impl<T> Drop for Hold<T> {
    fn drop(&mut self) {
        self.window.release(self.held);
    }
}

struct GateState {
    used: Credits,
    wanted: Option<Credits>,
    stopped: bool,
    error: Option<anyhow::Error>,
}

/// Bounds without an order, for writes that can finish in any order.
#[derive(Clone)]
pub struct Gate(Arc<(Credits, Mutex<GateState>, Condvar)>);

impl Gate {
    pub fn new(limit: Credits) -> Gate {
        let state = GateState {
            used: Credits::default(),
            wanted: None,
            stopped: false,
            error: None,
        };
        Gate(Arc::new((limit, Mutex::new(state), Condvar::new())))
    }

    fn lock(&self) -> MutexGuard<'_, GateState> {
        self.0
            .1
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    /// Waits for free credits. After an error of any task it returns that error.
    pub fn reserve(&self, bytes: usize, handles: usize) -> anyhow::Result<Pass> {
        let held = Credits {
            tasks: 1,
            bytes,
            handles,
        };
        debug_assert!(Credits::default().fits(held, self.0.0));
        let mut state = self.lock();
        while !state.stopped && !state.used.fits(held, self.0.0) {
            state.wanted = Some(held);
            state = self
                .0
                .2
                .wait(state)
                .unwrap_or_else(|poisoned| poisoned.into_inner());
        }
        state.wanted = None;
        Self::check(&mut state)?;
        state.used.add(held);
        Ok(Pass {
            held,
            gate: self.clone(),
            finished: false,
        })
    }

    fn check(state: &mut GateState) -> anyhow::Result<()> {
        if state.stopped {
            return Err(state
                .error
                .take()
                .unwrap_or_else(|| anyhow!("The work was cancelled")));
        }
        Ok(())
    }

    /// Waits until every pass is back, then reports the first error.
    pub fn wait_idle(&self) -> anyhow::Result<()> {
        let mut state = self.lock();
        while state.used != Credits::default() {
            state = self
                .0
                .2
                .wait(state)
                .unwrap_or_else(|poisoned| poisoned.into_inner());
        }
        Self::check(&mut state)
    }

    fn fail(&self, error: anyhow::Error) {
        let mut state = self.lock();
        if !state.stopped {
            state.stopped = true;
            state.error = Some(error);
        }
    }
}

/// Permission to do one task.
pub struct Pass {
    held: Credits,
    gate: Gate,
    finished: bool,
}

impl Pass {
    pub fn finish(mut self, result: anyhow::Result<()>) {
        self.finished = true;
        if let Err(error) = result {
            self.gate.fail(error);
        }
    }
}

impl Drop for Pass {
    fn drop(&mut self) {
        if !self.finished {
            self.gate.fail(unfinished());
        }
        let mut state = self.gate.lock();
        state.used.subtract(self.held);
        let idle = state.used == Credits::default();
        if idle || state.stopped || may_wake(state.wanted, state.used, self.gate.0.0) {
            drop(state);
            self.gate.0.2.notify_one();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::mpsc::{Receiver, channel};
    use std::thread;
    use std::time::Duration;

    const LIMIT: Credits = Credits {
        tasks: 4,
        bytes: 100,
        handles: 3,
    };

    /// A hang becomes a failure instead of a test run that never ends.
    fn within<T: Send + 'static>(work: impl FnOnce() -> T + Send + 'static) -> T {
        let (sender, receiver) = channel();
        thread::spawn(move || sender.send(work()).ok());
        receiver
            .recv_timeout(Duration::from_secs(20))
            .expect("the test hangs")
    }

    /// Runs `work` on a thread and checks that it waits until `free` has run.
    fn waits_until<T: Send + 'static>(
        work: impl FnOnce() -> T + Send + 'static,
        free: impl FnOnce(),
    ) -> T {
        let (sender, receiver): (_, Receiver<T>) = channel();
        thread::spawn(move || sender.send(work()).ok());
        assert!(
            receiver.recv_timeout(Duration::from_millis(50)).is_err(),
            "it did not wait"
        );
        free();
        receiver
            .recv_timeout(Duration::from_secs(20))
            .expect("it still waits")
    }

    fn value<T>(taken: anyhow::Result<Option<(T, Hold<T>)>>) -> T {
        taken.unwrap().unwrap().0
    }

    #[test]
    fn results_come_back_in_the_order_of_the_tickets() {
        for tasks in [1, 2, 4] {
            let window = Window::new(Credits { tasks, ..LIMIT });
            let mut tickets: Vec<_> = (0..tasks).map(|_| window.reserve(1, 0).unwrap()).collect();
            for (index, ticket) in tickets.drain(..).enumerate().rev().collect::<Vec<_>>() {
                ticket.complete(index, 1, 0);
            }
            window.close();
            for index in 0..tasks {
                assert_eq!(value(window.take()), index);
            }
            assert!(window.take().unwrap().is_none());
            assert_eq!(window.used(), Credits::default());
        }
    }

    #[test]
    fn a_slow_first_task_holds_back_only_the_order() {
        let window = Window::new(LIMIT);
        let first = window.reserve(1, 0).unwrap();
        for index in 1..LIMIT.tasks {
            window.reserve(1, 0).unwrap().complete(index, 1, 0);
        }
        let taking = window.clone();
        let taken = waits_until(move || value(taking.take()), || first.complete(0, 1, 0));
        assert_eq!(taken, 0);
        for index in 1..LIMIT.tasks {
            assert_eq!(value(window.take()), index);
        }
    }

    #[test]
    fn a_full_window_admits_more_once_the_reader_is_done_with_enough_results() {
        for (bytes, handles, fitting) in [(0, 0, 4), (50, 0, 2), (0, 1, 3), (100, 3, 1)] {
            let window = Window::new(LIMIT);
            for index in 0..fitting {
                let ticket = window.reserve(bytes, handles).unwrap();
                ticket.complete(index, bytes, handles);
            }
            let (first, hold) = window.take().unwrap().unwrap();
            assert_eq!(first, 0);
            let more = window.clone();
            let reader = window.clone();
            // The first result is out of the window, but its memory and handle are still in use. Then
            // the reader goes on, as it always does, until nothing is ready.
            let ticket = waits_until(
                move || more.reserve(bytes, handles).unwrap(),
                move || {
                    drop(hold);
                    (1..fitting).for_each(|index| assert_eq!(value(reader.take()), index));
                },
            );
            ticket.complete(9, 0, 0);
        }
    }

    #[test]
    fn a_task_gives_back_what_its_result_does_not_need() {
        let window = Window::new(LIMIT);
        let ticket = window.reserve(100, 3).unwrap();
        let more = window.clone();
        let next = waits_until(
            move || more.reserve(90, 3).unwrap(),
            || ticket.complete(0, 10, 0),
        );
        next.complete(1, 0, 1);
        let used = Credits {
            tasks: 2,
            bytes: 10,
            handles: 1,
        };
        assert_eq!(window.used(), used);
    }

    #[test]
    fn the_first_error_reaches_everyone_even_out_of_order() {
        let window = Window::<usize>::new(LIMIT);
        let first = window.reserve(0, 0).unwrap();
        let second = window.reserve(100, 0).unwrap();
        let (taking, reserving) = (window.clone(), window.clone());
        let reserving = thread::spawn(move || reserving.reserve(100, 0).err());
        let error = waits_until(
            move || taking.take().err().unwrap().to_string(),
            move || second.fail(anyhow!("disk on fire")),
        );
        assert_eq!(error, "disk on fire");
        assert_eq!(within(move || reserving.join().unwrap()), Some(Stopped));
        // Later errors and results change nothing.
        first.fail(anyhow!("later"));
        assert_eq!(
            window.take().err().unwrap().to_string(),
            "The work was cancelled"
        );
        assert_eq!(window.reserve(0, 0).err(), Some(Stopped));
    }

    #[test]
    fn a_ticket_that_is_lost_in_a_panic_is_an_error() {
        let window = Window::<usize>::new(LIMIT);
        let ticket = window.reserve(0, 0).unwrap();
        let taking = window.clone();
        let error = waits_until(
            move || taking.take().err().unwrap().to_string(),
            move || {
                thread::spawn(move || {
                    let _ticket = ticket;
                    std::panic::resume_unwind(Box::new("without a message"));
                })
                .join()
                .unwrap_err();
            },
        );
        assert_eq!(error, "A worker thread stopped unexpectedly");
    }

    #[test]
    fn stopping_wakes_the_producer_and_accepts_late_results() {
        let window = Window::new(Credits { tasks: 1, ..LIMIT });
        let late = window.reserve(100, 0).unwrap();
        let (reserving, stopping) = (window.clone(), window.clone());
        let stopped = waits_until(
            move || reserving.reserve(0, 0).err(),
            move || stopping.stop(),
        );
        assert_eq!(stopped, Some(Stopped));
        late.complete(0, 100, 0);
    }

    #[test]
    fn a_gate_waits_for_credits_and_for_the_last_pass() {
        let gate = Gate::new(LIMIT);
        let first = gate.reserve(60, 1).unwrap();
        let empty_file = gate.reserve(0, 1).unwrap();
        let more = gate.clone();
        let second = waits_until(
            move || more.reserve(60, 1).unwrap(),
            || first.finish(Ok(())),
        );
        empty_file.finish(Ok(()));
        let idle = gate.clone();
        waits_until(move || idle.wait_idle(), || second.finish(Ok(()))).unwrap();
    }

    #[test]
    fn a_gate_reports_a_late_error_and_a_lost_pass() {
        let gate = Gate::new(LIMIT);
        let (good, bad) = (gate.reserve(0, 0).unwrap(), gate.reserve(0, 0).unwrap());
        bad.finish(Err(anyhow!("no space")));
        good.finish(Ok(()));
        assert_eq!(gate.wait_idle().unwrap_err().to_string(), "no space");
        assert!(gate.reserve(0, 0).is_err());

        let gate = Gate::new(LIMIT);
        drop(gate.reserve(0, 0).unwrap());
        assert_eq!(
            gate.wait_idle().unwrap_err().to_string(),
            unfinished().to_string()
        );
    }
}
