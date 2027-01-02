//! A mount's connections to its peer: a small pool, so one slow call does not hold every other
//! call through the same mount (ledger #5603, `docs/design/mount-crossing.md` 1.2 and 4).
//!
//! ★ Why a pool and not one connection. The protocol is strict request/reply on one stream, so
//! a connection carries one call at a time. With ONE connection per mount, under a mutex for the
//! whole round trip, a slow read of one name held every other name through that mount, and two
//! hosts mounting each other waited on each other's lock until a 300 s I/O deadline fired. Each
//! call now takes a connection of its own from the pool, dialing one when none is idle and the
//! pool is not full, and gives it back when the exchange is over. A full pool is waited on,
//! and that wait is bounded by the call's own [`Deadline`](crate::Deadline): the smaller of the
//! call deadline and the run's time left. Nothing on the wire changes: each connection says its
//! own hello, so an older peer is met at its own version on every connection.

use std::ops::{Deref, DerefMut};
use std::sync::{Condvar, Mutex};
use std::time::Instant;

use crate::Link;

/// How many connections a mount holds to its peer at most: the QUIC door's per-connection
/// bound on calls in flight (`MAX_CALLS_PER_CONNECTION`), so a mount over a Unix socket carries
/// as many calls at once as one over QUIC. An operator's `mount.connections` sets it
/// ([`IpcResolver::with_connections`](crate::IpcResolver::with_connections)).
pub const DEFAULT_CONNECTIONS: usize = 16;

/// How many connections the pool keeps idle beyond one for each call waiting (ledger #5603,
/// second and third rounds). Past it a connection given back is closed, so a busy moment does
/// not go on filling the peer's door for its idle limit (600 s) afterwards. Measured before this bound: a door
/// with 8 places behind 4 mounts, 4 slow reads each at once, refused 8 of 16 and went on
/// refusing new clients after the burst, because every connection stayed idle.
pub(crate) const MAX_IDLE: usize = 2;

/// The connections, idle and lent.
pub(crate) struct Pool {
    state: Mutex<State>,
    /// Signaled whenever a connection, or a place for one, is given back.
    freed: Condvar,
    size: usize,
}

struct State {
    /// Established connections no call is using, most recently used last.
    idle: Vec<Link>,
    /// Places taken: connections lent out, idle, or being dialed. Never above `size`.
    taken: usize,
    /// Calls waiting in [`Pool::lend`] or [`Pool::lend_established`]. A connection given
    /// back is kept for each of them, beyond [`MAX_IDLE`] (see [`State::keeps_another`]).
    waiting: usize,
}

impl State {
    /// Whether a connection given back now is kept idle: only while fewer than [`MAX_IDLE`]
    /// plus one for each waiter are idle (ledger #5603, third round). Keeping every one while
    /// anybody waited left 3 idle after 16 calls ended together with one waiter, and 6 with
    /// four: each waiter takes one, so what is left once they have is at most `MAX_IDLE`.
    fn keeps_another(&self) -> bool {
        self.idle.len() < MAX_IDLE + self.waiting
    }
}

/// Why no connection could be lent.
pub(crate) enum Refused {
    /// The wait for a free connection reached the instant given.
    Timeout,
    /// No other connection of this pool is out, so none will come back to wait for.
    Alone,
}

impl Pool {
    /// A pool of at most `size` connections (at least one), holding up to `size` of `idle`.
    pub(crate) fn new(size: usize, mut idle: Vec<Link>) -> Pool {
        let size = size.max(1);
        idle.truncate(size);
        Pool {
            state: Mutex::new(State {
                taken: idle.len(),
                idle,
                waiting: 0,
            }),
            freed: Condvar::new(),
            size,
        }
    }

    /// The idle connections, for a pool that replaces this one.
    pub(crate) fn into_idle(self) -> Vec<Link> {
        self.state.into_inner().expect("ipc pool lock").idle
    }

    /// The most connections this pool holds.
    pub(crate) fn size(&self) -> usize {
        self.size
    }

    /// A connection for one call: an idle one, else an empty place to dial one into when the
    /// pool is not full, else the first of either to come free before `until`. With no
    /// `until` the wait has no bound, as a call with no deadline has none anywhere else.
    pub(crate) fn lend(&self, until: Option<Instant>) -> Result<Lease<'_>, Refused> {
        let mut state = self.state.lock().expect("ipc pool lock");
        loop {
            if let Some(link) = state.idle.pop() {
                return Ok(Lease {
                    pool: self,
                    link: Some(link),
                });
            }
            if state.taken < self.size {
                state.taken += 1;
                return Ok(Lease {
                    pool: self,
                    link: None,
                });
            }
            state = self.wait(state, until)?;
        }
    }

    /// An ESTABLISHED connection, given back by another call, the first to come before
    /// `until`: never an empty place. For a call whose fresh connection the peer refused
    /// because its door was full (ledger #5603, second round): dialing again would only be
    /// refused again, but a connection this pool already holds is one the peer has admitted.
    /// [`Refused::Alone`] when no other connection of this pool is out to come back.
    pub(crate) fn lend_established(&self, until: Option<Instant>) -> Result<Lease<'_>, Refused> {
        let mut state = self.state.lock().expect("ipc pool lock");
        loop {
            if let Some(link) = state.idle.pop() {
                return Ok(Lease {
                    pool: self,
                    link: Some(link),
                });
            }
            if state.taken == 0 {
                return Err(Refused::Alone);
            }
            state = self.wait(state, until)?;
        }
    }

    /// Wait once for something to be given back, no later than `until`, counted as a waiter.
    fn wait<'a>(
        &'a self,
        mut state: std::sync::MutexGuard<'a, State>,
        until: Option<Instant>,
    ) -> Result<std::sync::MutexGuard<'a, State>, Refused> {
        let left = match until {
            None => None,
            Some(until) => {
                let left = until.saturating_duration_since(crate::now());
                if left.is_zero() {
                    return Err(Refused::Timeout);
                }
                Some(left)
            }
        };
        state.waiting += 1;
        let mut state = match left {
            None => self.freed.wait(state).expect("ipc pool lock"),
            Some(left) => {
                self.freed
                    .wait_timeout(state, left)
                    .expect("ipc pool lock")
                    .0
            }
        };
        state.waiting -= 1;
        Ok(state)
    }

    fn give_back(&self, link: Option<Link>) {
        let mut state = self.state.lock().expect("ipc pool lock");
        match link {
            // Kept for a waiter, or while few are idle. Otherwise closed, freeing its place,
            // so the peer's door is not held after a burst (see `MAX_IDLE`).
            Some(link) if state.keeps_another() => {
                state.idle.push(link);
            }
            // A spent or never-dialed connection frees its place; the next call dials afresh.
            Some(_) | None => state.taken -= 1,
        }
        drop(state);
        // All, not one: a waiter in `lend_established` cannot use an empty place, and
        // waking only it would leave a waiter in `lend` asleep beside a place it could use.
        self.freed.notify_all();
    }

    /// How many connections are idle and how many places are taken, for a test.
    #[cfg(test)]
    pub(crate) fn counts(&self) -> (usize, usize) {
        let state = self.state.lock().expect("ipc pool lock");
        (state.idle.len(), state.taken)
    }

    /// How many calls wait for a connection, for a test.
    #[cfg(test)]
    pub(crate) fn waiting(&self) -> usize {
        self.state.lock().expect("ipc pool lock").waiting
    }

    /// Add `links` idle, each in a place of its own, WITHOUT waking anyone: for a test that
    /// stands for connections given back together before any waiter has woken.
    #[cfg(test)]
    pub(crate) fn put_idle_unheard(&self, links: Vec<Link>) {
        let mut state = self.state.lock().expect("ipc pool lock");
        state.taken += links.len();
        assert!(state.taken <= self.size, "more places than the pool holds");
        state.idle.extend(links);
    }

    /// Run `look` over the idle connections, for a test that looks at what the pool keeps.
    #[cfg(test)]
    pub(crate) fn with_idle<R>(&self, look: impl FnOnce(&mut Vec<Link>) -> R) -> R {
        let mut state = self.state.lock().expect("ipc pool lock");
        let before = state.idle.len();
        let seen = look(&mut state.idle);
        // A test that drops idle connections frees their places, as a spent call does.
        let dropped = before.saturating_sub(state.idle.len());
        state.taken -= dropped;
        seen
    }
}

/// One call's connection: `None` until it is dialed, and `None` again once the call spends
/// it (any exchange that did not complete: a dead peer, a missed deadline that leaves a reply
/// in flight, a reply over the size limit). Given back on drop: a live connection goes back
/// idle, an empty place is freed. A lease dropped by a panic (the caller's upload reader, say)
/// closes its connection, whose exchange is in an unknown state.
pub(crate) struct Lease<'a> {
    pool: &'a Pool,
    link: Option<Link>,
}

impl Deref for Lease<'_> {
    type Target = Option<Link>;

    fn deref(&self) -> &Option<Link> {
        &self.link
    }
}

impl DerefMut for Lease<'_> {
    fn deref_mut(&mut self) -> &mut Option<Link> {
        &mut self.link
    }
}

impl Drop for Lease<'_> {
    fn drop(&mut self) {
        let link = self.link.take();
        self.pool
            .give_back(link.filter(|_| !std::thread::panicking()));
    }
}
