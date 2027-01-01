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
}

/// Why no connection could be lent.
pub(crate) enum Refused {
    /// The wait for a free connection reached the instant given.
    Timeout,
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
            state = match until {
                None => self.freed.wait(state).expect("ipc pool lock"),
                Some(until) => {
                    let left = until.saturating_duration_since(crate::now());
                    if left.is_zero() {
                        return Err(Refused::Timeout);
                    }
                    self.freed
                        .wait_timeout(state, left)
                        .expect("ipc pool lock")
                        .0
                }
            };
        }
    }

    fn give_back(&self, link: Option<Link>) {
        let mut state = self.state.lock().expect("ipc pool lock");
        match link {
            Some(link) => state.idle.push(link),
            // A spent or never-dialed connection frees its place; the next call dials afresh.
            None => state.taken -= 1,
        }
        drop(state);
        self.freed.notify_one();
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
/// it (a dead peer, or a missed deadline that leaves a reply in flight). Given back on drop:
/// a live connection goes back idle, an empty place is freed.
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
        self.pool.give_back(self.link.take());
    }
}
