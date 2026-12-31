//! A shared address table separating read and write capabilities, isolating
//! multiple observation sources, and providing cancel-safe wait futures.

mod wake_batch;

use self::wake_batch::WakeBatch;
use core::{
    fmt,
    future::Future,
    hash::{Hash, Hasher},
    marker::PhantomData,
    pin::Pin,
    task::{Context, Poll, Waker},
};
use std::{
    collections::{BTreeMap, HashMap, HashSet},
    sync::{Arc, Mutex, MutexGuard, PoisonError},
};

use sakuya_link::Link;

use crate::{
    ExternalAddressChange,
    external_lookup::{ExternalAddressLookup, ObservationVersion},
    network_change::LocalNetworkChanges,
    published::{CandidateAddressRef, CandidateKind, PublishedCandidateAddresses},
};

/// An open candidate address supplied by the host for publication.
pub struct OpenAddress<L: Link> {
    /// The externally reachable peer address.
    pub address: L::Peer,
    /// The local link end associated with this open address, if known.
    pub local: Option<L::Local>,
}

impl<L: Link> Clone for OpenAddress<L> {
    fn clone(&self) -> Self {
        Self {
            address: self.address.clone(),
            local: self.local.clone(),
        }
    }
}

impl<L: Link> PartialEq for OpenAddress<L> {
    fn eq(&self, other: &Self) -> bool {
        self.address == other.address && self.local == other.local
    }
}

impl<L: Link> Eq for OpenAddress<L> {}

impl<L: Link> Hash for OpenAddress<L> {
    fn hash<H: Hasher>(&self, state: &mut H) {
        self.address.hash(state);
        self.local.hash(state);
    }
}

impl<L: Link> fmt::Debug for OpenAddress<L>
where
    L::Peer: fmt::Debug,
    L::Local: fmt::Debug,
{
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("OpenAddress")
            .field("address", &self.address)
            .field("local", &self.local)
            .finish()
    }
}

/// A host-local candidate address supplied for hole punching.
pub struct LocalPunchAddress<L: Link> {
    /// The candidate peer address.
    pub address: L::Peer,
    /// The local link end that owns this address.
    pub local: L::Local,
}

impl<L: Link> Clone for LocalPunchAddress<L> {
    fn clone(&self) -> Self {
        Self {
            address: self.address.clone(),
            local: self.local.clone(),
        }
    }
}

impl<L: Link> PartialEq for LocalPunchAddress<L> {
    fn eq(&self, other: &Self) -> bool {
        self.address == other.address && self.local == other.local
    }
}

impl<L: Link> Eq for LocalPunchAddress<L> {}

impl<L: Link> Hash for LocalPunchAddress<L> {
    fn hash<H: Hasher>(&self, state: &mut H) {
        self.address.hash(state);
        self.local.hash(state);
    }
}

impl<L: Link> fmt::Debug for LocalPunchAddress<L>
where
    L::Peer: fmt::Debug,
    L::Local: fmt::Debug,
{
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("LocalPunchAddress")
            .field("address", &self.address)
            .field("local", &self.local)
            .finish()
    }
}

/// Paired write and read handles of a shared address table.
#[must_use = "keep the table or its writer to publish address updates"]
pub struct SharedAddressTable<L: Link> {
    /// Write handle for updating network epochs, sources, and published sets.
    pub writer: SharedAddressWriter<L>,
    /// Cloneable read-only handle implementing the three read traits.
    pub reader: SharedAddressReader<L>,
}

impl<L: Link> fmt::Debug for SharedAddressTable<L> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SharedAddressTable")
            .field("writer", &self.writer)
            .field("reader", &self.reader)
            .finish()
    }
}

impl<L: Link> SharedAddressTable<L> {
    /// Creates a new shared address table, returning its paired writer and
    /// reader handles.
    ///
    /// Dropping the last [`SharedAddressWriter`] ends local network updates.
    /// Remaining [`SourceRegistration`] handles can still update external
    /// observations and published candidates until the last one is dropped.
    ///
    /// A wait returns a newer epoch or publication version, or an observation
    /// version different from `seen`, even after that layer closes. It returns
    /// `None` only once the layer has closed and the reader has caught up.
    pub fn new() -> Self {
        let shared = Arc::new(SharedAddressInner {
            state: Mutex::new(SharedAddressState {
                writer_count: 1,
                source_count: 0,
                closed: false,
                network_epoch: 0,
                network_waiters: WaiterTable::default(),
                next_source_id: 0,
                sources: BTreeMap::new(),
                last_observation: 0,
                last_waiter: 0,
                locals: HashMap::new(),
                relay_addresses: Vec::new(),
                open_addresses: Vec::new(),
                local_punch_addresses: Vec::new(),
                published_version: 0,
                published: HashMap::new(),
                published_waiters: WaiterTable::default(),
            }),
            _link: PhantomData,
        });
        Self {
            writer: SharedAddressWriter {
                shared: Arc::clone(&shared),
            },
            reader: SharedAddressReader { shared },
        }
    }
}

impl<L: Link> Default for SharedAddressTable<L> {
    fn default() -> Self {
        Self::new()
    }
}

/// Creates a new shared address table, returning its [`SharedAddressTable`]
/// writer and reader handle pair.
///
/// Dropping the last [`SharedAddressWriter`] ends local network updates.
/// Remaining [`SourceRegistration`] handles can still update external
/// observations and published candidates until the last one is dropped.
///
/// A wait returns a newer epoch or publication version, or an observation
/// version different from `seen`, even after that layer closes. It returns
/// `None` only once the layer has closed and the reader has caught up.
pub fn shared_address_table<L: Link>() -> SharedAddressTable<L> {
    SharedAddressTable::new()
}

/// Read-only handle to a shared address table.
///
/// Implements [`LocalNetworkChanges`], [`ExternalAddressLookup`], and
/// [`PublishedCandidateAddresses`]. Holding or cloning a reader does not keep
/// the table open for updates.
///
/// Visitor callbacks passed to
/// [`visit_external_addresses`](ExternalAddressLookup::visit_external_addresses)
/// and
/// [`visit_published_candidates`](PublishedCandidateAddresses::visit_published_candidates)
/// run after the table's internal lock is released and may read or update the
/// same table. Each visit iterates the snapshot captured at entry and returns
/// its version, even if a callback changes the table.
pub struct SharedAddressReader<L: Link> {
    shared: Arc<SharedAddressInner<L>>,
}

impl<L: Link> Clone for SharedAddressReader<L> {
    fn clone(&self) -> Self {
        Self {
            shared: Arc::clone(&self.shared),
        }
    }
}

impl<L: Link> fmt::Debug for SharedAddressReader<L> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SharedAddressReader")
            .finish_non_exhaustive()
    }
}

impl<L: Link> LocalNetworkChanges for SharedAddressReader<L> {
    type WaitChange<'a>
        = NetworkChangeWait<'a, L>
    where
        Self: 'a;

    fn network_epoch(&self) -> u64 {
        self.shared.lock_state().network_epoch
    }

    fn wait_network_change(&self, seen: u64) -> Self::WaitChange<'_> {
        NetworkChangeWait {
            shared: &self.shared,
            seen,
            waiter_id: None,
        }
    }
}

impl<L: Link> ExternalAddressLookup<L> for SharedAddressReader<L> {
    type WaitChange<'a>
        = ExternalChangeWait<'a, L>
    where
        Self: 'a;

    fn observation_version(&self, local: &L::Local) -> ObservationVersion {
        self.shared.lock_state().observation_version(local)
    }

    fn visit_external_addresses(
        &self,
        local: &L::Local,
        mut visit: impl FnMut(&L::Peer),
    ) -> ObservationVersion {
        let (version, addresses) = {
            let state = self.shared.lock_state();
            let Some(entry) = state.locals.get(local) else {
                return ObservationVersion::EMPTY;
            };
            (
                entry.version,
                entry.addresses.iter().cloned().collect::<Vec<_>>(),
            )
        };
        for peer in &addresses {
            visit(peer);
        }
        version
    }

    fn wait_external_change<'a>(
        &'a self,
        local: &'a L::Local,
        seen: ObservationVersion,
    ) -> Self::WaitChange<'a> {
        ExternalChangeWait {
            shared: &self.shared,
            local,
            seen,
            waiter_id: None,
        }
    }
}

impl<L: Link> PublishedCandidateAddresses<L> for SharedAddressReader<L> {
    type WaitChange<'a>
        = PublishedChangeWait<'a, L>
    where
        Self: 'a;

    fn published_version(&self) -> u64 {
        self.shared.lock_state().published_version
    }

    fn visit_published_candidates(&self, mut visit: impl FnMut(CandidateAddressRef<'_, L>)) -> u64 {
        let (version, published) = {
            let state = self.shared.lock_state();
            let snapshot = state
                .published
                .iter()
                .map(|(address, entry)| (address.clone(), entry.local.clone(), entry.kind))
                .collect::<Vec<_>>();
            (state.published_version, snapshot)
        };
        for (address, local, kind) in &published {
            visit(CandidateAddressRef::new(address, local.as_ref(), *kind));
        }
        version
    }

    fn wait_published_change(&self, seen: u64) -> Self::WaitChange<'_> {
        PublishedChangeWait {
            shared: &self.shared,
            seen,
            waiter_id: None,
        }
    }
}

/// Write handle to a shared address table.
///
/// Cloning shares write access to the same table. When all writers and all
/// [`SourceRegistration`]s created from them are dropped, the table closes and
/// wakes every pending waiter.
#[must_use = "dropping the last writer ends local network updates"]
pub struct SharedAddressWriter<L: Link> {
    shared: Arc<SharedAddressInner<L>>,
}

impl<L: Link> Clone for SharedAddressWriter<L> {
    fn clone(&self) -> Self {
        let mut state = self.shared.lock_state();
        state.writer_count += 1;
        drop(state);
        Self {
            shared: Arc::clone(&self.shared),
        }
    }
}

impl<L: Link> Drop for SharedAddressWriter<L> {
    fn drop(&mut self) {
        self.shared.update_on_drop(|state, wakers| {
            state.writer_count -= 1;
            if state.writer_count == 0 {
                state.network_waiters.drain_into(wakers);
            }
            state.maybe_close_locked(wakers);
        });
    }
}

impl<L: Link> fmt::Debug for SharedAddressWriter<L> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SharedAddressWriter")
            .finish_non_exhaustive()
    }
}

impl<L: Link> SharedAddressWriter<L> {
    /// Signals a local network change by advancing `network_epoch` and waking
    /// Layer 1 waiters.
    ///
    /// Does not modify external address observations or published candidate
    /// versions, and never wakes Layer 2 or Layer 3 waiters.
    pub fn notify_network_change(&self) -> u64 {
        self.shared.update(|state, wakers| {
            allocate_id(&mut state.network_epoch);
            state.network_waiters.drain_into(wakers);
            state.network_epoch
        })
    }

    /// Registers a new isolated observation source, returning its handle.
    pub fn register_source(&self) -> SourceRegistration<L> {
        let id = {
            let mut state = self.shared.lock_state();
            let id = SourceId(state.next_source_id);
            allocate_id(&mut state.next_source_id);
            state.source_count += 1;
            state.sources.insert(id, Vec::new());
            id
        };
        SourceRegistration {
            shared: Arc::clone(&self.shared),
            id,
        }
    }

    /// Replaces the set of registered relay candidate addresses.
    pub fn set_relay_addresses(&self, addresses: impl IntoIterator<Item = L::Peer>) {
        let relay_addresses: Vec<L::Peer> = addresses.into_iter().collect();
        self.shared
            .replace_addresses(|state| state.relay_addresses = relay_addresses);
    }

    /// Replaces the set of registered open candidate addresses.
    pub fn set_open_addresses(&self, addresses: impl IntoIterator<Item = OpenAddress<L>>) {
        let open_addresses: Vec<OpenAddress<L>> = addresses.into_iter().collect();
        self.shared
            .replace_addresses(|state| state.open_addresses = open_addresses);
    }

    /// Replaces the set of host-local hole-punching candidate addresses.
    pub fn set_local_punch_addresses(
        &self,
        addresses: impl IntoIterator<Item = LocalPunchAddress<L>>,
    ) {
        let local_punch_addresses: Vec<LocalPunchAddress<L>> = addresses.into_iter().collect();
        self.shared
            .replace_addresses(|state| state.local_punch_addresses = local_punch_addresses);
    }
}

/// An isolated registration for one external address observation source.
///
/// Dropping the registration automatically clears all observations reported
/// through it and wakes affected waiters.
#[must_use = "dropping the registration removes this source and its addresses"]
pub struct SourceRegistration<L: Link> {
    shared: Arc<SharedAddressInner<L>>,
    id: SourceId,
}

impl<L: Link> fmt::Debug for SourceRegistration<L> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SourceRegistration")
            .field("id", &self.id.0)
            .finish_non_exhaustive()
    }
}

impl<L: Link> SourceRegistration<L> {
    /// Applies one [`ExternalAddressChange`] reported by this source.
    ///
    /// Updates only this source's slot. Only local ends whose deduplicated
    /// external address set actually changes have their observation version
    /// updated and their Layer 2 waiters woken. Updates Layer 3 only if the
    /// published candidate set changes. Never increments `network_epoch`.
    pub fn apply(&self, change: ExternalAddressChange<L>) {
        self.shared.update(|state, wakers| {
            let Some(affected_local) = state.apply_source_change_locked(self.id, change) else {
                return;
            };
            state.recompute_local_locked(&affected_local, wakers);
            state.recompute_published_locked(wakers);
        });
    }

    /// Clears all observations previously reported by this source, waking any
    /// affected Layer 2 and Layer 3 waiters. Idempotent.
    pub fn clear(&self) {
        self.shared.update(|state, wakers| {
            state.clear_source_locked(self.id, false, wakers);
        });
    }
}

impl<L: Link> Drop for SourceRegistration<L> {
    fn drop(&mut self) {
        self.shared.update_on_drop(|state, wakers| {
            state.clear_source_locked(self.id, true, wakers);
            state.source_count -= 1;
            state.maybe_close_locked(wakers);
        });
    }
}

/// Future returned by
/// [`SharedAddressReader::wait_network_change`](LocalNetworkChanges::wait_network_change).
#[must_use = "await this future to observe local network changes"]
pub struct NetworkChangeWait<'a, L: Link> {
    shared: &'a SharedAddressInner<L>,
    seen: u64,
    waiter_id: Option<u64>,
}

impl<L: Link> Future for NetworkChangeWait<'_, L> {
    type Output = Option<u64>;

    fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        let this = &mut *self;
        this.shared.poll_change(
            WaitTarget::Network,
            |state| {
                (
                    (state.network_epoch > this.seen).then_some(state.network_epoch),
                    state.writer_count == 0,
                )
            },
            &mut this.waiter_id,
            cx.waker(),
        )
    }
}

impl<L: Link> Drop for NetworkChangeWait<'_, L> {
    fn drop(&mut self) {
        if let Some(id) = self.waiter_id.take() {
            self.shared.cancel(WaitTarget::Network, id);
        }
    }
}

/// Future returned by
/// [`SharedAddressReader::wait_external_change`](ExternalAddressLookup::wait_external_change).
#[must_use = "await this future to observe external address changes"]
pub struct ExternalChangeWait<'a, L: Link> {
    shared: &'a SharedAddressInner<L>,
    local: &'a L::Local,
    seen: ObservationVersion,
    waiter_id: Option<u64>,
}

impl<L: Link> Future for ExternalChangeWait<'_, L> {
    type Output = Option<ObservationVersion>;

    fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        let this = &mut *self;
        this.shared.poll_change(
            WaitTarget::External(this.local),
            |state| {
                let current = state.observation_version(this.local);
                ((current != this.seen).then_some(current), state.closed)
            },
            &mut this.waiter_id,
            cx.waker(),
        )
    }
}

impl<L: Link> Drop for ExternalChangeWait<'_, L> {
    fn drop(&mut self) {
        if let Some(id) = self.waiter_id.take() {
            self.shared.cancel(WaitTarget::External(self.local), id);
        }
    }
}

/// Future returned by
/// [`SharedAddressReader::wait_published_change`](PublishedCandidateAddresses::wait_published_change).
#[must_use = "await this future to observe published candidate changes"]
pub struct PublishedChangeWait<'a, L: Link> {
    shared: &'a SharedAddressInner<L>,
    seen: u64,
    waiter_id: Option<u64>,
}

impl<L: Link> Future for PublishedChangeWait<'_, L> {
    type Output = Option<u64>;

    fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        let this = &mut *self;
        this.shared.poll_change(
            WaitTarget::Published,
            |state| {
                (
                    (state.published_version > this.seen).then_some(state.published_version),
                    state.closed,
                )
            },
            &mut this.waiter_id,
            cx.waker(),
        )
    }
}

impl<L: Link> Drop for PublishedChangeWait<'_, L> {
    fn drop(&mut self) {
        if let Some(id) = self.waiter_id.take() {
            self.shared.cancel(WaitTarget::Published, id);
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
struct SourceId(u64);

struct SourceEntry<L: Link> {
    local: L::Local,
    external: L::Peer,
}

struct SharedAddressInner<L: Link> {
    state: Mutex<SharedAddressState<L>>,
    // Invariant over `L` while remaining `Send + Sync` regardless of `L`.
    _link: PhantomData<fn() -> L>,
}

impl<L: Link> SharedAddressInner<L> {
    fn lock_state(&self) -> MutexGuard<'_, SharedAddressState<L>> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn update<R>(
        &self,
        change: impl FnOnce(&mut SharedAddressState<L>, &mut Vec<Waker>) -> R,
    ) -> R {
        let mut batch = WakeBatch::default();
        let result = change(&mut self.lock_state(), &mut batch.0);
        batch.wake();
        result
    }

    fn update_on_drop(&self, change: impl FnOnce(&mut SharedAddressState<L>, &mut Vec<Waker>)) {
        let mut batch = WakeBatch::default();
        change(&mut self.lock_state(), &mut batch.0);
        // Dropping the batch delivers every wake without propagating panics.
    }

    fn replace_addresses(&self, replace: impl FnOnce(&mut SharedAddressState<L>)) {
        self.update(|state, wakers| {
            replace(state);
            state.recompute_published_locked(wakers);
        });
    }

    fn poll_change<V>(
        &self,
        target: WaitTarget<'_, L>,
        change: impl FnOnce(&SharedAddressState<L>) -> (Option<V>, bool),
        id: &mut Option<u64>,
        waker: &Waker,
    ) -> Poll<Option<V>> {
        // Even clone and drop can call back into the table.
        let fresh = waker.clone();
        let mut state = self.lock_state();
        let (changed, closed) = change(&state);
        if changed.is_some() || closed {
            let retired = id.take().and_then(|id| state.remove_waiter(target, id));
            drop(state);
            drop(retired);
            return Poll::Ready(changed);
        }
        let key = *id.get_or_insert_with(|| allocate_id(&mut state.last_waiter).get());
        let retired = state.waiters(target).waiters.insert(key, fresh);
        drop(state);
        drop(retired);
        Poll::Pending
    }

    fn cancel(&self, target: WaitTarget<'_, L>, id: u64) {
        let retired = self.lock_state().remove_waiter(target, id);
        drop(retired);
    }
}

enum WaitTarget<'a, L: Link> {
    Network,
    External(&'a L::Local),
    Published,
}

// These operations cannot report exhaustion. Stop before reusing a source,
// snapshot or waiter identity.
fn allocate_id(last: &mut u64) -> core::num::NonZeroU64 {
    let Some(id) = next_id(*last) else {
        std::process::abort();
    };
    *last = id.get();
    id
}

fn next_id(last: u64) -> Option<core::num::NonZeroU64> {
    last.checked_add(1).and_then(core::num::NonZeroU64::new)
}

struct SharedAddressState<L: Link> {
    writer_count: usize,
    source_count: usize,
    closed: bool,
    network_epoch: u64,
    network_waiters: WaiterTable,
    next_source_id: u64,
    sources: BTreeMap<SourceId, Vec<SourceEntry<L>>>,
    last_observation: u64,
    // A notified future can outlive the local entry that held its waker.
    // Recreating that entry must never reuse the future's registration key.
    last_waiter: u64,
    locals: HashMap<L::Local, LocalObservationState<L>>,
    relay_addresses: Vec<L::Peer>,
    open_addresses: Vec<OpenAddress<L>>,
    local_punch_addresses: Vec<LocalPunchAddress<L>>,
    published_version: u64,
    published: HashMap<L::Peer, PublishedCandidate<L>>,
    published_waiters: WaiterTable,
}

impl<L: Link> SharedAddressState<L> {
    fn observation_version(&self, local: &L::Local) -> ObservationVersion {
        self.locals
            .get(local)
            .map_or(ObservationVersion::EMPTY, |entry| entry.version)
    }

    fn waiters(&mut self, target: WaitTarget<'_, L>) -> &mut WaiterTable {
        match target {
            WaitTarget::Network => &mut self.network_waiters,
            WaitTarget::Published => &mut self.published_waiters,
            WaitTarget::External(local) => {
                let entry = match self.locals.get_mut(local) {
                    Some(entry) => entry,
                    None => self.locals.entry(local.clone()).or_default(),
                };
                &mut entry.waiters
            }
        }
    }

    fn remove_waiter(&mut self, target: WaitTarget<'_, L>, id: u64) -> Option<Waker> {
        match target {
            WaitTarget::Network => self.network_waiters.remove(id),
            WaitTarget::Published => self.published_waiters.remove(id),
            WaitTarget::External(local) => {
                let entry = self.locals.get_mut(local)?;
                let retired = entry.waiters.remove(id);
                if entry.can_prune() {
                    self.locals.remove(local);
                }
                retired
            }
        }
    }

    fn apply_source_change_locked(
        &mut self,
        source_id: SourceId,
        change: ExternalAddressChange<L>,
    ) -> Option<L::Local> {
        let entries = self.sources.entry(source_id).or_default();
        match change {
            ExternalAddressChange::Observed { local, external } => {
                if let Some(existing) = entries.iter_mut().find(|entry| entry.local == local) {
                    if existing.external == external {
                        return None;
                    }
                    existing.external = external;
                } else {
                    entries.push(SourceEntry {
                        local: local.clone(),
                        external,
                    });
                }
                Some(local)
            }
            ExternalAddressChange::Lost { local } => {
                let pos = entries.iter().position(|entry| entry.local == local)?;
                entries.remove(pos);
                Some(local)
            }
        }
    }

    fn clear_source_locked(
        &mut self,
        source_id: SourceId,
        remove_slot: bool,
        wakers: &mut Vec<Waker>,
    ) {
        let removed = if remove_slot {
            self.sources.remove(&source_id).unwrap_or_default()
        } else if let Some(entries) = self.sources.get_mut(&source_id) {
            core::mem::take(entries)
        } else {
            return;
        };
        if removed.is_empty() {
            return;
        }
        let mut seen_locals = HashSet::with_capacity(removed.len());
        for entry in removed {
            if seen_locals.insert(entry.local.clone()) {
                self.recompute_local_locked(&entry.local, wakers);
            }
        }
        self.recompute_published_locked(wakers);
    }

    fn recompute_local_locked(&mut self, local: &L::Local, wakers: &mut Vec<Waker>) {
        let mut new_addresses = HashSet::new();
        for entries in self.sources.values() {
            for entry in entries {
                if entry.local == *local {
                    new_addresses.insert(entry.external.clone());
                }
            }
        }
        if new_addresses.is_empty() {
            if let Some(mut entry) = self.locals.remove(local) {
                entry.waiters.drain_into(wakers);
            }
            return;
        }
        let entry = self.locals.entry(local.clone()).or_default();
        if entry.addresses != new_addresses {
            entry.version = allocate_id(&mut self.last_observation).into();
            entry.addresses = new_addresses;
            entry.waiters.drain_into(wakers);
        }
    }

    fn recompute_published_locked(&mut self, wakers: &mut Vec<Waker>) {
        let mut new_published: HashMap<L::Peer, PublishedCandidate<L>> = HashMap::new();
        for address in &self.relay_addresses {
            new_published
                .entry(address.clone())
                .or_insert(PublishedCandidate {
                    local: None,
                    kind: CandidateKind::Relay,
                });
        }
        for open in &self.open_addresses {
            new_published
                .entry(open.address.clone())
                .or_insert_with(|| PublishedCandidate {
                    local: open.local.clone(),
                    kind: CandidateKind::Open,
                });
        }
        for punch in &self.local_punch_addresses {
            new_published
                .entry(punch.address.clone())
                .or_insert_with(|| PublishedCandidate {
                    local: Some(punch.local.clone()),
                    kind: CandidateKind::Punch,
                });
        }
        for entries in self.sources.values() {
            for entry in entries {
                new_published
                    .entry(entry.external.clone())
                    .or_insert_with(|| PublishedCandidate {
                        local: Some(entry.local.clone()),
                        kind: CandidateKind::Punch,
                    });
            }
        }
        if new_published != self.published {
            self.published = new_published;
            allocate_id(&mut self.published_version);
            self.published_waiters.drain_into(wakers);
        }
    }

    fn maybe_close_locked(&mut self, wakers: &mut Vec<Waker>) {
        if self.writer_count == 0 && self.source_count == 0 && !self.closed {
            self.closed = true;
            self.network_waiters.drain_into(wakers);
            self.locals.retain(|_, entry| {
                entry.waiters.drain_into(wakers);
                !entry.can_prune()
            });
            self.published_waiters.drain_into(wakers);
        }
    }
}

struct LocalObservationState<L: Link> {
    version: ObservationVersion,
    addresses: HashSet<L::Peer>,
    waiters: WaiterTable,
}

impl<L: Link> Default for LocalObservationState<L> {
    fn default() -> Self {
        Self {
            version: ObservationVersion::EMPTY,
            addresses: HashSet::new(),
            waiters: WaiterTable::default(),
        }
    }
}

impl<L: Link> LocalObservationState<L> {
    fn can_prune(&self) -> bool {
        self.addresses.is_empty() && self.waiters.is_empty()
    }
}

struct PublishedCandidate<L: Link> {
    local: Option<L::Local>,
    kind: CandidateKind,
}

impl<L: Link> PartialEq for PublishedCandidate<L> {
    fn eq(&self, other: &Self) -> bool {
        self.local == other.local && self.kind == other.kind
    }
}

impl<L: Link> Eq for PublishedCandidate<L> {}

#[derive(Default)]
struct WaiterTable {
    waiters: HashMap<u64, Waker>,
}

impl WaiterTable {
    fn remove(&mut self, id: u64) -> Option<Waker> {
        self.waiters.remove(&id)
    }

    fn drain_into(&mut self, out: &mut Vec<Waker>) {
        out.extend(self.waiters.drain().map(|(_, waker)| waker));
    }

    fn is_empty(&self) -> bool {
        self.waiters.is_empty()
    }
}

#[cfg(test)]
mod tests;
