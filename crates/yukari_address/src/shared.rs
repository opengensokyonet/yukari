//! A shared address table separating read and write capabilities, isolating
//! multiple observation sources, and providing cancel-safe wait futures.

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
    external_lookup::ExternalAddressLookup,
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
    /// The table stays open as long as at least one [`SharedAddressWriter`] or
    /// [`SourceRegistration`] remains alive. Once all writers and source
    /// registrations are dropped, pending and future waiters resolve to `None`.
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
/// The table stays open as long as at least one [`SharedAddressWriter`] or
/// [`SourceRegistration`] remains alive. Once all writers and source
/// registrations are dropped, pending and future waiters resolve to `None`.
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
/// run while holding the table's internal lock; they should be short and must
/// not call back into the same table.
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

    fn observation_version(&self, local: &L::Local) -> u64 {
        self.shared
            .lock_state()
            .locals
            .get(local)
            .map_or(0, |entry| entry.version)
    }

    fn visit_external_addresses(&self, local: &L::Local, mut visit: impl FnMut(&L::Peer)) -> u64 {
        let state = self.shared.lock_state();
        let Some(entry) = state.locals.get(local) else {
            return 0;
        };
        for peer in &entry.addresses {
            visit(peer);
        }
        entry.version
    }

    fn wait_external_change<'a>(&'a self, local: &'a L::Local, seen: u64) -> Self::WaitChange<'a> {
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
        let state = self.shared.lock_state();
        for (address, entry) in &state.published {
            visit(CandidateAddressRef::new(
                address,
                entry.local.as_ref(),
                entry.kind,
            ));
        }
        state.published_version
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
        let mut wakers = Vec::new();
        {
            let mut state = self.shared.lock_state();
            state.writer_count -= 1;
            if state.writer_count == 0 {
                state.network_waiters.drain_into(&mut wakers);
            }
            state.maybe_close_locked(&mut wakers);
        }
        wake_all(wakers);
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
        let mut wakers = Vec::new();
        let epoch = {
            let mut state = self.shared.lock_state();
            state.network_epoch += 1;
            state.network_waiters.drain_into(&mut wakers);
            state.network_epoch
        };
        wake_all(wakers);
        epoch
    }

    /// Registers a new isolated observation source, returning its handle.
    pub fn register_source(&self) -> SourceRegistration<L> {
        let id = {
            let mut state = self.shared.lock_state();
            let id = SourceId(state.next_source_id);
            state.next_source_id += 1;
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
        let mut wakers = Vec::new();
        {
            let mut state = self.shared.lock_state();
            state.relay_addresses = relay_addresses;
            state.recompute_published_locked(&mut wakers);
        }
        wake_all(wakers);
    }

    /// Replaces the set of registered open candidate addresses.
    pub fn set_open_addresses(&self, addresses: impl IntoIterator<Item = OpenAddress<L>>) {
        let open_addresses: Vec<OpenAddress<L>> = addresses.into_iter().collect();
        let mut wakers = Vec::new();
        {
            let mut state = self.shared.lock_state();
            state.open_addresses = open_addresses;
            state.recompute_published_locked(&mut wakers);
        }
        wake_all(wakers);
    }

    /// Replaces the set of host-local hole-punching candidate addresses.
    pub fn set_local_punch_addresses(
        &self,
        addresses: impl IntoIterator<Item = LocalPunchAddress<L>>,
    ) {
        let local_punch_addresses: Vec<LocalPunchAddress<L>> = addresses.into_iter().collect();
        let mut wakers = Vec::new();
        {
            let mut state = self.shared.lock_state();
            state.local_punch_addresses = local_punch_addresses;
            state.recompute_published_locked(&mut wakers);
        }
        wake_all(wakers);
    }
}

/// An isolated registration for one external address observation source.
///
/// Dropping the registration automatically clears all observations reported
/// through it and wakes affected waiters.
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
    /// incremented and their Layer 2 waiters woken. Updates Layer 3 only if the
    /// published candidate set changes. Never increments `network_epoch`.
    pub fn apply(&self, change: ExternalAddressChange<L>) {
        let mut wakers = Vec::new();
        {
            let mut state = self.shared.lock_state();
            let Some(affected_local) = state.apply_source_change_locked(self.id, change) else {
                return;
            };
            state.recompute_local_locked(&affected_local, &mut wakers);
            state.recompute_published_locked(&mut wakers);
        }
        wake_all(wakers);
    }

    /// Clears all observations previously reported by this source, waking any
    /// affected Layer 2 and Layer 3 waiters. Idempotent.
    pub fn clear(&self) {
        let mut wakers = Vec::new();
        {
            let mut state = self.shared.lock_state();
            state.clear_source_locked(self.id, false, &mut wakers);
        }
        wake_all(wakers);
    }
}

impl<L: Link> Drop for SourceRegistration<L> {
    fn drop(&mut self) {
        let mut wakers = Vec::new();
        {
            let mut state = self.shared.lock_state();
            state.clear_source_locked(self.id, true, &mut wakers);
            state.source_count -= 1;
            state.maybe_close_locked(&mut wakers);
        }
        wake_all(wakers);
    }
}

/// Future returned by
/// [`SharedAddressReader::wait_network_change`](LocalNetworkChanges::wait_network_change).
pub struct NetworkChangeWait<'a, L: Link> {
    shared: &'a SharedAddressInner<L>,
    seen: u64,
    waiter_id: Option<u64>,
}

impl<L: Link> Future for NetworkChangeWait<'_, L> {
    type Output = Option<u64>;

    fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        let this = &mut *self;
        let mut state = this.shared.lock_state();
        let version = state.network_epoch;
        let closed = state.writer_count == 0;
        poll_version_wait(
            version,
            this.seen,
            closed,
            &mut state.network_waiters,
            &mut this.waiter_id,
            cx.waker(),
        )
    }
}

impl<L: Link> Drop for NetworkChangeWait<'_, L> {
    fn drop(&mut self) {
        if let Some(id) = self.waiter_id.take() {
            self.shared.lock_state().network_waiters.remove_id(id);
        }
    }
}

/// Future returned by
/// [`SharedAddressReader::wait_external_change`](ExternalAddressLookup::wait_external_change).
pub struct ExternalChangeWait<'a, L: Link> {
    shared: &'a SharedAddressInner<L>,
    local: &'a L::Local,
    seen: u64,
    waiter_id: Option<u64>,
}

impl<L: Link> Future for ExternalChangeWait<'_, L> {
    type Output = Option<u64>;

    fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        let this = &mut *self;
        let mut state = this.shared.lock_state();
        let closed = state.closed;

        let version = state.locals.get(this.local).map_or(0, |e| e.version);
        if version > this.seen {
            if let Some(id) = this.waiter_id.take()
                && let Some(entry) = state.locals.get_mut(this.local)
            {
                entry.waiters.remove_id(id);
            }
            return Poll::Ready(Some(version));
        }
        if closed {
            if let Some(id) = this.waiter_id.take()
                && let Some(entry) = state.locals.get_mut(this.local)
            {
                entry.waiters.remove_id(id);
                if entry.can_prune() {
                    state.locals.remove(this.local);
                }
            }
            return Poll::Ready(None);
        }

        let entry = match state.locals.get_mut(this.local) {
            Some(entry) => entry,
            None => state.locals.entry(this.local.clone()).or_default(),
        };
        entry
            .waiters
            .register_or_update(&mut this.waiter_id, cx.waker());
        Poll::Pending
    }
}

impl<L: Link> Drop for ExternalChangeWait<'_, L> {
    fn drop(&mut self) {
        if let Some(id) = self.waiter_id.take() {
            let mut state = self.shared.lock_state();
            if let Some(entry) = state.locals.get_mut(self.local) {
                entry.waiters.remove_id(id);
                if entry.can_prune() {
                    state.locals.remove(self.local);
                }
            }
        }
    }
}

/// Future returned by
/// [`SharedAddressReader::wait_published_change`](PublishedCandidateAddresses::wait_published_change).
pub struct PublishedChangeWait<'a, L: Link> {
    shared: &'a SharedAddressInner<L>,
    seen: u64,
    waiter_id: Option<u64>,
}

impl<L: Link> Future for PublishedChangeWait<'_, L> {
    type Output = Option<u64>;

    fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        let this = &mut *self;
        let mut state = this.shared.lock_state();
        let version = state.published_version;
        let closed = state.closed;
        poll_version_wait(
            version,
            this.seen,
            closed,
            &mut state.published_waiters,
            &mut this.waiter_id,
            cx.waker(),
        )
    }
}

impl<L: Link> Drop for PublishedChangeWait<'_, L> {
    fn drop(&mut self) {
        if let Some(id) = self.waiter_id.take() {
            self.shared.lock_state().published_waiters.remove_id(id);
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
        // Recover from poison because mutating paths update state atomically
        // without user callbacks, and `visit_*` callbacks are read-only.
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

struct SharedAddressState<L: Link> {
    writer_count: usize,
    source_count: usize,
    closed: bool,
    network_epoch: u64,
    network_waiters: WaiterTable,
    next_source_id: u64,
    sources: BTreeMap<SourceId, Vec<SourceEntry<L>>>,
    locals: HashMap<L::Local, LocalObservationState<L>>,
    relay_addresses: Vec<L::Peer>,
    open_addresses: Vec<OpenAddress<L>>,
    local_punch_addresses: Vec<LocalPunchAddress<L>>,
    published_version: u64,
    published: HashMap<L::Peer, PublishedCandidate<L>>,
    published_waiters: WaiterTable,
}

impl<L: Link> SharedAddressState<L> {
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
        match self.locals.get_mut(local) {
            Some(entry) => {
                if entry.addresses != new_addresses {
                    entry.addresses = new_addresses;
                    entry.version += 1;
                    entry.waiters.drain_into(wakers);
                }
            }
            None if !new_addresses.is_empty() => {
                self.locals.insert(
                    local.clone(),
                    LocalObservationState {
                        version: 1,
                        addresses: new_addresses,
                        waiters: WaiterTable::default(),
                    },
                );
            }
            None => {}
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
            self.published_version += 1;
            self.published_waiters.drain_into(wakers);
        }
    }

    fn maybe_close_locked(&mut self, wakers: &mut Vec<Waker>) {
        if self.writer_count == 0 && self.source_count == 0 && !self.closed {
            self.closed = true;
            self.network_waiters.drain_into(wakers);
            for entry in self.locals.values_mut() {
                entry.waiters.drain_into(wakers);
            }
            self.published_waiters.drain_into(wakers);
        }
    }
}

struct LocalObservationState<L: Link> {
    version: u64,
    addresses: HashSet<L::Peer>,
    waiters: WaiterTable,
}

impl<L: Link> Default for LocalObservationState<L> {
    fn default() -> Self {
        Self {
            version: 0,
            addresses: HashSet::new(),
            waiters: WaiterTable::default(),
        }
    }
}

impl<L: Link> LocalObservationState<L> {
    fn can_prune(&self) -> bool {
        self.version == 0 && self.addresses.is_empty() && self.waiters.is_empty()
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
    next_id: u64,
    waiters: HashMap<u64, Waker>,
}

impl WaiterTable {
    fn register_or_update(&mut self, slot: &mut Option<u64>, waker: &Waker) {
        if let Some(id) = *slot
            && let Some(existing) = self.waiters.get_mut(&id)
        {
            if !existing.will_wake(waker) {
                existing.clone_from(waker);
            }
            return;
        }
        let id = self.next_id;
        self.next_id += 1;
        self.waiters.insert(id, waker.clone());
        *slot = Some(id);
    }

    fn remove(&mut self, slot: &mut Option<u64>) {
        if let Some(id) = slot.take() {
            self.waiters.remove(&id);
        }
    }

    fn remove_id(&mut self, id: u64) {
        self.waiters.remove(&id);
    }

    fn drain_into(&mut self, out: &mut Vec<Waker>) {
        out.extend(self.waiters.drain().map(|(_, waker)| waker));
    }

    fn is_empty(&self) -> bool {
        self.waiters.is_empty()
    }
}

fn poll_version_wait(
    version: u64,
    seen: u64,
    closed: bool,
    waiters: &mut WaiterTable,
    waiter_id: &mut Option<u64>,
    waker: &Waker,
) -> Poll<Option<u64>> {
    if version > seen {
        waiters.remove(waiter_id);
        return Poll::Ready(Some(version));
    }
    if closed {
        waiters.remove(waiter_id);
        return Poll::Ready(None);
    }
    waiters.register_or_update(waiter_id, waker);
    Poll::Pending
}

fn wake_all(wakers: Vec<Waker>) {
    for waker in wakers {
        waker.wake();
    }
}

#[cfg(test)]
mod tests;
