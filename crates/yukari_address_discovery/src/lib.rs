//! External address changes from a separate QUIC address discovery (QAD)
//! connection. Requires the standard library, like `yukari_address`.
//!
//! Configure the provider to supply observations and this endpoint to
//! receive them. Use the same local ends for traversal and discovery. Run
//! the provider connection and its keep-alive alongside
//! [the address driver](yukari_address::driver::drive_external_address_source).
//! A mapping seen by this provider may differ for another destination.
#![feature(impl_trait_in_assoc_type)]
#![warn(missing_docs)]
#![forbid(unsafe_code)]

use nitori_hetero::sum::Sum;
use sakuya_connection_address_discovery::{ReadObservedAddresses, WatchObservedAddresses};
use sakuya_link::Link;
use sakuya_stream_v1::connection::ConnectionClosedError;
use snafu::{ResultExt, Snafu};
use std::collections::{HashMap, VecDeque};
use yukari_address::{ExternalAddressChange, ExternalAddressSource};

// One provider normally reports one link per interface. Allow 32 dual-stack
// interfaces. Disjoint snapshots cost 64 removals plus 64 additions. Budget
// each queue slot at size_of::<ExternalAddressChange<L>>(), plus any storage
// owned by the cloned IDs. For each map entry add both IDs and an estimated
// two words for hash metadata and spare buckets (socket IDs are inline).
const MAX_REPORTS: usize = 64;

/// A terminal failure of a provider's external address source.
///
/// Discard all observations from the source on either failure. The shared
/// address driver does this automatically.
#[derive(Debug, Snafu)]
pub enum QadSourceError<C> {
    /// The provider connection closed or started closing.
    #[snafu(display("the address discovery connection closed"))]
    Closed {
        /// The original connection error, including the close reason.
        source: ConnectionClosedError<C>,
    },
    /// A single read contained more than 64 reporting links.
    #[snafu(display("more than {MAX_REPORTS} links reported addresses"))]
    TooManyReports,
}

/// External addresses learned through one QAD provider connection.
///
/// The first poll reads existing observations. Subsequent reads may coalesce
/// notifications. Changes from a snapshot are delivered together unless
/// the connection closes or a read exceeds the limit. Either failure
/// invalidates the entire snapshot immediately.
/// Removals precede additions so churn cannot grow the consumer's table.
/// Changing an address in place gives only an observed address.
///
/// The observer determines which alternative of the endpoint's peer sum to
/// use. A link whose alternative cannot hold a socket address contributes
/// nothing. If reports for one local end disagree, it has no usable mapping
/// until they agree again. Either situation can withdraw a previous mapping.
///
/// The source accepts at most 64 reporting links per snapshot, keeping one
/// mapping per local end and at most 128 changes between successive snapshots.
/// Exceeding this limit ends the source without publishing a partial read.
/// Dropping a pending wait consumes no change.
///
/// As with the underlying watch, cloning local and peer identifiers must
/// neither block nor re-enter the connection. Conversion, comparison and
/// disposal of the copies take place after the connection loan ends.
/// The underlying QAD watch may wake a task within a connection loan.
/// Use a scheduler that defers polling instead of synchronously re-entering it.
pub struct QadAddressSource<L: Link, W> {
    watch: W,
    previous: HashMap<L::Local, L::Peer>,
    pending: VecDeque<ExternalAddressChange<L>>,
    overflow: bool,
}

impl<L: Link, W: ReadObservedAddresses<L>> QadAddressSource<L, W> {
    /// Watch a provider connection. The caller continues driving it and
    /// keeps it alive for as long as the observations are needed.
    pub fn new(connection: &impl WatchObservedAddresses<L, Watch = W>) -> Self {
        Self {
            watch: connection.watch_observed_addresses(),
            previous: HashMap::new(),
            pending: VecDeque::new(),
            overflow: false,
        }
    }
}

impl<L: Link<Peer: Sum + 'static>, W: ReadObservedAddresses<L>> QadAddressSource<L, W> {
    fn discard(&mut self) {
        self.previous = HashMap::new();
        self.pending = VecDeque::new();
    }

    fn refresh(&mut self) -> Result<(), QadSourceError<W::CloseCause>> {
        if self.overflow {
            return TooManyReportsSnafu.fail();
        }
        // Every read advances the version, including checks between
        // deliveries. Count even when we only need to check for termination.
        let draining = !self.pending.is_empty();
        let mut count = 0;
        // The two owners live outside the loan. Even an unwinding observer
        // clone leaves the cloned local end here for disposal after read.
        let mut locals = Vec::new();
        let mut reports = Vec::new();
        let read = self.watch.read(|report| {
            if count == MAX_REPORTS {
                self.overflow = true;
                return;
            }
            count += 1;
            if !draining {
                locals.push(report.local.clone());
                reports.push((report.observer.clone(), report.address));
            }
        });
        if self.overflow || read.is_err() {
            self.discard();
        }
        if self.overflow {
            return TooManyReportsSnafu.fail();
        }
        read.context(ClosedSnafu)?;
        if draining {
            return Ok(());
        }

        let mut by_local = HashMap::new();
        for (local, (observer, address)) in locals.into_iter().zip(reports) {
            if let Ok(peer) = observer.try_inject_same_alternative(address) {
                by_local
                    .entry(local)
                    .and_modify(|known: &mut Option<L::Peer>| {
                        if known.as_ref() != Some(&peer) {
                            *known = None;
                        }
                    })
                    .or_insert(Some(peer));
            }
        }
        let current: HashMap<_, _> = by_local
            .into_iter()
            .filter_map(|(local, peer)| Some((local, peer?)))
            .collect();
        for local in self.previous.keys() {
            if !current.contains_key(local) {
                self.pending.push_back(ExternalAddressChange::Lost {
                    local: local.clone(),
                });
            }
        }
        for (local, external) in &current {
            if self.previous.get(local) != Some(external) {
                self.pending.push_back(ExternalAddressChange::Observed {
                    local: local.clone(),
                    external: external.clone(),
                });
            }
        }
        self.previous = current;
        Ok(())
    }
}

impl<L, W> ExternalAddressSource<L> for QadAddressSource<L, W>
where
    L: Link<Peer: Sum + 'static>,
    W: ReadObservedAddresses<L>,
    QadSourceError<W::CloseCause>: core::error::Error,
{
    type Error = QadSourceError<W::CloseCause>;
    type NextChange<'a>
        = impl Future<Output = Result<ExternalAddressChange<L>, Self::Error>>
    where
        Self: 'a;

    fn next_change(&mut self) -> Self::NextChange<'_> {
        async move {
            loop {
                self.refresh()?;
                if let Some(change) = self.pending.pop_front() {
                    return Ok(change);
                }
                let changed = self.watch.changed().await;
                if changed.is_err() {
                    self.discard();
                }
                changed.context(ClosedSnafu)?;
            }
        }
    }
}

#[cfg(test)]
mod tests;
