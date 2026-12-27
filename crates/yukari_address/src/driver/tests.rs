use core::{
    error::Error,
    fmt,
    future::Future,
    net::SocketAddr,
    pin::{Pin, pin},
    task::{Context, Poll, Waker},
};
use std::collections::{BTreeMap, BTreeSet, VecDeque};

use super::*;
use crate::{
    ExternalAddressChange, ExternalAddressSource,
    external_lookup::{ExternalAddressLookup, ObservationVersion},
    network_change::LocalNetworkChanges,
    published::{CandidateKind, PublishedCandidateAddresses},
    shared::{SharedAddressTable, shared_address_table},
    test_support::{TestLink, WakeCounter, addr, poll_once},
};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct MockSourceError(&'static str);

impl fmt::Display for MockSourceError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.0)
    }
}

impl Error for MockSourceError {}

struct ScriptedSource {
    steps: VecDeque<Result<ExternalAddressChange<TestLink>, MockSourceError>>,
}

impl ScriptedSource {
    fn new(
        steps: impl IntoIterator<Item = Result<ExternalAddressChange<TestLink>, MockSourceError>>,
    ) -> Self {
        Self {
            steps: steps.into_iter().collect(),
        }
    }
}

struct ScriptedNext<'a>(&'a mut ScriptedSource);

impl Future for ScriptedNext<'_> {
    type Output = Result<ExternalAddressChange<TestLink>, MockSourceError>;

    fn poll(mut self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<Self::Output> {
        match self.0.steps.pop_front() {
            Some(item) => Poll::Ready(item),
            None => Poll::Pending,
        }
    }
}

impl ExternalAddressSource<TestLink> for ScriptedSource {
    type Error = MockSourceError;
    type NextChange<'a> = ScriptedNext<'a>;

    fn next_change(&mut self) -> Self::NextChange<'_> {
        ScriptedNext(self)
    }
}

fn collect_external(
    lookup: &impl ExternalAddressLookup<TestLink>,
    local: &SocketAddr,
) -> BTreeSet<SocketAddr> {
    let mut out = BTreeSet::new();
    lookup.visit_external_addresses(local, |peer| {
        out.insert(*peer);
    });
    out
}

fn collect_published(
    published: &impl PublishedCandidateAddresses<TestLink>,
) -> BTreeMap<SocketAddr, (Option<SocketAddr>, CandidateKind)> {
    let mut out = BTreeMap::new();
    published.visit_published_candidates(|entry| {
        out.insert(*entry.address(), (entry.local().copied(), entry.kind()));
    });
    out
}

fn assert_send<T: Send>(_value: &T) {}

#[test]
fn driver_applies_changes_and_clears_on_error() {
    let SharedAddressTable { writer, reader } = shared_address_table::<TestLink>();
    let other_source = writer.register_source();
    let local_a = addr("192.168.1.10:40000");
    let local_b = addr("192.168.1.11:40000");
    let ext_a1 = addr("203.0.113.7:40000");
    let ext_b1 = addr("203.0.113.7:40001");
    let ext_other = addr("203.0.113.8:50000");

    other_source.apply(ExternalAddressChange::Observed {
        local: local_a,
        external: ext_other,
    });

    let err = MockSourceError("socket address removed");
    let source = ScriptedSource::new([
        Ok(ExternalAddressChange::Observed {
            local: local_a,
            external: ext_a1,
        }),
        Ok(ExternalAddressChange::Observed {
            local: local_b,
            external: ext_b1,
        }),
        Ok(ExternalAddressChange::Lost { local: local_a }),
        Err(err),
    ]);

    let fut = drive_external_address_source(source, writer.register_source());
    assert_send(&fut);
    let mut fut = pin!(fut);
    assert_eq!(poll_once(fut.as_mut(), Waker::noop()), Poll::Ready(err));

    // Everything from the errored source (including local_b, which never got an
    // explicit Lost) is cleared, while other_source's observation remains.
    assert_eq!(
        collect_external(&reader, &local_a),
        BTreeSet::from([ext_other])
    );
    assert_eq!(collect_external(&reader, &local_b), BTreeSet::new());
    assert_eq!(
        collect_published(&reader),
        BTreeMap::from([(ext_other, (Some(local_a), CandidateKind::Punch))])
    );
    assert_eq!(reader.network_epoch(), 0);
}

#[test]
fn dropping_driver_future_clears_all_observations_and_wakes_waiters() {
    let SharedAddressTable { writer, reader } = shared_address_table::<TestLink>();
    let local_a = addr("192.168.1.10:40000");
    let local_b = addr("192.168.1.11:40000");
    let ext_a = addr("203.0.113.7:40000");
    let ext_b = addr("203.0.113.7:40001");

    let source = ScriptedSource::new([
        Ok(ExternalAddressChange::Observed {
            local: local_a,
            external: ext_a,
        }),
        Ok(ExternalAddressChange::Observed {
            local: local_b,
            external: ext_b,
        }),
    ]);

    let waker_a = WakeCounter::new();
    let waker_pub = WakeCounter::new();
    let mut wait_a;
    let mut wait_pub = pin!(reader.wait_published_change(2));

    {
        let mut fut = pin!(drive_external_address_source(
            source,
            writer.register_source()
        ));
        assert_eq!(poll_once(fut.as_mut(), Waker::noop()), Poll::Pending);

        assert_eq!(collect_external(&reader, &local_a), BTreeSet::from([ext_a]));
        assert_eq!(collect_external(&reader, &local_b), BTreeSet::from([ext_b]));

        wait_a =
            Box::pin(reader.wait_external_change(&local_a, reader.observation_version(&local_a)));
        assert_eq!(poll_once(wait_a.as_mut(), &waker_a.waker()), Poll::Pending);
        assert_eq!(
            poll_once(wait_pub.as_mut(), &waker_pub.waker()),
            Poll::Pending
        );
    }

    // The driver future was dropped at the end of the inner scope.
    assert_eq!(waker_a.count(), 1);
    assert_eq!(waker_pub.count(), 1);
    assert_eq!(
        poll_once(wait_a.as_mut(), &waker_a.waker()),
        Poll::Ready(Some(ObservationVersion::EMPTY))
    );
    assert_eq!(
        poll_once(wait_pub.as_mut(), &waker_pub.waker()),
        Poll::Ready(Some(3))
    );

    assert_eq!(collect_external(&reader, &local_a), BTreeSet::new());
    assert_eq!(collect_external(&reader, &local_b), BTreeSet::new());
    assert_eq!(collect_published(&reader), BTreeMap::new());
}
