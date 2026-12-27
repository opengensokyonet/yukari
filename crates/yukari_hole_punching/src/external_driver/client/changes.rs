//! Independent host and connection wakeups for client address selection.

use core::{
    future::poll_fn,
    net::SocketAddr,
    pin::{Pin, pin},
    task::Poll,
};
use sakuya_link::Link;
use yukari_address::{
    external_lookup::{ExternalAddressLookup, ObservationVersion},
    network_change::LocalNetworkChanges,
};
use yukari_connection::capabilities::ObserverChanged;

/// Waits for any client orchestrator wakeup source: connection close/event/waker,
/// local network epoch advance, external observation change, or timer deadline.
pub(super) async fn wait_client_triggers<AL, N, E, Sleep>(
    network_changes: &N,
    seen_epoch: u64,
    external_lookup: &E,
    ext_versions: &[(SocketAddr, ObservationVersion)],
    mut local_change: Pin<&mut impl Future<Output = ()>>,
    sleep: Option<Sleep>,
    mut observer: ObserverChanged,
) where
    AL: Link<Local = SocketAddr, Peer = SocketAddr>,
    N: LocalNetworkChanges,
    E: ExternalAddressLookup<AL>,
    Sleep: Future<Output = ()>,
{
    let mut net_fut = pin!(Some(network_changes.wait_network_change(seen_epoch)));
    let mut ext_futs: Vec<Option<Pin<Box<E::WaitChange<'_>>>>> = ext_versions
        .iter()
        .map(|(local, ver)| Some(Box::pin(external_lookup.wait_external_change(local, *ver))))
        .collect();
    let mut sleep_fut = pin!(sleep);

    poll_fn(|cx| {
        if Pin::new(&mut observer).poll(cx).is_ready() || local_change.as_mut().poll(cx).is_ready()
        {
            return Poll::Ready(());
        }

        if let Some(fut) = net_fut.as_mut().as_pin_mut()
            && let Poll::Ready(changed) = fut.poll(cx)
        {
            net_fut.set(None);
            if changed.is_some() {
                return Poll::Ready(());
            }
        }

        for slot in &mut ext_futs {
            if let Some(fut) = slot.as_mut()
                && let Poll::Ready(changed) = fut.as_mut().poll(cx)
            {
                *slot = None;
                if changed.is_some() {
                    return Poll::Ready(());
                }
            }
        }

        if let Some(fut) = sleep_fut.as_mut().as_pin_mut()
            && fut.poll(cx).is_ready()
        {
            sleep_fut.set(None);
            return Poll::Ready(());
        }

        Poll::Pending
    })
    .await
}
