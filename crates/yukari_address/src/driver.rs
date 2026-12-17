//! A host-spawned driver feeding an [`ExternalAddressSource`] into a
//! [`SourceRegistration`].

use sakuya_link::Link;

use crate::{ExternalAddressSource, shared::SourceRegistration};

/// Drives `source` to completion, applying every observed or lost change to
/// `registration`.
///
/// When `source.next_change()` returns `Err(err)`, all observations previously
/// reported through `registration` are cleared before returning `err`. Dropping
/// the returned future early drops `registration`, which likewise clears all of
/// that source's observations.
pub async fn drive_external_address_source<L, S>(
    mut source: S,
    registration: SourceRegistration<L>,
) -> S::Error
where
    L: Link,
    S: ExternalAddressSource<L>,
{
    loop {
        match source.next_change().await {
            Ok(change) => registration.apply(change),
            Err(err) => {
                registration.clear();
                return err;
            }
        }
    }
}

#[cfg(test)]
mod tests;
