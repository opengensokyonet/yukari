//! Application loans that release observer notifications after the connection.

use nitori_driver::{
    call::RootOf,
    driver::{Lend, PublicNeed},
};
use sakuya_connection::{
    connection_driver::ConnectionComposition,
    shared::{ConnectionState, SharedState},
    v1::application_handles::{
        connection::{ConnectionAccess, ConnectionHandle},
        entry::ConnectionLoan,
    },
};

type Driver<C> = <C as ConnectionComposition>::Driver;

/// Application access to Yukari capabilities on a shared connection.
pub trait YukariConnectionExt<C: ConnectionAccess> {
    /// Like [`ConnectionHandle::lend_connection`] with no retained record.
    /// Both entries hold observer wakes until this connection is released,
    /// including on unwind. Each connection has an independent queue.
    /// If a callback can also borrow another connection, release that
    /// connection before entering this one.
    /// The state change itself is visible immediately within the loan.
    fn lend_yukari<N, R>(
        &self,
        op: impl for<'a> FnOnce(ConnectionLoan<'a, C, N, &'a ()>) -> R,
    ) -> R
    where
        N: PublicNeed,
        Driver<C>: Lend<RootOf<Driver<C>>, N>;
}

impl<S> YukariConnectionExt<S::Composition> for ConnectionHandle<S>
where
    S: SharedState + ConnectionState<Composition: ConnectionAccess>,
{
    fn lend_yukari<N, R>(
        &self,
        op: impl for<'a> FnOnce(ConnectionLoan<'a, S::Composition, N, &'a ()>) -> R,
    ) -> R
    where
        N: PublicNeed,
        Driver<S::Composition>: Lend<RootOf<Driver<S::Composition>>, N>,
    {
        self.lend_connection::<N, (), _>(op)
    }
}
