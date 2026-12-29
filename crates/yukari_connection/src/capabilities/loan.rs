//! Application loans that release observer notifications after the connection.

use nitori_driver::{
    call::RootOf,
    driver::{Lend, PublicNeed},
};
use sakuya_connection::{
    connection_driver::ConnectionComposition,
    shared::SharedConnection,
    v1::application_handles::{
        connection::{ConnectionAccess, ConnectionHandle},
        entry::ConnectionLoan,
    },
};

use crate::driver_state::ObserverWakes;

type Driver<C> = <C as ConnectionComposition>::Driver;

/// Application access to Yukari capabilities on a shared connection.
pub trait YukariConnectionExt<C: ConnectionAccess> {
    /// Like [`ConnectionHandle::lend_connection`] with no retained record,
    /// but holds Yukari observer wakes until the outermost `lend_yukari`
    /// on this thread releases the connection, including on unwind.
    /// Use this entry for mutations, including pairing and probe submission.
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
    S: SharedConnection<Composition: ConnectionAccess>,
{
    fn lend_yukari<N, R>(
        &self,
        op: impl for<'a> FnOnce(ConnectionLoan<'a, S::Composition, N, &'a ()>) -> R,
    ) -> R
    where
        N: PublicNeed,
        Driver<S::Composition>: Lend<RootOf<Driver<S::Composition>>, N>,
    {
        ObserverWakes::after_loan(|| self.lend_connection::<N, (), _>(op))
    }
}
