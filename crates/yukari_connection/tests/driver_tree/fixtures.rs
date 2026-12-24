//! Shared in-memory endpoint, TLS, configuration, and async runtime fixtures
//! for `driver_tree` end-to-end tests.

use core::{future::Future, time::Duration};
use std::{cell::RefCell, rc::Rc};

use sakuya_connection::connection_driver::ConnectionDriver;
use sakuya_connection::v1::application_handles::connection::ConnectionHandle;

pub use yukari_test_support::composition::{
    AppClose, Client, ClientChoices, ClientComposition, ClientTokens, InMemory, Parts, Primary,
    Server, ServerChoices, ServerComposition, addr, aead_tokens, endpoint_config, max_candidates,
    multipath_args, run, spawn_binding_driver, standard_client_yukari, standard_entity_yukari,
    target, thresholds,
};

pub const DEADLINE: Duration = Duration::from_secs(5);
pub const IDLE_TIMEOUT: Duration = Duration::from_secs(30);

macro_rules! v1_config {
    ($t:ty, $p:ty) => {{
        let mut parameters =
            sakuya_wire_v1::transport_parameters::TransportParameters::<Vec<u8>>::new();
        parameters.set(
            sakuya_wire_v1::transport_parameters::integer::MaxIdleTimeout::new(
                sakuya_var_int::VarInt::from_u32(
                    $crate::driver_tree::fixtures::IDLE_TIMEOUT.as_millis() as u32,
                ),
            ),
        );
        parameters.set(
            sakuya_wire_v1::transport_parameters::integer::InitialMaxData::new(
                sakuya_var_int::VarInt::from_u32(65_536),
            ),
        );
        parameters.set(
            sakuya_wire_v1::transport_parameters::integer::InitialMaxStreamDataBidiLocal::new(
                sakuya_var_int::VarInt::from_u32(16_384),
            ),
        );
        parameters.set(
            sakuya_wire_v1::transport_parameters::integer::InitialMaxStreamDataBidiRemote::new(
                sakuya_var_int::VarInt::from_u32(16_384),
            ),
        );
        parameters.set(
            sakuya_wire_v1::transport_parameters::integer::InitialMaxStreamsBidi::new(
                sakuya_wire_v1::stream_count::StreamCount::new(8).unwrap(),
            ),
        );
        sakuya_endpoint_v1::v1::ConnectionConfig::<$t, $p> {
            transport_parameters: parameters.known,
            ..Default::default()
        }
    }};
}

pub async fn within<T>(what: &str, future: impl Future<Output = T>) -> T {
    tokio::time::timeout(DEADLINE, future)
        .await
        .unwrap_or_else(|_| panic!("{what} within {DEADLINE:?}"))
}

pub async fn wait_until(what: &str, mut cond: impl FnMut() -> bool) {
    within(what, async {
        while !cond() {
            tokio::time::sleep(Duration::from_millis(1)).await;
        }
    })
    .await;
}

pub type SharedDriver<C> = Rc<RefCell<ConnectionDriver<C>>>;
pub type Handle<C> = ConnectionHandle<SharedDriver<C>>;
