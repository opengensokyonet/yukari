//! A candidate that is also the server's preferred address. RFC 10069 §2.2:
//! from the local address of the initial path only that path can use it, by
//! migrating there. Another local address can start a path to it.

use super::*;
use core::cell::Cell;
use sakuya_connection::v1::preferred_address::ClientMigration as _;
use sakuya_connection_multipath::application::PathValidated as _;
use tokio::time::Instant;

const HANDSHAKE: &str = "198.51.100.1:443";
const PREFERRED: &str = "198.51.100.2:443";
const INITIAL: &str = "192.0.2.1:50000";
const SECOND: &str = "192.0.2.2:50001";
/// A local end from which no link can be had.
const UNREACHABLE: &str = "192.0.2.3:50002";

/// How the links that the host gets differ from those requested.
#[derive(Clone, Copy, Default)]
struct Links {
    /// How long a link from [`SECOND`] takes.
    second_delay: Duration,
    /// Links from [`INITIAL`] lead to [`HANDSHAKE`] whatever the peer.
    initial_misdirected: bool,
}

struct Attempt {
    at: Instant,
    local: SocketAddr,
    peer: SocketAddr,
}

/// A connection from [`INITIAL`] to a server that prefers [`PREFERRED`],
/// listens there, and publishes it as its only candidate.
struct Preferring {
    watching: Watching,
    attempts: Rc<RefCell<Vec<Attempt>>>,
}

impl Preferring {
    /// The client's orchestrator chooses among `locals`, in that order.
    async fn start(locals: &'static [&'static str]) -> Self {
        Self::start_with(locals, Links::default()).await
    }

    async fn start_with(locals: &'static [&'static str], links: Links) -> Self {
        let preferred = addr(PREFERRED);
        let SocketAddr::V4(offered) = preferred else {
            panic!("fixture uses IPv4 addresses");
        };
        let mut watching = Watching::connect(
            [addr(HANDSHAKE), addr(INITIAL)],
            preferred,
            false,
            v1_config!(BaseServerChoices, BaseParts),
            Some(PreferredAddressFamilies::Ipv4(offered)),
        )
        .await;
        let (_, driver) = watching
            .server_endpoint
            .add_accepting_binding::<_, Primary>(
                watching.net.bind(preferred),
                BindingDeclarations::default(),
            )
            .unwrap();
        watching.tasks.push(spawn_binding_driver(driver));
        let (second, driver) = watching
            .client_endpoint
            .add_connect_only_binding(
                RetryBinding {
                    inner: watching.net.bind(addr(SECOND)),
                    watched: Watched {
                        peer: preferred,
                        declines_first: false,
                        attempts: watching.attempts.clone(),
                    },
                },
                BindingDeclarations::default(),
            )
            .unwrap();
        watching.tasks.push(spawn_binding_driver(driver));

        let attempts = Rc::new(RefCell::new(Vec::new()));
        let log = Rc::clone(&attempts);
        let initial = Rc::clone(&watching.client_handle);
        let second = Rc::new(second);
        let refreshes = Cell::new(0);
        watching
            .tasks
            .push(tokio::task::spawn_local(drive_client_with_locals::<
                _,
                NoAddressLink,
                _,
                _,
                _,
                _,
                _,
                _,
            >(
                watching.client_conn.clone(),
                OrchestratorConfig::standard(),
                (),
                Observations([addr("10.0.0.2:50001"), addr("192.0.2.9:50009")]),
                move |chosen: &mut Vec<SocketAddr>| {
                    // Virtual time stands still while a task keeps running.
                    refreshes.set(refreshes.get() + 1);
                    assert!(refreshes.get() < 1000, "the client is spinning");
                    chosen.extend(locals.iter().map(|local| addr(local)));
                    core::future::pending::<()>()
                },
                move |local, peer| {
                    log.borrow_mut().push(Attempt {
                        at: Instant::now(),
                        local,
                        peer,
                    });
                    let reachable = local != addr(UNREACHABLE);
                    let (handle, delay) = if local == addr(SECOND) {
                        (Rc::clone(&second), links.second_delay)
                    } else {
                        (Rc::clone(&initial), Duration::ZERO)
                    };
                    let peer = if links.initial_misdirected && local == addr(INITIAL) {
                        addr(HANDSHAKE)
                    } else {
                        peer
                    };
                    async move {
                        tokio::time::sleep(delay).await;
                        if !reachable {
                            return Err(());
                        }
                        handle
                            .connect_link(peer)
                            .await
                            .map(|outgoing| outgoing.link().clone())
                            .map_err(drop)
                    }
                },
            )));
        watching.ready().await;
        watching.publish(&[preferred]);
        Self { watching, attempts }
    }

    /// The local end of each attempt, all to the preferred address.
    fn locals(&self) -> Vec<SocketAddr> {
        let attempts = self.attempts.borrow();
        assert!(attempts.iter().all(|a| a.peer == addr(PREFERRED)));
        attempts.iter().map(|a| a.local).collect()
    }

    /// The seconds between each attempt and the next, rounded down.
    fn gaps(&self) -> Vec<u64> {
        let attempts = self.attempts.borrow();
        attempts
            .windows(2)
            .map(|pair| (pair[1].at - pair[0].at).as_secs())
            .collect()
    }

    /// Migrates the initial path to the preferred address and waits until it
    /// is there.
    async fn migrate(&self) {
        let mut connection = self.watching.client_conn.clone();
        let link = within(
            "link for the migration",
            self.watching.client_handle.connect_link(addr(PREFERRED)),
        )
        .await
        .unwrap()
        .link()
        .clone();
        let target = link.id().clone();
        let probe = connection.probe_preferred_address(link).unwrap();
        assert!(probe.is_some(), "the migration was refused");
        wait_until("the initial path migrates", || {
            connection
                .with_initial_link(|active| active.id() == &target)
                .unwrap()
                == Some(true)
        })
        .await;
    }
}

#[test]
fn client_pairs_with_the_preferred_address_from_its_second_local_end_at_once() {
    run(async {
        let client = Preferring::start(&[INITIAL, SECOND]).await;
        within(
            "a path to the preferred address",
            client.watching.client_conn.path_validated(PathId::new(1)),
        )
        .await
        .unwrap();
        assert_eq!(client.locals(), [addr(INITIAL), addr(SECOND)]);
        assert_eq!(client.gaps(), [0]);

        // The refused pair does not come back while the path is in use.
        tokio::time::sleep(Duration::from_secs(10)).await;
        assert_eq!(client.locals().len(), 2);

        client.watching.finish().await;
    });
}

/// No link can be had from the first, or the connection refuses its link.
#[test]
fn client_tries_its_second_local_end_after_the_first_failed() {
    run(async {
        const LOCALS: [&[&str]; 2] = [&[UNREACHABLE, SECOND], &[INITIAL, SECOND]];
        for locals in LOCALS {
            let links = Links {
                initial_misdirected: true,
                ..Links::default()
            };
            let client = Preferring::start_with(locals, links).await;
            tokio::time::sleep(Duration::from_secs(20)).await;
            assert_eq!(client.locals(), [addr(locals[0]), addr(SECOND)]);
            assert_eq!(client.gaps(), [2]);
            within(
                "a path to the preferred address",
                client.watching.client_conn.path_validated(PathId::new(1)),
            )
            .await
            .unwrap();

            client.watching.finish().await;
        }
    });
}

/// The wait of the refused pair ends before the link arrives.
#[test]
fn client_keeps_a_slow_request_from_its_second_local_end() {
    run(async {
        let links = Links {
            second_delay: OrchestratorConfig::standard().retry_backoff_initial() * 2,
            ..Links::default()
        };
        let client = Preferring::start_with(&[INITIAL, SECOND], links).await;
        within(
            "a path to the preferred address",
            client.watching.client_conn.path_validated(PathId::new(1)),
        )
        .await
        .unwrap();
        assert_eq!(client.locals(), [addr(INITIAL), addr(SECOND)]);

        client.watching.finish().await;
    });
}

#[test]
fn client_retries_the_preferred_address_until_the_initial_path_has_migrated() {
    run(async {
        let client = Preferring::start(&[INITIAL]).await;
        tokio::time::sleep(Duration::from_secs(20)).await;
        assert_eq!(client.gaps(), [2, 4, 8]);

        client.migrate().await;
        assert_eq!(client.locals().len(), 4);
        tokio::time::sleep(Duration::from_secs(12)).await;
        assert_eq!(client.gaps(), [2, 4, 8, 16]);
        within(
            "a path to the preferred address",
            client.watching.client_conn.path_validated(PathId::new(1)),
        )
        .await
        .unwrap();

        client.watching.finish().await;
    });
}
