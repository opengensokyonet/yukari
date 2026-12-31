//! The owner keeps the binding running while connections send their closes.
use super::*;
use std::io::Write;
use tokio::{sync::watch, task::JoinHandle};
use yukari_test_support::composition::AppClose;

const GRACE: Duration = Duration::from_secs(2);

// Private application codes on the end-to-end connection. The QAD
// connection is independent and never signals trial completion.
pub(super) const COMPLETE: u32 = 0x5141_4401;
pub(super) const INTERRUPTED: u32 = 0x5141_4402;
pub(super) const FAILED: u32 = 0x5141_4403;

#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd)]
pub(super) enum Role {
    Provider,
    Discovery,
    Client,
    Entity,
}

struct End {
    role: Role,
    peer_code: Option<u64>,
    forced: bool,
}

pub(super) struct Connections {
    stop: watch::Sender<u32>,
    tasks: JoinSet<End>,
}

impl Connections {
    pub(super) fn new() -> Self {
        Self {
            stop: watch::channel(FAILED).0,
            tasks: JoinSet::new(),
        }
    }

    // Each local task owns one driver. The CLI has no tracing subscriber.
    // closed() also exposes the terminal reason to the trial.
    pub(super) fn drive<C: 'static>(
        &mut self,
        role: Role,
        handle: impl CloseConnection<ApplicationError = AppClose, CloseCause = C> + 'static,
        driver: impl Future<Output = CloseReason<C>> + 'static,
        shutdown: impl Future<Output = ()> + 'static,
    ) {
        let mut stop = self.stop.subscribe();
        self.tasks.spawn_local(async move {
            tokio::pin!(driver);
            let reason = tokio::select! {
                reason = &mut driver => Some(reason),
                code = async {
                    tokio::select! {
                        _ = stop.changed() => *stop.borrow_and_update(),
                        () = shutdown => FAILED,
                    }
                } => {
                    let code = if role == Role::Discovery && code == COMPLETE { 0 } else { code };
                    handle.close(AppClose(code));
                    timeout(GRACE, driver).await.ok()
                }
            };
            End {
                role,
                forced: reason.is_none(),
                peer_code: match reason {
                    Some(CloseReason::Peer(ImmediateClose::Application(close))) => {
                        Some(close.code.get().get())
                    }
                    _ => None,
                },
            }
        });
    }

    // Every task is already closing under its own two-second deadline,
    // or starts that deadline when notified. Join even after an I/O error.
    async fn drain(&mut self) -> Result<()> {
        let mut status = Ok(());
        let mut counts = std::collections::BTreeMap::<Role, Counts>::new();
        while let Some(done) = self.tasks.join_next().await {
            match done {
                Ok(end) => {
                    counts.entry(end.role).or_default().add(&end);
                    status = status.and(end.report_peer());
                }
                Err(source) => status = Err(TrialError::Task { source }),
            }
        }
        for (role, counts) in counts {
            status = status.and(counts.report(role));
        }
        status
    }

    pub(super) async fn close(
        &mut self,
        driver: impl Future<
            Output = sakuya_endpoint_v1::binding::BindingStopReason<
                <Binding as sakuya_link::LinkBinding>::EndReason,
            >,
        >,
        binding_ended: bool,
        code: u32,
    ) -> Result<()> {
        self.stop.send_replace(code);
        let drain = self.drain();
        tokio::pin!(drain);
        tokio::select! {
            biased;
            result = &mut drain => result,
            reason = driver, if !binding_ended => {
                drain.await?;
                Err(TrialError::binding(reason))
            }
        }
    }
}

impl End {
    fn report_peer(&self) -> Result<()> {
        if let Some(code) = self.peer_code {
            output::line(
                &mut std::io::stdout().lock(),
                format_args!("event=peer_close code={code}"),
            )
            .context(OutputSnafu)?;
        }
        Ok(())
    }
}

#[derive(Default)]
struct Counts {
    completed: usize,
    forced: usize,
}

impl Counts {
    fn add(&mut self, end: &End) {
        if end.forced {
            self.forced += 1;
        } else {
            self.completed += 1;
        }
    }

    fn report(&self, role: Role) -> Result<()> {
        output::line(
            &mut std::io::stdout().lock(),
            format_args!(
                "event=shutdown role={role:?} completed={} forced={}",
                self.completed, self.forced
            ),
        )
        .context(OutputSnafu)
    }
}

pub(super) async fn stop_service(service: Option<JoinHandle<()>>) -> Result<()> {
    if let Some(service) = service {
        service.abort();
        if let Err(source) = service.await
            && !source.is_cancelled()
        {
            return Err(TrialError::AdmissionTask { source });
        }
    }
    Ok(())
}

pub(crate) async fn serve(
    binding: Binding,
    stop: impl Future<Output = std::io::Result<()>>,
) -> Result<()> {
    serve_with(binding, stop, provider_config(true)).await
}

pub(super) async fn serve_with(
    binding: Binding,
    stop: impl Future<Output = std::io::Result<()>>,
    config: sakuya_endpoint_v1::config::ServerConnectionConfig<ServerChoices, QadEndpoint>,
) -> Result<()> {
    let host::Listening {
        endpoint,
        mut incoming,
        service,
    } = listen();
    let mut service = Some(service);
    let mut connections = Connections::new();
    let run = async {
        let (_binding, driver) = endpoint.add_accepting_binding(binding, BindingDeclarations::default()).context(AddBindingSnafu)?;
        tokio::pin!(driver, stop);
        let mut ended = false;
        let status = loop {
            tokio::select! {
                biased;
                requested = &mut stop => break requested.context(StopSnafu),
                reason = &mut driver => {
                    ended = true;
                    break Err(TrialError::binding(reason));
                }
                done = async { service.as_mut().expect("service exists until completion").await } => {
                    drop(service.take());
                    break done.context(AdmissionTaskSnafu).and(Err(TrialError::AdmissionStopped));
                }
                Some(done) = connections.tasks.join_next() => {
                    let end = match done.context(TaskSnafu) {
                        Ok(end) => end,
                        Err(error) => break Err(error),
                    };
                    if let Err(error) = end.report_peer() { break Err(error); }
                    if end.forced {
                        let mut counts = Counts::default();
                        counts.add(&end);
                        if let Err(error) = counts.report(end.role) { break Err(error); }
                    }
                }
                input = incoming.recv() => {
                    let Some(input) = input else { break Err(TrialError::AdmissionStopped); };
                    // No backlog beyond the endpoint queue. At most 64 live
                    // transports (one task and one stop subscription each).
                    if connections.tasks.len() >= 64 { continue; }
                    let started = match input.start::<Provider>(config.clone()) {
                        Ok(started) => started,
                        Err(error) => {
                            let _ = writeln!(std::io::stderr(), "event=admission_error {}", snafu::Report::from_error(error));
                            continue;
                        }
                    };
                    let shared = host::share(started, host::server_handshake());
                    let handle = ConnectionHandle::new(shared.connection).expect("shared driver already claimed");
                    connections.drive(Role::Provider, handle.clone(), shared.driver, async move {
                        if matches!(timeout(SETUP, handle.handshake_completed()).await, Ok(Ok(_))) {
                            std::future::pending::<()>().await;
                        }
                    });
                }
            }
        };
        // Stop admission first. Keep the endpoint open for the registered
        // connections until their close packets have been dispatched.
        incoming.close();
        let cleanup = connections.close(&mut driver, ended, 0).await;
        status.and(cleanup)
    }.await;
    endpoint.close();
    run.and(stop_service(service).await)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::future::{Pending, pending};

    struct Unresponsive;
    impl ConnectionCloseCause for Unresponsive {
        type CloseCause = std::io::Error;
    }
    impl CloseConnection for Unresponsive {
        type ApplicationError = AppClose;
        type Closed<'a> = Pending<CloseReason<std::io::Error>>;
        fn close(&self, error: AppClose) {
            assert_eq!(error.0, COMPLETE);
        }
        fn closed(&self) -> Self::Closed<'_> {
            pending()
        }
    }

    #[test]
    fn expired_grace_is_counted_against_the_connection_role() {
        yukari_test_support::composition::run(async {
            let mut connections = Connections::new();
            connections.drive(Role::Client, Unresponsive, pending(), pending());
            connections.stop.send_replace(COMPLETE);
            let end = timeout(
                GRACE + Duration::from_secs(1),
                connections.tasks.join_next(),
            )
            .await
            .unwrap()
            .unwrap()
            .unwrap();
            assert_eq!(end.role, Role::Client);
            let mut counts = Counts::default();
            counts.add(&end);
            assert_eq!((counts.completed, counts.forced), (0, 1));
        });
    }
}
