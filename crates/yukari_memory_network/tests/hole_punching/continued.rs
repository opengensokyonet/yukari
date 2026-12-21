//! Own the same Yukari transport across the handshake and stream handoff.
//! A side borrows its selected stream set for exactly one operation at a time.

use std::{
    cell::RefCell,
    future::{Future, poll_fn},
    pin::Pin,
    rc::Rc,
    task::Poll,
};

use sakuya_connection::{
    connection_driver::ConnectionDriver,
    prelude::*,
    protocol::StreamResetsOfParts,
    shared::SharedConnectionDriver,
    v1::{
        CloseCauseOf,
        application_handles::connection::ConnectionHandle,
        common_choices::V1Choices,
        continuation::{ApplicationHandle, ApplicationSlot, Running, Selection, UseStreams},
        handshake::Started,
        send::SendTypes,
        streams::{
            StreamSet,
            access::InDriver,
            native_set::StreamSetPositions,
            owned::OwnedStreamSetFamily,
            owner::{HeldReader, HeldStream, HeldWriter, SelectedStreams},
        },
    },
};
use sakuya_stream_v1::send_options::destination::AnyActiveLinkPath;
use sakuya_test_support::driving::HandshakeRole;
use sakuya_wire_v1::stream_id::Directionality;
use tokio::{
    sync::{mpsc, oneshot, watch},
    task::JoinHandle,
};

use super::{
    endpoint::{
        AppClose, BaseClientChoices, BaseClientComposition, BaseParts, BaseServerChoices,
        BaseServerComposition,
    },
    harness::{ANSWER_PREFIX, Command, Side, closed_as, within},
};

type Intent = <BaseParts as StreamSetPositions>::Intent;
type Resets = StreamResetsOfParts<BaseParts>;

// The two concrete roles have different TLS engines, error types and stream
// sets. Keep the static loans local to their respective compositions.
macro_rules! endpoint {
    ($name:ident, $composition:ty, $choices:ty) => {
        pub(super) mod $name {
            use super::*;

            type State = Rc<RefCell<ConnectionDriver<$composition>>>;
            type Role = <$choices as V1Choices>::Side;
            type Selected = SelectedStreams<$choices, BaseParts, OwnedStreamSetFamily>;
            type Live = Running<SharedConnectionDriver<State>, Selected>;
            pub(in crate::hole_punching) type App = ApplicationHandle<Rc<RefCell<ApplicationSlot<Live>>>>;
            type Cause = CloseCauseOf<$choices, BaseParts>;
            type Strategy = SendTypes<$choices, BaseParts>;

            pub(in crate::hole_punching) fn start(
                started: Started<$composition>,
                tasks: &mut Vec<JoinHandle<()>>,
            ) -> (State, oneshot::Receiver<App>) {
                let state = Rc::new(RefCell::new(started.driver));
                let handle = ConnectionHandle::new(state.clone());
                let mut running = Running::new(SharedConnectionDriver::new(state.clone()));
                let mut tls = Some(<Role as HandshakeRole<$composition>>::start::<State>(
                    started.handshake,
                ));
                let (ready, app) = oneshot::channel();
                tasks.push(tokio::task::spawn_local(async move {
                    let mut advance_tls = |cx: &mut std::task::Context<'_>| {
                        let Some(flow) = tls.as_mut() else { return false };
                        if let Poll::Ready(result) = <Role as HandshakeRole<$composition>>::poll_shared::<State>(
                            flow, &handle, cx,
                        ) {
                            result.expect("external TLS and ticket processing");
                            tls = None;
                        }
                        true
                    };
                    // This fresh connection has no resumption ticket. The
                    // server can offer early writes before the final choice.
                    loop {
                        let choice = poll_fn(|cx| match running.poll_step(cx) {
                            Poll::Pending if advance_tls(cx) => running.poll_step(cx),
                            step => step,
                        }).await.expect("the transport survives TLS");
                        match choice {
                            Selection::EarlyWrite => {
                                assert!(running.stage().is_none());
                                running = running.select(InDriver, InDriver).unwrap();
                            }
                            Selection::Established => break,
                            Selection::EarlyReceive => panic!("no early data was offered"),
                        }
                    }
                    let selected = running.select(
                        UseStreams::<OwnedStreamSetFamily>::new(Default::default()),
                        InDriver,
                    ).expect("select the stream set after TLS");
                    let mut shared = selected
                        .share_established(|slot| Rc::new(RefCell::new(slot)))
                        .unwrap();
                    assert!(ready.send(shared.handle).is_ok());
                    // Continue servicing CRYPTO for the same driver, including
                    // client tickets. Do not poll TLS after transport shutdown.
                    let _ = poll_fn(|cx| match Pin::new(&mut shared.driver).poll(cx) {
                        Poll::Pending if advance_tls(cx) => Pin::new(&mut shared.driver).poll(cx),
                        step => step,
                    }).await;
                }));
                (state, app)
            }

            async fn send(app: &App, writer: HeldWriter<$choices, BaseParts>, mut bytes: &[u8]) {
                while !bytes.is_empty() {
                    let before = bytes.len();
                    poll_fn(|cx| {
                        app.with_stream_access(|access| {
                            access.with_writer(&writer, |set, publish, credential| {
                                StreamSet::<Cause, Strategy, Resets>::poll_write::<Intent, _, _>(
                                    set, publish, credential, cx, &mut bytes,
                                    &Default::default(), &AnyActiveLinkPath,
                                )
                            }).expect("this layer owns the writer")
                        }).expect("the stream set is live")
                    }).await.expect("stream write");
                    assert!(bytes.len() < before);
                }
                app.with_stream_access(|access| {
                    access.with_writer(&writer, |set, publish, credential| {
                        StreamSet::<Cause, Strategy, Resets>::close::<Intent, _>(
                            set, publish, credential,
                        )
                    }).unwrap()
                }).unwrap().expect("stream FIN");
            }

            async fn read(app: &App, reader: HeldReader<$choices, BaseParts>) -> Vec<u8> {
                let mut bytes = Vec::new();
                loop {
                    let count = poll_fn(|cx| {
                        app.with_stream_access(|access| {
                            access.with_reader(&reader, |set, publish, credential| {
                                StreamSet::<Cause, Strategy, Resets>::poll_read_into::<Intent, _, _>(
                                    set, publish, credential, cx, &mut bytes,
                                )
                            }).expect("this layer owns the reader")
                        }).expect("the stream set is live")
                    }).await.expect("stream read");
                    if count == 0 {
                        return bytes;
                    }
                }
            }

            pub(super) async fn request(app: &App, request: &[u8]) -> Vec<u8> {
                let HeldStream::Bidirectional { writer, reader } = app.with_stream_access(|access| {
                    access.open_held(Directionality::Bidirectional, None)
                }).unwrap().expect("the peer granted streams") else {
                    panic!("opened a bidirectional stream");
                };
                send(app, writer, request).await;
                read(app, reader).await
            }

            pub(super) async fn echo(app: &App) {
                let HeldStream::Bidirectional { writer, reader } = poll_fn(|cx| {
                    app.with_stream_access(|access| {
                        access.poll_accept_held(cx, Directionality::Bidirectional)
                    }).unwrap()
                }).await.expect("accept the peer's stream") else {
                    panic!("accepted a bidirectional stream");
                };
                let mut answer = ANSWER_PREFIX.to_vec();
                answer.extend(read(app, reader).await);
                send(app, writer, &answer).await;
            }
        }
    };
}

endpoint!(client, BaseClientComposition, BaseClientChoices);
endpoint!(server, BaseServerComposition, BaseServerChoices);

// Only the command starts a bidirectional exchange. No stream operation
// runs while the address publisher and the two probe tasks establish the path.
macro_rules! side {
    ($local:ident, $remote:ident, $connection:expr, $tasks:expr) => {{
        let (commands, mut inbox) = mpsc::unbounded_channel();
        let (completed, closed) = watch::channel(None);
        let local = $local.clone();
        let remote = $remote.clone();
        let connection = $connection;
        $tasks.push(tokio::task::spawn_local(async move {
            loop {
                tokio::select! {
                    reason = connection.closed() => {
                        completed.send_replace(Some(closed_as(&reason)));
                        break;
                    }
                    command = inbox.recv() => match command {
                        Some(Command::Ask { request, reply }) => {
                            let answer = within("direct stream exchange", async {
                                let (answer, ()) = tokio::join!(
                                    $local::request(&local, &request),
                                    $remote::echo(&remote),
                                );
                                answer
                            }).await;
                            assert!(reply.send(Ok(answer)).is_ok());
                        }
                        Some(Command::Close(code)) => connection.close(AppClose(code)),
                        None => break,
                    }
                }
            }
        }));
        Side { commands, closed }
    }};
}

pub(super) async fn sides(
    server_connection: super::harness::Handle<BaseServerComposition>,
    client_connection: super::harness::Handle<BaseClientComposition>,
    server_ready: oneshot::Receiver<server::App>,
    client_ready: oneshot::Receiver<client::App>,
    tasks: &mut Vec<JoinHandle<()>>,
) -> (Side, Side) {
    let client = within("client selects streams", client_ready)
        .await
        .unwrap();
    let server = within("server selects streams", server_ready)
        .await
        .unwrap();
    let server_side = side!(server, client, server_connection, tasks);
    let client_side = side!(client, server, client_connection, tasks);
    (server_side, client_side)
}

macro_rules! start_transport {
    ($side:ident, $started:expr, $tasks:expr) => {
        super::continued::$side::start($started, &mut $tasks)
    };
}

macro_rules! start_applications {
    ($server:expr, $client:expr, $server_ready:expr, $client_ready:expr, $tasks:expr) => {
        super::continued::sides($server, $client, $server_ready, $client_ready, &mut $tasks).await
    };
}
