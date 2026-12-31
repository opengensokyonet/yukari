//! Own the same Yukari transport across the handshake and stream handoff.
//! A side borrows its selected stream set for exactly one operation at a time.

use std::{
    cell::RefCell,
    future::{Future, poll_fn},
    pin::Pin,
    rc::Rc,
    task::{Context, Poll},
};

use nitori_io::{PollReadExt as _, PollWriteExt as _};
use sakuya_connection::{
    connection_driver::{Connection, ConnectionDriver},
    prelude::*,
    shared::DeferredWakes,
    v1::{
        application_handles::{connection::ConnectionHandle, stream::StreamWriter},
        continuation::{ApplicationHandle, ApplicationSlot, Running, Selection, UseStreams},
        handshake::Started,
        streams::{
            StreamWaiter,
            access::InDriver,
            owned::OwnedStreamSetFamily,
            owner::{HeldReader, HeldStream, HeldWriter, SelectedStreams},
        },
    },
};
use sakuya_connection_handshake::connection_io::{HandshakeIo, SharedHandshakeIo};
use sakuya_stream_v1::{receive::peer::PeerEnd, send::ConfirmedEnd};
use sakuya_var_int::VarInt;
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

// The two concrete roles have different TLS engines, error types and stream
// sets. Keep the static loans local to their respective compositions.
macro_rules! endpoint {
    ($name:ident, $composition:ty, $choices:ty, $handshake:ty) => {
        pub(super) mod $name {
            use super::*;

            type State = Rc<RefCell<Connection<$composition>>>;
            type Selected = SelectedStreams<$choices, BaseParts, OwnedStreamSetFamily>;
            type Live = Running<State, Selected>;
            #[derive(Clone)]
            pub(in crate::hole_punching) struct App {
                streams: ApplicationHandle<Rc<RefCell<ApplicationSlot<Live>>>>,
                delivery: DeferredWakes,
            }

            impl App {
                // Borrowed halves may clone or release a task under the
                // application loan. Only lend them the connection's proxy.
                async fn poll_stream<R>(&self, mut op: impl FnMut(&mut Context<'_>) -> Poll<R>) -> R {
                    poll_fn(|cx| {
                        let proxy = self.delivery.wrap(cx.waker().clone());
                        op(&mut Context::from_waker(&proxy))
                    }).await
                }
            }

            pub(in crate::hole_punching) fn start(
                started: Started<$composition>,
                handshake: $handshake,
                tasks: &mut Vec<JoinHandle<()>>,
            ) -> (State, oneshot::Receiver<App>) {
                let state = Rc::new(RefCell::new(started.connection));
                let driver = ConnectionDriver::new(state.clone()).unwrap();
                let handle = ConnectionHandle::new(state.clone()).expect("shared driver already claimed");
                let delivery = handle.deferred_wakes();
                let mut running = Running::new(driver);
                let io = SharedHandshakeIo::new(HandshakeIo::new(started.handshake), handle);
                let mut tls = Some(Box::pin(kasen_handshake::$name::handshake(io, handshake)));
                let (ready, app) = oneshot::channel();
                tasks.push(tokio::task::spawn_local(async move {
                    let mut advance_tls = |cx: &mut std::task::Context<'_>| {
                        let Some(flow) = tls.as_mut() else {
                            return false;
                        };
                        if let Poll::Ready(result) = flow.as_mut().poll(cx) {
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
                        })
                        .await
                        .expect("the transport survives TLS");
                        match choice {
                            Selection::EarlyWrite => {
                                assert!(running.stage().is_none());
                                running = running.select(InDriver, InDriver).unwrap();
                            }
                            Selection::Established => break,
                            Selection::EarlyReceive => panic!("no early data was offered"),
                        }
                    }
                    let selected = running
                        .select(
                            UseStreams::<OwnedStreamSetFamily>::new(Default::default()),
                            InDriver,
                        )
                        .expect("select the stream set after TLS");
                    let mut shared = selected
                        .share_established(|slot| Rc::new(RefCell::new(slot)))
                        .unwrap();
                    assert!(ready.send(App { streams: shared.handle, delivery }).is_ok());
                    // Continue servicing CRYPTO for the same driver, including
                    // client tickets. Do not poll TLS after transport shutdown.
                    let _ = poll_fn(|cx| match Pin::new(&mut shared.driver).poll(cx) {
                        Poll::Pending if advance_tls(cx) => Pin::new(&mut shared.driver).poll(cx),
                        step => step,
                    })
                    .await;
                }));
                (state, app)
            }

            async fn send(app: &App, writer: HeldWriter<$choices, BaseParts>, mut bytes: &[u8]) {
                let size = VarInt::try_from(bytes.len()).unwrap();
                while !bytes.is_empty() {
                    let before = bytes.len();
                    app.poll_stream(|cx| {
                        app.streams.with_stream_access(|access| {
                            let writer =
                                access.writer(&writer).expect("this layer owns the writer");
                            Pin::new(&mut StreamWriter::new(writer)).poll_write(cx, &mut bytes, &())
                        })
                        .expect("the stream set is live")
                    })
                    .await
                    .expect("stream write");
                    assert!(bytes.len() < before);
                }
                app.streams.with_stream_access(|access| access.writer(&writer).unwrap().close())
                    .unwrap()
                    .expect("stream FIN");

                // The held half keeps the acknowledgement wait across short loans.
                let confirmed = app.poll_stream(|cx| {
                    app.streams.with_stream_access(|access| {
                        access.writer(&writer).unwrap().poll_confirmed(cx)
                    })
                    .expect("the stream set is live")
                })
                .await
                .expect("stream delivery");
                assert_eq!(confirmed.final_size, size);
                assert_eq!(confirmed.end, ConfirmedEnd::Fin);
            }

            async fn read(app: &App, reader: HeldReader<$choices, BaseParts>) -> Vec<u8> {
                let mut bytes = Vec::new();
                loop {
                    let segment = app.poll_stream(|cx| {
                        app.streams.with_stream_access(|access| {
                            let mut reader =
                                access.reader(&reader).expect("this layer owns the reader");
                            let segment = Pin::new(&mut reader).poll_read(cx, &mut bytes);
                            if matches!(segment, Poll::Ready(Ok(None))) {
                                // At EOF both peer and local progress must already be final.
                                let size = VarInt::try_from(bytes.len()).unwrap();
                                assert!(reader.reading_ended().unwrap());
                                assert_eq!(reader.delivered_end().unwrap(), size);
                                assert_eq!(reader.accounted_end().unwrap(), size);
                                assert!(matches!(
                                    reader.poll_peer_end(cx),
                                    Poll::Ready(Ok(PeerEnd::Fin { final_size })) if final_size == size
                                ));
                            }
                            segment
                        })
                        .expect("the stream set is live")
                    })
                    .await
                    .expect("stream read");
                    if segment.is_none() {
                        return bytes;
                    }
                }
            }

            pub(super) async fn request(app: &App, request: &[u8]) -> Vec<u8> {
                let HeldStream::Bidirectional { writer, reader } = app.streams
                    .with_stream_access(|access| {
                        access.open_held(Directionality::Bidirectional, None)
                    })
                    .unwrap()
                    .expect("the peer granted streams")
                else {
                    panic!("opened a bidirectional stream");
                };
                send(app, writer, request).await;
                read(app, reader).await
            }

            pub(super) async fn echo(app: &App) {
                let mut waiting = None;
                let HeldStream::Bidirectional { writer, reader } = app.poll_stream(|cx| {
                    app.streams.with_stream_access(|access| {
                        access.poll_accept_held(
                            Directionality::Bidirectional,
                            StreamWaiter::new(&mut waiting, cx.waker()),
                        )
                    })
                    .unwrap()
                })
                .await
                .expect("accept the peer's stream") else {
                    panic!("accepted a bidirectional stream");
                };
                let mut answer = ANSWER_PREFIX.to_vec();
                answer.extend(read(app, reader).await);
                send(app, writer, &answer).await;
            }
        }
    };
}

endpoint!(
    client,
    BaseClientComposition,
    BaseClientChoices,
    crate::host::ClientHandshake
);
endpoint!(
    server,
    BaseServerComposition,
    BaseServerChoices,
    crate::host::ServerHandshake
);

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
    ($side:ident, $started:expr, $handshake:expr, $tasks:expr) => {
        super::continued::$side::start($started, $handshake, &mut $tasks)
    };
}

macro_rules! start_applications {
    ($server:expr, $client:expr, $server_ready:expr, $client_ready:expr, $tasks:expr) => {
        super::continued::sides($server, $client, $server_ready, $client_ready, &mut $tasks).await
    };
}
