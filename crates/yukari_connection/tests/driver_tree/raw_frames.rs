//! Helpers for sealing and injecting raw 1-RTT frames on path 0 in driver-tree tests.

use core::{
    future::Future,
    net::SocketAddr,
    task::{Context, Poll},
};
use std::cell::RefCell;

use bytes::{Bytes, BytesMut};
use nitori_clock_tokio::TokioClock;
use nitori_crypto_aws_lc::AwsLcBackend;
use nitori_driver::driver::ViewField;
use sakuya_connection::{
    clock::{ConnectionChoices, InstantOf},
    connection_driver::ConnectionDriver,
    feedback::{FeedbackSummaryOf, InjectSummary as _},
    kind::{Connection, LogicalPath, Open, SendSide},
    protocol::{OneRttKeyOf, VersionOf},
    share::LogicalPathKeys,
    v1::{
        connection_ids::PathLocalConnectionIdsOf,
        driver_declarations::{KeyAddress, PathSendJournalsOf},
        keys::{OneRttKeys, OneRttProtection},
    },
    write::PaddingSummary,
};
use sakuya_connection_multipath::{paths::PathIdStatus, preparation::PathTableOf};
use sakuya_link::{EcnMarking, Link as _, OutgoingDatagram};
use sakuya_recovery_v1::{
    packet_number_space::PacketNumberSpaceKind,
    send_journals::{PacketSendAttempt as _, SendJournals as _},
};
use sakuya_test_support::network::MemoryNetwork;
use sakuya_wire_multipath::path_id::PathId;
use sakuya_wire_v1::{
    connection_id::ConnectionId,
    header::{ShortPacketHeader, codec::write_short_packet_header},
    packet_number::{PacketNumber, PacketNumberLength},
};

use super::fixtures::{ClientChoices, ClientComposition, Parts, ServerChoices, ServerComposition};

pub fn seal_and_send_client_on_path_zero(
    client_state: &RefCell<ConnectionDriver<ClientComposition>>,
    server_state: &RefCell<ConnectionDriver<ServerComposition>>,
    link_0: &<ClientChoices as ConnectionChoices>::Link,
    write_payload: impl FnOnce(&mut BytesMut),
) -> (PacketNumber, usize) {
    type ClientKeys = OneRttKeys<
        AwsLcBackend,
        InstantOf<ClientChoices>,
        VersionOf<Parts>,
        OneRttKeyOf<AwsLcBackend, Parts>,
    >;
    type ClientRoot = Connection<ClientChoices, Parts>;

    let server_cid: ConnectionId = server_state
        .borrow_mut()
        .operate(
            &LogicalPath::<ServerChoices, Parts>::at(PathId::ZERO),
            |view| {
                ViewField::<PathLocalConnectionIdsOf<ServerChoices>>::field(&view)
                    .local_strategy()
                    .active()
                    .next()
                    .map(|(_, id)| id.get())
            },
        )
        .unwrap()
        .flatten()
        .expect("server active local CID on path 0");

    let link_id = link_0.id().clone();
    let link_path = <Parts as LogicalPathKeys>::link_path_identifier(&PathId::ZERO, &link_id);
    let mut client = client_state.borrow_mut();
    let number = client
        .operate(
            &LogicalPath::<ClientChoices, Parts>::at(PathId::ZERO),
            |view| {
                let journals =
                    ViewField::<PathSendJournalsOf<ClientChoices, Parts>>::into_field(view)
                        .journals_mut()
                        .get_mut(PacketNumberSpaceKind::ApplicationData)
                        .expect("client 1-RTT send journals");
                let number = journals.next_packet_number();
                let mut attempt = journals.start_attempt(link_path.clone());
                attempt.record_frame(
                    FeedbackSummaryOf::<ClientChoices, Parts>::inject_summary(PaddingSummary),
                    false,
                    false,
                );
                attempt
                    .seal(1200, false, EcnMarking::NotEct)
                    .expect("padding summary seals");
                journals.take_link_path(&link_path).for_each(drop);
                number
            },
        )
        .unwrap()
        .expect("client logical path 0");

    let datagram = client
        .operate(&KeyAddress::<ClientRoot, _>::here(), |view| {
            let keys = ViewField::<ClientKeys>::field(&view).send().unwrap();
            let header = ShortPacketHeader::new(
                false,
                keys.key_phase(),
                PacketNumberLength::Four,
                server_cid,
            );
            let mut packet = Vec::with_capacity(512);
            write_short_packet_header(&mut packet, header);
            let raw_pn = u32::try_from(number.get()).expect("small packet number");
            packet.extend_from_slice(&raw_pn.to_be_bytes());
            let header_len = packet.len();
            let mut body = BytesMut::new();
            write_payload(&mut body);
            packet.extend_from_slice(&body);
            while packet.len() < header_len + 16 {
                packet.push(0);
            }
            packet.resize(packet.len() + 16, 0);
            keys.packet()
                .seal(&PathId::ZERO, number, &mut packet, header_len)
                .unwrap();
            keys.header()
                .apply(&mut packet, header.packet_number_offset())
                .unwrap();
            Bytes::from(packet)
        })
        .unwrap()
        .unwrap();
    drop(client);

    let datagram_len = datagram.len();
    let sent_link = link_0.clone();
    let batch = [OutgoingDatagram {
        payload: &datagram,
        ecn: EcnMarking::NotEct,
    }];
    let waker = core::task::Waker::noop();
    let mut cx = Context::from_waker(waker);
    let mut fut = core::pin::pin!(sent_link.send(&batch));
    assert!(matches!(fut.as_mut().poll(&mut cx), Poll::Ready(Ok(_))));
    (number, datagram_len)
}

#[allow(dead_code)]
pub fn seal_and_send_server_on_path_zero(
    net: &MemoryNetwork<TokioClock>,
    server_addr: SocketAddr,
    client_addr: SocketAddr,
    server_state: &RefCell<ConnectionDriver<ServerComposition>>,
    client_state: &RefCell<ConnectionDriver<ClientComposition>>,
    write_payload: impl FnOnce(&mut BytesMut),
) -> PacketNumber {
    type ServerKeys = OneRttKeys<
        AwsLcBackend,
        InstantOf<ServerChoices>,
        VersionOf<Parts>,
        OneRttKeyOf<AwsLcBackend, Parts>,
    >;
    type ServerRoot = Connection<ServerChoices, Parts>;

    let client_cid: ConnectionId = client_state
        .borrow_mut()
        .operate(
            &LogicalPath::<ClientChoices, Parts>::at(PathId::ZERO),
            |view| {
                ViewField::<PathLocalConnectionIdsOf<ClientChoices>>::field(&view)
                    .local_strategy()
                    .active()
                    .next()
                    .map(|(_, id)| id.get())
            },
        )
        .unwrap()
        .flatten()
        .expect("client active local CID on path 0");

    let link_id = server_state
        .borrow_mut()
        .operate(
            &SendSide::<ServerChoices, Parts>::at(PathId::ZERO),
            |view| {
                ViewField::<
                    sakuya_connection::role::ActiveLinkPath<
                        sakuya_connection::clock::LinkIdOf<ServerChoices>,
                    >,
                >::field(&view)
                .link()
                .cloned()
            },
        )
        .unwrap()
        .flatten()
        .expect("server active link on path 0");

    let link_path = <Parts as LogicalPathKeys>::link_path_identifier(&PathId::ZERO, &link_id);
    let mut server = server_state.borrow_mut();
    let number = server
        .operate(
            &LogicalPath::<ServerChoices, Parts>::at(PathId::ZERO),
            |view| {
                let journals =
                    ViewField::<PathSendJournalsOf<ServerChoices, Parts>>::into_field(view)
                        .journals_mut()
                        .get_mut(PacketNumberSpaceKind::ApplicationData)
                        .expect("server 1-RTT send journals");
                let number = journals.next_packet_number();
                let mut attempt = journals.start_attempt(link_path.clone());
                attempt.record_frame(
                    FeedbackSummaryOf::<ServerChoices, Parts>::inject_summary(PaddingSummary),
                    false,
                    false,
                );
                attempt
                    .seal(1200, false, EcnMarking::NotEct)
                    .expect("padding summary seals");
                journals.take_link_path(&link_path).for_each(drop);
                number
            },
        )
        .unwrap()
        .expect("server logical path 0");

    let datagram = server
        .operate(&KeyAddress::<ServerRoot, _>::here(), |view| {
            let keys = ViewField::<ServerKeys>::field(&view).send().unwrap();
            let header = ShortPacketHeader::new(
                false,
                keys.key_phase(),
                PacketNumberLength::Four,
                client_cid,
            );
            let mut packet = Vec::with_capacity(512);
            write_short_packet_header(&mut packet, header);
            let raw_pn = u32::try_from(number.get()).expect("small packet number");
            packet.extend_from_slice(&raw_pn.to_be_bytes());
            let header_len = packet.len();
            let mut body = BytesMut::new();
            write_payload(&mut body);
            packet.extend_from_slice(&body);
            while packet.len() < header_len + 16 {
                packet.push(0);
            }
            packet.resize(packet.len() + 16, 0);
            keys.packet()
                .seal(&PathId::ZERO, number, &mut packet, header_len)
                .unwrap();
            keys.header()
                .apply(&mut packet, header.packet_number_offset())
                .unwrap();
            Bytes::from(packet)
        })
        .unwrap()
        .unwrap();
    drop(server);

    net.inject(server_addr, client_addr, &datagram);
    number
}

pub fn server_target(
    state: &RefCell<ConnectionDriver<ServerComposition>>,
    path: PathId,
) -> Option<PathIdStatus> {
    state
        .borrow_mut()
        .operate(&Open::<ServerChoices, Parts>::at(), |view| {
            ViewField::<PathTableOf<ServerChoices>>::field(&view)
                .paths()
                .map(|paths| paths.target(path))
        })
        .unwrap()
        .flatten()
}
