//! What a [`RouterSendPort`] originates for each destination the network
//! layer writes, what it refuses, and its start and stop, on a router with
//! a home port on network 1 and a trunk on network 2.

use std::time::Duration;

use bacnet_encoding::npdu::{Npdu as OwnedNpdu, NpduAddress, encode_npdu};
use bacnet_network::router::{OriginateError, OriginateFailure, RouterOptions, RouterPort};
use bacnet_transport::port::{ReceivedNpdu, TransportPort};
use bacnet_transport::test_transport::{
    SendLog, SentFrame, StartMode, TestTransport, TestTransportHandle,
};
use bacnet_types::MacAddr;
use bacnet_types::error::{Error, Lifecycle};
use bytes::{Bytes, BytesMut};

use super::RouterSendPort;
use crate::endpoint_ingress::EndpointIngress;

const HOME: u16 = 1;
const TRUNK: u16 = 2;
const HOME_MAC: &[u8] = &[0x01];
const TRUNK_MAC: &[u8] = &[0x7F];
/// A group destination on the home link.
const HOME_GROUP: &[u8] = &[0xEE];
/// A ReadProperty request's header: what the engine reads of a confirmed
/// request is its first octet.
const CONFIRMED: &[u8] = &[0x00, 0x05, 0x01, 0x0C];
/// Who-Is with no range.
const WHO_IS: &[u8] = &[0x10, 0x08];

/// The port, unstarted, and each router port's send log.
struct Fixture {
    port: RouterSendPort<TestTransport>,
    home: SendLog,
    trunk: SendLog,
    home_inbound: TestTransportHandle,
    trunk_inbound: TestTransportHandle,
}

fn fixture() -> Fixture {
    let home = TestTransport::builder()
        .local_mac(HOME_MAC)
        .group_mac(HOME_GROUP)
        .start(StartMode::Fresh(8))
        .build();
    let trunk = TestTransport::builder()
        .local_mac(TRUNK_MAC)
        .receive_capacity(480)
        .start(StartMode::Fresh(8))
        .build();
    let (home_log, trunk_log) = (home.sent(), trunk.sent());
    let (home_inbound, trunk_inbound) = (home.handle(), trunk.handle());
    let ports = vec![RouterPort::new(home, HOME), RouterPort::new(trunk, TRUNK)];
    Fixture {
        port: RouterSendPort::new(ports, RouterOptions::new()).unwrap(),
        home: home_log,
        trunk: trunk_log,
        home_inbound,
        trunk_inbound,
    }
}

async fn started() -> Fixture {
    let mut fixture = fixture();
    fixture.port.start().await.unwrap();
    fixture
}

/// An NPDU carrying `apdu`, to `destination` when there is one.
fn npdu(destination: Option<(u16, &[u8])>, apdu: &[u8], expecting_reply: bool) -> Vec<u8> {
    let npdu = OwnedNpdu {
        expecting_reply,
        destination: destination.map(|(network, mac)| NpduAddress {
            network,
            mac_address: MacAddr::from_slice(mac),
        }),
        hop_count: if destination.is_some() { 255 } else { 0 },
        payload: Bytes::copy_from_slice(apdu),
        ..OwnedNpdu::default()
    };
    let mut buf = BytesMut::new();
    encode_npdu(&mut buf, &npdu).unwrap();
    buf.to_vec()
}

/// The frames on `log` that carry an APDU: the router's own network
/// messages left out.
fn apdu_frames(log: &SendLog) -> Vec<SentFrame> {
    log.frames()
        .into_iter()
        .filter(|frame| frame.decode_npdu().message_type.is_none())
        .collect()
}

/// The first APDU frame on `log`, once the router's sender has written it.
async fn next_apdu_frame(log: &SendLog) -> SentFrame {
    tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            if let Some(frame) = apdu_frames(log).into_iter().next() {
                return frame;
            }
            tokio::time::sleep(Duration::from_millis(1)).await;
        }
    })
    .await
    .expect("the router sends the APDU")
}

/// Let the router's senders run, then whether `log` holds no APDU frame.
async fn no_apdu_frame(log: &SendLog) -> bool {
    tokio::time::sleep(Duration::from_millis(50)).await;
    apdu_frames(log).is_empty()
}

#[tokio::test(start_paused = true)]
async fn a_unicast_without_dnet_goes_to_that_mac_on_the_home_port() {
    let fixture = started().await;
    let station = [0x0A];
    let sent = npdu(None, CONFIRMED, true);
    fixture.port.send_unicast(&sent, &station).await.unwrap();

    let frame = next_apdu_frame(&fixture.home).await;
    assert!(!frame.broadcast);
    assert_eq!(frame.mac.as_slice(), station);
    let npdu = frame.decode_npdu();
    assert_eq!(npdu.destination, None);
    assert!(npdu.expecting_reply);
    assert_eq!(npdu.payload.as_ref(), CONFIRMED);
    assert!(no_apdu_frame(&fixture.trunk).await);
}

#[tokio::test(start_paused = true)]
async fn a_routed_unicast_to_a_trunk_goes_to_the_station_there() {
    let fixture = started().await;
    let station = [0x05];
    let sent = npdu(Some((TRUNK, &station)), CONFIRMED, true);
    fixture.port.send_unicast(&sent, &[]).await.unwrap();

    let frame = next_apdu_frame(&fixture.trunk).await;
    assert!(!frame.broadcast);
    assert_eq!(frame.mac.as_slice(), station);
    assert_eq!(frame.decode_npdu().destination, None);
    assert!(no_apdu_frame(&fixture.home).await);
}

#[tokio::test(start_paused = true)]
async fn a_routed_unicast_beyond_the_router_goes_through_the_named_router() {
    let fixture = started().await;
    let (station, next_router) = ([0x07], [0x0B]);
    let sent = npdu(Some((9, &station)), CONFIRMED, true);
    fixture
        .port
        .send_unicast(&sent, &next_router)
        .await
        .unwrap();

    let frame = next_apdu_frame(&fixture.home).await;
    assert!(!frame.broadcast);
    assert_eq!(frame.mac.as_slice(), next_router);
    let destination = frame.decode_npdu().destination.expect("routed on");
    assert_eq!(destination.network, 9);
    assert_eq!(destination.mac_address.as_slice(), station);
    assert!(no_apdu_frame(&fixture.trunk).await);
}

#[tokio::test(start_paused = true)]
async fn a_routed_unicast_beyond_a_trunk_router_goes_out_on_that_trunk() {
    let fixture = started().await;
    let (station, trunk_router) = ([0x07], [0x0B]);
    fixture
        .port
        .deliveries()
        .heard_behind(9, TRUNK, &trunk_router);
    let sent = npdu(Some((9, &station)), WHO_IS, false);
    fixture
        .port
        .send_unicast(&sent, &trunk_router)
        .await
        .unwrap();

    let frame = next_apdu_frame(&fixture.trunk).await;
    assert!(!frame.broadcast);
    assert_eq!(frame.mac.as_slice(), trunk_router);
    let destination = frame.decode_npdu().destination.expect("routed on");
    assert_eq!(destination.network, 9);
    assert_eq!(destination.mac_address.as_slice(), station);
    assert!(no_apdu_frame(&fixture.home).await);
}

#[tokio::test(start_paused = true)]
async fn a_routed_send_by_broadcast_to_a_trunk_goes_to_the_station_there() {
    let fixture = started().await;
    let station = [0x05];
    let sent = npdu(Some((TRUNK, &station)), CONFIRMED, true);
    fixture.port.send_broadcast(&sent).await.unwrap();

    let frame = next_apdu_frame(&fixture.trunk).await;
    assert!(!frame.broadcast);
    assert_eq!(frame.mac.as_slice(), station);
}

#[tokio::test(start_paused = true)]
async fn a_local_broadcast_goes_out_on_every_port() {
    let fixture = started().await;
    fixture
        .port
        .send_broadcast(&npdu(None, WHO_IS, false))
        .await
        .unwrap();

    for log in [&fixture.home, &fixture.trunk] {
        let frame = next_apdu_frame(log).await;
        assert!(frame.broadcast);
        assert_eq!(frame.decode_npdu().destination, None);
        assert_eq!(frame.decode_npdu().payload.as_ref(), WHO_IS);
    }
}

#[tokio::test(start_paused = true)]
async fn a_remote_broadcast_to_a_trunk_is_that_trunks_broadcast() {
    let fixture = started().await;
    fixture
        .port
        .send_broadcast(&npdu(Some((TRUNK, &[])), WHO_IS, false))
        .await
        .unwrap();

    let frame = next_apdu_frame(&fixture.trunk).await;
    assert!(frame.broadcast);
    assert_eq!(frame.decode_npdu().destination, None);
    assert!(no_apdu_frame(&fixture.home).await);
}

#[tokio::test(start_paused = true)]
async fn a_global_broadcast_is_refused() {
    let fixture = started().await;
    let sent = npdu(Some((0xFFFF, &[])), WHO_IS, false);

    let error = fixture.port.send_broadcast(&sent).await.unwrap_err();
    assert!(matches!(error, Error::Unsupported(_)), "{error:?}");
    assert!(no_apdu_frame(&fixture.home).await);
    assert!(no_apdu_frame(&fixture.trunk).await);
}

#[tokio::test(start_paused = true)]
async fn a_network_message_is_refused() {
    let fixture = started().await;
    // Who-Is-Router-To-Network, for every network.
    let sent = [0x01, 0x80, 0x00];

    let error = fixture.port.send_broadcast(&sent).await.unwrap_err();
    assert!(matches!(error, Error::Unsupported(_)), "{error:?}");
}

#[tokio::test(start_paused = true)]
async fn a_network_the_table_lacks_is_refused_as_no_route() {
    let fixture = started().await;
    let sent = npdu(Some((9, &[0x07])), CONFIRMED, true);

    let error = fixture.port.send_broadcast(&sent).await.unwrap_err();
    assert_eq!(
        OriginateFailure::from_error(&error),
        Some(OriginateFailure::Refused(OriginateError::NoRoute))
    );
}

#[tokio::test(start_paused = true)]
async fn a_confirmed_request_to_a_home_group_is_refused() {
    let fixture = started().await;
    let sent = npdu(None, CONFIRMED, true);

    let error = fixture
        .port
        .send_unicast(&sent, HOME_GROUP)
        .await
        .unwrap_err();
    assert_eq!(
        OriginateFailure::from_error(&error),
        Some(OriginateFailure::Refused(OriginateError::GroupDestination))
    );
}

#[tokio::test(start_paused = true)]
async fn sends_fail_before_start_and_after_stop_and_it_starts_once() {
    let mut fixture = fixture();
    let sent = npdu(None, CONFIRMED, true);
    let error = fixture.port.send_unicast(&sent, &[0x0A]).await.unwrap_err();
    assert!(
        matches!(error, Error::State(Lifecycle::NotRunning, _)),
        "{error:?}"
    );

    let mut receiver = fixture.port.start().await.unwrap();
    let error = fixture.port.start().await.unwrap_err();
    assert!(
        matches!(error, Error::State(Lifecycle::AlreadyStarted, _)),
        "{error:?}"
    );

    fixture.port.stop().await.unwrap();
    fixture.port.stop().await.unwrap();
    assert!(
        receiver.recv().await.is_none(),
        "stop closes the idle receiver"
    );
    let error = fixture.port.send_unicast(&sent, &[0x0A]).await.unwrap_err();
    assert!(
        matches!(error, Error::State(Lifecycle::Closed, _)),
        "{error:?}"
    );
    let error = fixture.port.start().await.unwrap_err();
    assert!(
        matches!(error, Error::State(Lifecycle::Closed, _)),
        "{error:?}"
    );
}

#[tokio::test(start_paused = true)]
async fn the_deliveries_hold_the_routers_receiver_once_started() {
    let mut fixture = fixture();
    let deliveries = fixture.port.deliveries();
    assert_eq!(deliveries.home_network(), HOME);
    assert!(deliveries.take().is_none(), "nothing before start");

    fixture.port.start().await.unwrap();
    let mut apdus = deliveries.take().expect("filled at start");
    assert!(deliveries.take().is_none(), "taken once");

    receive_request(&fixture.trunk_inbound, STATION).await;
    let received = tokio::time::timeout(Duration::from_secs(5), apdus.recv())
        .await
        .expect("delivered")
        .expect("open");
    assert_eq!(received.source_mac, MacAddr::from_slice(STATION));
    assert_eq!(received.ingress_network, Some(TRUNK));
    assert_eq!(received.apdu.as_ref(), CONFIRMED);
}

const STATION: &[u8] = &[0x05];

/// A confirmed request from `station`, arriving on the port behind `port`.
async fn receive_request(port: &TestTransportHandle, station: &[u8]) {
    let frame = Bytes::from(npdu(None, CONFIRMED, true));
    let station = MacAddr::from_slice(station);
    let received = ReceivedNpdu::unverified(frame, station, false, Vec::new(), None);
    let inbound = port.inbound().expect("started");
    inbound.send(received).await.unwrap();
}

/// An ingress over the port takes the router's deliveries: a request from
/// the trunk names the trunk and station as its source; one from home
/// names none.
#[tokio::test(start_paused = true)]
async fn an_ingress_over_the_port_takes_what_the_router_delivers() {
    let fixture = fixture();
    let deliveries = fixture.port.deliveries();
    let mut ingress = EndpointIngress::new(fixture.port, 8).with_local_deliveries(deliveries);
    let mut receivers = ingress.start().await.unwrap();
    let mut next_request = async || {
        tokio::time::timeout(Duration::from_secs(5), receivers.inbound_requests.recv())
            .await
            .expect("delivered")
            .expect("open")
    };

    receive_request(&fixture.trunk_inbound, STATION).await;
    let from_trunk = next_request().await;
    assert_eq!(
        from_trunk.source_network,
        Some(NpduAddress {
            network: TRUNK,
            mac_address: MacAddr::from_slice(STATION),
        })
    );

    receive_request(&fixture.home_inbound, STATION).await;
    let from_home = next_request().await;
    assert_eq!(from_home.source_network, None);
    assert_eq!(from_home.ingress_network, Some(HOME));

    ingress.stop().await.unwrap();
}

/// An ingress given deliveries its router never fills refuses to start,
/// and stops the router it started.
#[tokio::test(start_paused = true)]
async fn an_ingress_refuses_to_start_without_the_routers_deliveries() {
    let fixture = fixture();
    let unstarted = self::fixture().port.deliveries();
    let mut ingress = EndpointIngress::new(fixture.port, 8).with_local_deliveries(unstarted);
    let refused = ingress.start().await.err().expect("refused");
    assert!(matches!(refused, Error::InvalidConfig(_)), "{refused:?}");
    assert!(
        fixture.trunk_inbound.inbound().is_none(),
        "the router stopped"
    );
}

#[tokio::test(start_paused = true)]
async fn it_reports_every_port_and_the_home_ports_rules() {
    let mut fixture = fixture();
    let port = &mut fixture.port;
    assert_eq!(port.attached_networks(), [HOME, TRUNK]);
    assert_eq!(
        port.local_receive_apdu_capacity(),
        480,
        "the smallest port's"
    );
    assert!(port.is_group_destination(HOME_GROUP));
    assert!(port.group_destinations().contains(HOME_GROUP));
    assert!(!port.is_group_destination(&[0x0A]));
    assert!(port.bip_port().is_none());
    assert!(port.bip_transport().is_none());
    assert!(!port.supports_local_nonrouter_number_controls());

    port.start().await.unwrap();
    assert_eq!(port.local_mac(), HOME_MAC);
}

#[test]
fn it_needs_a_port() {
    let ports: Vec<RouterPort<TestTransport>> = Vec::new();
    assert!(matches!(
        RouterSendPort::new(ports, RouterOptions::new()),
        Err(Error::InvalidArgument(_))
    ));
}
