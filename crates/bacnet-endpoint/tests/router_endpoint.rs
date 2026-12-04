//! A Device that routes: one session on three networks through
//! [`RouterEndpointBuilder`], with a session on the far side of each port.
//!
//! Network 1 is the router endpoint's own link, with node A on it. Networks
//! 2 and 3 are trunks, each with a node at station 5: B on 2, C on 3.

use std::time::Duration;

use bacnet_client::client::{Broadcast, Station};
use bacnet_endpoint::DeviceIdentity;
use bacnet_endpoint::router::{RouterEndpointBuilder, RouterSendPort};
use bacnet_endpoint::session::{EndpointSession, SessionConfig, SessionRole};
use bacnet_objects::analog::AnalogInputObject;
use bacnet_objects::database::ObjectDatabase;
use bacnet_transport::loopback::LoopbackTransport;
use bacnet_types::enums::{EngineeringUnits, ObjectType, PropertyIdentifier};
use bacnet_types::error::Error;
use bacnet_types::primitives::ObjectIdentifier;

const ROUTER_MAC: u8 = 0x01;
const NODE_A: u8 = 0x0A;
const STATION: u8 = 0x05;

const ROUTER_DEVICE: u32 = 100;
const A_DEVICE: u32 = 200;
const B_DEVICE: u32 = 300;
const C_DEVICE: u32 = 400;

type Node = EndpointSession<LoopbackTransport>;
type Router = EndpointSession<RouterSendPort<LoopbackTransport>>;

fn config() -> SessionConfig {
    SessionConfig {
        queue_capacity: 16,
        apdu_timeout_ms: 500,
        apdu_retries: 0,
        ..SessionConfig::default()
    }
}

/// A plain session on the far side of one router port, started.
async fn node(transport: LoopbackTransport, device: u32) -> Node {
    let mut node = EndpointSession::new(transport, SessionRole::Both, config())
        .unwrap()
        .device(DeviceIdentity::new(device, 42).unwrap());
    node.start().await.unwrap();
    node
}

fn router_identity() -> DeviceIdentity {
    DeviceIdentity::new(ROUTER_DEVICE, 42).unwrap()
}

struct Site {
    router: Router,
    a: Node,
    b: Node,
    /// Station 5 on trunk 3, kept running for the router to read.
    _c: Node,
}

/// The router endpoint over `database` and its three nodes, started; trunk
/// 2 forwards when `forwarding` says so, trunk 3 never does.
async fn site_over(forwarding: bool, database: Option<ObjectDatabase>) -> Site {
    let (home, a) = LoopbackTransport::pair(vec![ROUTER_MAC], vec![NODE_A]);
    let (trunk_2, b) = LoopbackTransport::pair(vec![ROUTER_MAC], vec![STATION]);
    let (trunk_3, c) = LoopbackTransport::pair(vec![ROUTER_MAC], vec![STATION]);
    let mut builder = RouterEndpointBuilder::new()
        .port(1, home, true)
        .port(2, trunk_2, forwarding)
        .port(3, trunk_3, false)
        .queue_capacity(16)
        .client_timers(500, 0)
        .device(router_identity());
    if let Some(database) = database {
        builder = builder.database(database);
    }
    let mut router = builder.build_session().unwrap();
    router.start().await.unwrap();
    Site {
        router,
        a: node(a, A_DEVICE).await,
        b: node(b, B_DEVICE).await,
        _c: node(c, C_DEVICE).await,
    }
}

async fn site(forwarding: bool) -> Site {
    site_over(forwarding, None).await
}

fn any_device() -> ObjectIdentifier {
    ObjectIdentifier::new(ObjectType::DEVICE, ObjectIdentifier::MAX_INSTANCE).unwrap()
}

fn input(instance: u32) -> ObjectIdentifier {
    ObjectIdentifier::new(ObjectType::ANALOG_INPUT, instance).unwrap()
}

/// The object `session` reads at `object` of the device at `to`.
async fn read<T: bacnet_transport::port::TransportPort + 'static>(
    session: &EndpointSession<T>,
    to: &Station,
    object: ObjectIdentifier,
) -> Result<ObjectIdentifier, Error> {
    let ack = session
        .client()
        .unwrap()
        .read_property(to, object, PropertyIdentifier::OBJECT_IDENTIFIER, None)
        .await?;
    Ok(ack.object_identifier)
}

/// The Device instance `session` reads at `to`.
async fn device_at<T: bacnet_transport::port::TransportPort + 'static>(
    session: &EndpointSession<T>,
    to: &Station,
) -> Result<u32, Error> {
    Ok(read(session, to, any_device()).await?.instance_number())
}

fn local(mac: u8) -> Station {
    Station::local(&[mac])
}

fn through_router(network: u16, mac: u8) -> Station {
    Station::routed(&[ROUTER_MAC], network, &[mac])
}

/// What the router's own client reads on a trunk. It names its own MAC as
/// the router; the router is on `network`, so its table finds the port.
fn on_trunk(network: u16, mac: u8) -> Station {
    through_router(network, mac)
}

#[tokio::test(start_paused = true)]
async fn a_node_on_the_routers_own_link_reads_its_device() {
    let site = site(false).await;
    assert_eq!(
        device_at(&site.a, &local(ROUTER_MAC)).await.unwrap(),
        ROUTER_DEVICE
    );
}

#[tokio::test(start_paused = true)]
async fn a_node_on_a_trunk_reads_the_routers_device() {
    let site = site(false).await;
    assert_eq!(
        device_at(&site.b, &local(ROUTER_MAC)).await.unwrap(),
        ROUTER_DEVICE
    );
}

#[tokio::test(start_paused = true)]
async fn the_router_reads_a_node_on_its_own_link_directly() {
    let site = site(false).await;
    assert_eq!(
        device_at(&site.router, &local(NODE_A)).await.unwrap(),
        A_DEVICE
    );
}

#[tokio::test(start_paused = true)]
async fn the_router_reads_the_same_station_on_two_trunks_as_two_devices() {
    let site = site(false).await;
    let client = site.router.client().unwrap();
    let device = |network| {
        let to = on_trunk(network, STATION);
        let client = &client;
        async move {
            client
                .read_property(
                    &to,
                    any_device(),
                    PropertyIdentifier::OBJECT_IDENTIFIER,
                    None,
                )
                .await
                .map(|ack| ack.object_identifier.instance_number())
        }
    };
    let (on_2, on_3) = tokio::join!(device(2), device(3));
    assert_eq!((on_2.unwrap(), on_3.unwrap()), (B_DEVICE, C_DEVICE));
}

#[tokio::test(start_paused = true)]
async fn a_node_reads_a_trunk_device_through_the_router_when_the_trunk_forwards() {
    let site = site(true).await;
    assert_eq!(
        device_at(&site.a, &through_router(2, STATION))
            .await
            .unwrap(),
        B_DEVICE
    );
}

#[tokio::test(start_paused = true)]
async fn a_trunk_that_does_not_forward_is_not_reachable_through_the_router() {
    let site = site(false).await;
    let read = tokio::time::timeout(
        Duration::from_secs(5),
        device_at(&site.a, &through_router(2, STATION)),
    )
    .await
    .expect("the read ends on its own timer");
    assert!(read.is_err(), "{read:?}");
}

/// The Device answers a Who-Is on its own link and on a trunk that doesn't
/// forward.
#[tokio::test(start_paused = true)]
async fn the_routers_device_answers_who_is_on_every_port() {
    let site = site(false).await;
    for asker in [&site.a, &site.b] {
        let client = asker.client().unwrap();
        client.who_is(Broadcast::Local, None).await.unwrap();
        tokio::time::sleep(Duration::from_millis(100)).await;
        let found = client.discovered_devices().await;
        assert!(
            found
                .iter()
                .any(|device| device.object_identifier.instance_number() == ROUTER_DEVICE),
            "{found:?}"
        );
    }
}

#[test]
fn a_router_endpoint_needs_a_port() {
    let builder = RouterEndpointBuilder::<LoopbackTransport>::new();
    assert!(builder.build_session().is_err());
}

#[test]
fn a_refused_build_hands_back_the_database() {
    let database = router_identity().build_database().unwrap();
    let refused = RouterEndpointBuilder::<LoopbackTransport>::new()
        .database(database)
        .build_session()
        .err()
        .expect("no ports");
    assert!(refused.into_parts().1.is_some());
}

/// A database with the router's Device and an Analog Input added while it
/// is served: the second session, on new ports over the database the first
/// handed back, serves it too.
#[tokio::test(start_paused = true)]
async fn a_stopped_session_hands_back_its_database_for_the_next() {
    let mut first = site(false).await;
    {
        let database = first.router.database().unwrap();
        let added = AnalogInputObject::new(7, "added", EngineeringUnits::DEGREES_CELSIUS).unwrap();
        database.write().await.add(Box::new(added)).unwrap();
    }
    assert_eq!(
        read(&first.a, &local(ROUTER_MAC), input(7)).await.unwrap(),
        input(7)
    );
    assert!(
        first.router.take_database().await.is_none(),
        "still running"
    );
    first.router.stop().await.unwrap();
    let database = first.router.take_database().await.expect("handed back");
    assert!(first.router.take_database().await.is_none(), "taken once");

    let second = site_over(false, Some(database)).await;

    assert_eq!(
        read(&second.a, &local(ROUTER_MAC), input(7)).await.unwrap(),
        input(7)
    );
    assert_eq!(
        device_at(&second.b, &local(ROUTER_MAC)).await.unwrap(),
        ROUTER_DEVICE
    );
}

#[tokio::test(start_paused = true)]
async fn a_stopped_session_keeps_a_database_someone_else_holds() {
    let mut site = site(false).await;
    let held = site.router.database().unwrap();
    site.router.stop().await.unwrap();
    assert!(site.router.take_database().await.is_none());
    drop(held);
    assert!(site.router.take_database().await.is_some());
}
