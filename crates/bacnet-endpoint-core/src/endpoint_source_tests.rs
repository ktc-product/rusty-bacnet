use super::*;
use bacnet_transport::port::TransportProvenance;
use bacnet_types::MacAddr;

const HOME: u16 = 1;
const TRUNK: u16 = 2;
const REMOTE: u16 = 9;
const STATION: [u8; 1] = [5];

fn delivered(ingress_network: u16, source_network: Option<NpduAddress>) -> ReceivedApdu {
    ReceivedApdu {
        router_response: None,
        direct_response: None,
        apdu: bytes::Bytes::from_static(&[0x10, 0x08]),
        source_mac: MacAddr::from_slice(&STATION),
        ingress_network: Some(ingress_network),
        source_network,
        link_layer_group: false,
        is_group: false,
        global_broadcast: false,
        data_attributes: Vec::new(),
        provenance: TransportProvenance::unverified(),
        reply_tx: None,
    }
}

fn remote() -> NpduAddress {
    NpduAddress {
        network: REMOTE,
        mac_address: MacAddr::from_slice(&[7]),
    }
}

#[test]
fn a_trunk_delivery_names_the_trunk_and_station_as_its_source() {
    let received = set_source_network(delivered(TRUNK, None), &RouterDeliveries::new(HOME));
    assert_eq!(
        received.source_network,
        Some(NpduAddress {
            network: TRUNK,
            mac_address: MacAddr::from_slice(&STATION),
        })
    );
}

#[test]
fn a_home_delivery_keeps_no_source_network() {
    let received = set_source_network(delivered(HOME, None), &RouterDeliveries::new(HOME));
    assert_eq!(received.source_network, None);
}

#[test]
fn a_routed_delivery_keeps_its_own_source_network() {
    let received = set_source_network(
        delivered(TRUNK, Some(remote())),
        &RouterDeliveries::new(HOME),
    );
    assert_eq!(received.source_network, Some(remote()));
}

#[test]
fn a_routed_trunk_delivery_notes_its_trunk_and_router() {
    let deliveries = RouterDeliveries::new(HOME);
    set_source_network(delivered(TRUNK, Some(remote())), &deliveries);

    assert_eq!(deliveries.arrival_behind(REMOTE, &STATION), Some(TRUNK));
    assert_eq!(deliveries.arrival_behind(REMOTE, &[6]), None);
}

#[test]
fn a_routed_home_delivery_notes_nothing() {
    let deliveries = RouterDeliveries::new(HOME);
    set_source_network(delivered(HOME, Some(remote())), &deliveries);

    assert_eq!(deliveries.arrival_behind(REMOTE, &STATION), None);
}
