use super::*;
use bacnet_transport::port::TransportProvenance;
use bacnet_types::MacAddr;

const HOME: u16 = 1;
const TRUNK: u16 = 2;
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

#[test]
fn a_trunk_delivery_names_the_trunk_and_station_as_its_source() {
    let received = set_source_network(delivered(TRUNK, None), HOME);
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
    let received = set_source_network(delivered(HOME, None), HOME);
    assert_eq!(received.source_network, None);
}

#[test]
fn a_routed_delivery_keeps_its_own_source_network() {
    let routed = NpduAddress {
        network: 9,
        mac_address: MacAddr::from_slice(&[7]),
    };
    let received = set_source_network(delivered(TRUNK, Some(routed.clone())), HOME);
    assert_eq!(received.source_network, Some(routed));
}
