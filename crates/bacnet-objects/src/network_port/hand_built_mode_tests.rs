use super::pending_tests::{Tables, row};
use super::tests::mstp_config;
use super::*;
use crate::database::ObjectDatabase;
use bacnet_encoding::constructed::{decode_bdt_entry_list, encode_bdt_entry_list};
use bacnet_types::bip_port::{BbmdTables, BipPortMode};
use bacnet_types::constructed::BACnetBDTEntry;
use bacnet_types::enums::{IPMode, PropertyIdentifier as P};
use bytes::BytesMut;
use std::sync::Arc;

fn oid() -> ObjectIdentifier {
    ObjectIdentifier::new(ObjectType::NETWORK_PORT, 1).unwrap()
}

fn bbmd(tables: &Arc<Tables>) -> BipPortMode {
    let tables: Arc<dyn BbmdTables> = tables.clone();
    BipPortMode::Bbmd {
        tables: Some(tables),
    }
}

fn normal_port() -> NetworkPortObject {
    let config = BipPortConfig {
        ip_address: [127, 0, 0, 1],
        ..Default::default()
    };
    let mut port = NetworkPortObject::new_bip(1, "B/IP", config).unwrap();
    port.keep_in_service();
    port
}

/// A hand-built B/IP port in BBMD mode over `tables`, in a database.
fn database(tables: &Arc<Tables>) -> ObjectDatabase {
    let mut port = normal_port();
    port.set_bip_mode(bbmd(tables)).unwrap();
    let mut database = ObjectDatabase::new();
    database.add(Box::new(port)).unwrap();
    database
}

fn read(database: &ObjectDatabase, property: P) -> PropertyValue {
    database
        .get(&oid())
        .unwrap()
        .read_property(property, None)
        .unwrap()
}

fn bdt_read(database: &ObjectDatabase) -> Vec<BACnetBDTEntry> {
    let PropertyValue::List(items) = read(database, P::BBMD_BROADCAST_DISTRIBUTION_TABLE) else {
        panic!("a list");
    };
    let bytes: Vec<u8> = items
        .into_iter()
        .flat_map(|item| match item {
            PropertyValue::ApplicationData(bytes) => bytes,
            other => panic!("framed entries: {other:?}"),
        })
        .collect();
    decode_bdt_entry_list(&bytes).unwrap()
}

fn write_bdt(database: &mut ObjectDatabase, table: &[BACnetBDTEntry]) {
    let mut bytes = BytesMut::new();
    encode_bdt_entry_list(&mut bytes, table).unwrap();
    database
        .get_mut(&oid())
        .unwrap()
        .write_property(
            P::BBMD_BROADCAST_DISTRIBUTION_TABLE,
            None,
            PropertyValue::ApplicationData(bytes.to_vec()),
            None,
        )
        .unwrap();
}

#[test]
fn a_hand_built_bbmd_port_reads_its_rows_from_the_tables() {
    let tables = Arc::new(Tables::default());
    *tables.bdt.lock().unwrap() = vec![row([127, 0, 0, 1]), row([10, 0, 0, 2])];
    let database = database(&tables);

    assert_eq!(
        read(&database, P::BACNET_IP_MODE),
        PropertyValue::Enumerated(IPMode::BBMD.to_raw())
    );
    assert_eq!(
        bdt_read(&database),
        [row([127, 0, 0, 1]), row([10, 0, 0, 2])]
    );
    assert_eq!(
        read(&database, P::BBMD_ACCEPT_FD_REGISTRATIONS),
        PropertyValue::Boolean(false)
    );
}

#[test]
fn a_bdt_written_to_a_hand_built_port_waits_for_activation() {
    let tables = Arc::new(Tables::default());
    *tables.bdt.lock().unwrap() = vec![row([127, 0, 0, 1])];
    let mut database = database(&tables);

    write_bdt(&mut database, &[row([127, 0, 0, 1]), row([10, 0, 0, 3])]);

    assert_eq!(
        bdt_read(&database),
        [row([127, 0, 0, 1]), row([10, 0, 0, 3])]
    );
    assert_eq!(
        read(&database, P::CHANGES_PENDING),
        PropertyValue::Boolean(true)
    );
    assert_eq!(*tables.bdt.lock().unwrap(), [row([127, 0, 0, 1])]);
}

#[test]
fn activation_hands_a_hand_built_ports_bdt_to_its_tables() {
    let tables = Arc::new(Tables::default());
    *tables.bdt.lock().unwrap() = vec![row([127, 0, 0, 1])];
    let mut database = database(&tables);
    write_bdt(&mut database, &[row([127, 0, 0, 1]), row([10, 0, 0, 3])]);

    database.check_network_port_changes().unwrap();
    assert_eq!(database.activate_network_port_changes().unwrap(), 1);

    assert_eq!(
        *tables.bdt.lock().unwrap(),
        [row([127, 0, 0, 1]), row([10, 0, 0, 3])]
    );
    assert_eq!(
        read(&database, P::CHANGES_PENDING),
        PropertyValue::Boolean(false)
    );
}

#[test]
fn setting_the_mode_again_drops_a_pending_bdt() {
    let tables = Arc::new(Tables::default());
    *tables.bdt.lock().unwrap() = vec![row([127, 0, 0, 1])];
    let mut port = normal_port();
    port.set_bip_mode(bbmd(&tables)).unwrap();
    let mut bytes = BytesMut::new();
    encode_bdt_entry_list(&mut bytes, &[row([10, 0, 0, 3])]).unwrap();
    port.write_property(
        P::BBMD_BROADCAST_DISTRIBUTION_TABLE,
        None,
        PropertyValue::ApplicationData(bytes.to_vec()),
        None,
    )
    .unwrap();

    port.set_bip_mode(bbmd(&tables)).unwrap();

    assert_eq!(
        port.read_property(P::CHANGES_PENDING, None).unwrap(),
        PropertyValue::Boolean(false)
    );
}

#[test]
fn a_bbmd_mode_without_tables_is_refused() {
    let mut port = normal_port();

    assert!(matches!(
        port.set_bip_mode(BipPortMode::Bbmd { tables: None }),
        Err(Error::InvalidArgument(_))
    ));
    assert_eq!(
        port.read_property(P::BACNET_IP_MODE, None).unwrap(),
        PropertyValue::Enumerated(IPMode::NORMAL.to_raw())
    );
}

#[test]
fn an_mstp_port_takes_no_bip_mode() {
    let mut port = NetworkPortObject::new_mstp(2, "trunk", mstp_config()).unwrap();

    assert!(matches!(
        port.set_bip_mode(bbmd(&Arc::new(Tables::default()))),
        Err(Error::Unsupported(_))
    ));
}
