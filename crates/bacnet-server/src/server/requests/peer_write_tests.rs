//! [`ServerConfig::on_peer_write`]: told of each property a peer's
//! WriteProperty or WritePropertyMultiple wrote, and of nothing that failed.
use super::mutation_tests::{Fixture, SOURCE, oid, route, value, wpm};
use super::*;
use crate::server::PeerWrite;
use bacnet_services::wpm::WriteAccessSpecification;
use bacnet_services::write_property::WritePropertyRequest;
use std::sync::Mutex as StdMutex;

/// A fixture whose hook keeps every write it is told of.
fn recording() -> (Fixture, Arc<StdMutex<Vec<PeerWrite>>>) {
    let seen = Arc::new(StdMutex::new(Vec::new()));
    let kept = Arc::clone(&seen);
    let mut fixture = Fixture::new(None);
    fixture.config.on_peer_write = Some(Arc::new(move |write: &PeerWrite| {
        kept.lock().unwrap().push(write.clone());
    }));
    (fixture, seen)
}

fn write_property(
    object: ObjectIdentifier,
    property: PropertyIdentifier,
    written: PropertyValue,
    priority: Option<u8>,
) -> Bytes {
    let mut bytes = BytesMut::new();
    WritePropertyRequest {
        object_identifier: object,
        property_identifier: property,
        property_array_index: None,
        property_value: value(written),
        priority,
    }
    .encode(&mut bytes)
    .unwrap();
    bytes.freeze()
}

fn description(object: ObjectIdentifier, text: &str) -> WriteAccessSpecification {
    WriteAccessSpecification {
        object_identifier: object,
        list_of_properties: vec![BACnetPropertyValue {
            property_identifier: PropertyIdentifier::DESCRIPTION,
            property_array_index: None,
            value: value(PropertyValue::CharacterString(text.into())),
            priority: None,
        }],
    }
}

/// What the hook saw, as (object, property, value).
fn targets(
    seen: &StdMutex<Vec<PeerWrite>>,
) -> Vec<(ObjectIdentifier, PropertyIdentifier, PropertyValue)> {
    seen.lock()
        .unwrap()
        .iter()
        .map(|write| {
            (
                write.object_identifier,
                write.property_identifier,
                write.value.clone(),
            )
        })
        .collect()
}

fn text(value: &str) -> PropertyValue {
    PropertyValue::CharacterString(value.into())
}

#[tokio::test]
async fn a_write_property_is_reported_once_with_its_source() {
    let (fixture, seen) = recording();
    let object = oid(ObjectType::BINARY_VALUE, 1);
    let bytes = write_property(
        object,
        PropertyIdentifier::PRESENT_VALUE,
        PropertyValue::Enumerated(1),
        Some(8),
    );
    fixture
        .dispatch(ConfirmedServiceChoice::WRITE_PROPERTY, bytes, 1)
        .await
        .unwrap();
    let seen = seen.lock().unwrap();
    assert_eq!(seen.len(), 1, "{seen:?}");
    let write = &seen[0];
    assert_eq!(write.object_identifier, object);
    assert_eq!(write.property_identifier, PropertyIdentifier::PRESENT_VALUE);
    assert_eq!(write.property_array_index, None);
    assert_eq!(write.value, PropertyValue::Enumerated(1));
    assert_eq!(write.priority, Some(8));
    assert_eq!(write.source_mac.as_slice(), SOURCE);
    assert_eq!(write.source_network, route());
}

#[tokio::test]
async fn a_refused_write_property_is_not_reported() {
    let (fixture, seen) = recording();
    let unknown = write_property(
        oid(ObjectType::BINARY_VALUE, 9),
        PropertyIdentifier::DESCRIPTION,
        PropertyValue::CharacterString("x".into()),
        None,
    );
    let wrong_type = write_property(
        oid(ObjectType::BINARY_VALUE, 1),
        PropertyIdentifier::DESCRIPTION,
        PropertyValue::Real(1.0),
        None,
    );
    for (id, bytes) in [(1, unknown), (2, wrong_type)] {
        fixture
            .dispatch(ConfirmedServiceChoice::WRITE_PROPERTY, bytes, id)
            .await
            .unwrap();
    }
    assert!(targets(&seen).is_empty(), "{:?}", targets(&seen));
}

#[tokio::test]
async fn write_property_multiple_reports_each_committed_property_in_order() {
    let (fixture, seen) = recording();
    let (first, second) = (
        oid(ObjectType::BINARY_VALUE, 1),
        oid(ObjectType::BINARY_VALUE, 2),
    );
    let bytes = wpm(vec![description(second, "b"), description(first, "a")]);
    fixture
        .dispatch(ConfirmedServiceChoice::WRITE_PROPERTY_MULTIPLE, bytes, 1)
        .await
        .unwrap();
    assert_eq!(
        targets(&seen),
        vec![
            (second, PropertyIdentifier::DESCRIPTION, text("b")),
            (first, PropertyIdentifier::DESCRIPTION, text("a")),
        ]
    );
}

#[tokio::test]
async fn write_property_multiple_reports_the_prefix_before_a_failure() {
    let (fixture, seen) = recording();
    let first = oid(ObjectType::BINARY_VALUE, 1);
    let bytes = wpm(vec![
        description(first, "kept"),
        description(oid(ObjectType::BINARY_VALUE, 9), "unknown"),
        description(first, "never"),
    ]);
    fixture
        .dispatch(ConfirmedServiceChoice::WRITE_PROPERTY_MULTIPLE, bytes, 1)
        .await
        .unwrap();
    assert_eq!(
        targets(&seen),
        vec![(first, PropertyIdentifier::DESCRIPTION, text("kept"))]
    );
}
