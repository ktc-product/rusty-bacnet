//! The application's hook for the properties a peer's WriteProperty or
//! WritePropertyMultiple wrote, and the observer that records them.

use std::panic::{AssertUnwindSafe, catch_unwind};

use bacnet_device_core::write::{WriteCommitObserver, WriteTarget};
use bacnet_types::error::Error;

use super::*;

/// A property a peer's WriteProperty or WritePropertyMultiple wrote.
///
/// The addresses are claims, as on [`ReinitializeContext`]: for a routed
/// request `source_mac` is the last router's, and `source_network` names the
/// requester.
#[derive(Debug, Clone, PartialEq)]
#[non_exhaustive]
pub struct PeerWrite {
    /// The object written.
    pub object_identifier: ObjectIdentifier,
    /// The property written.
    pub property_identifier: PropertyIdentifier,
    /// The array element written; `None` for the whole property.
    pub property_array_index: Option<u32>,
    /// The value written, decoded as the object took it.
    pub value: PropertyValue,
    /// The priority the request carried, if any.
    pub priority: Option<u8>,
    /// Immediate data-link peer (or router) address.
    pub source_mac: MacAddr,
    /// Originating NPDU source when the request was routed.
    pub source_network: Option<NpduAddress>,
}

/// Told of each property a peer's WriteProperty or WritePropertyMultiple
/// wrote; see [`ServerConfig::on_peer_write`].
pub type PeerWriteHandler = Arc<dyn Fn(&PeerWrite) + Send + Sync>;

/// The coordinates of a write that committed, kept until the guard is gone.
struct Written {
    oid: ObjectIdentifier,
    property: PropertyIdentifier,
    array_index: Option<u32>,
    /// Filled in by `commit_policy`, which every attempt reaches.
    value: Option<PropertyValue>,
    priority: Option<u8>,
}

/// The writes of one request that committed.
#[derive(Default)]
pub(crate) struct PeerWrites(Vec<Written>);

impl PeerWrites {
    /// Hand each write to `handler`, in the order they committed. A panic in
    /// the handler is logged and the rest are still handed over.
    pub(crate) fn report(
        self,
        handler: &PeerWriteHandler,
        source_mac: &[u8],
        source_network: Option<&NpduAddress>,
    ) {
        for written in self.0 {
            let Some(value) = written.value else {
                warn!(property = ?written.property, "peer write committed without its value");
                continue;
            };
            let write = PeerWrite {
                object_identifier: written.oid,
                property_identifier: written.property,
                property_array_index: written.array_index,
                value,
                priority: written.priority,
                source_mac: MacAddr::from_slice(source_mac),
                source_network: source_network.cloned(),
            };
            if catch_unwind(AssertUnwindSafe(|| handler(&write))).is_err() {
                warn!(property = ?write.property_identifier, "peer write hook panicked");
            }
        }
    }
}

/// Passes every call through to `inner`, and adds each write that commits
/// to `writes`.
pub(crate) struct Recording<'a> {
    inner: &'a mut (dyn WriteCommitObserver + 'a),
    writes: &'a mut PeerWrites,
    attempt: Option<Written>,
}

impl<'a> Recording<'a> {
    pub(crate) fn new(
        inner: &'a mut (dyn WriteCommitObserver + 'a),
        writes: &'a mut PeerWrites,
    ) -> Self {
        Self {
            inner,
            writes,
            attempt: None,
        }
    }
}

impl WriteCommitObserver for Recording<'_> {
    fn before(&mut self, db: &ObjectDatabase, write: WriteTarget<'_>) {
        self.attempt = Some(Written {
            oid: write.oid,
            property: write.property,
            array_index: write.array_index,
            value: None,
            priority: write.priority,
        });
        self.inner.before(db, write);
    }

    fn commit_policy(
        &mut self,
        db: &mut ObjectDatabase,
        write: WriteTarget<'_>,
        value: &PropertyValue,
    ) -> Option<Result<(), Error>> {
        if let Some(attempt) = self.attempt.as_mut() {
            attempt.value = Some(value.clone());
        }
        self.inner.commit_policy(db, write, value)
    }

    fn committed(&mut self, db: &mut ObjectDatabase) {
        self.inner.committed(db);
        self.writes.0.extend(self.attempt.take());
    }

    fn failed(&mut self, db: &mut ObjectDatabase, error: &Error) {
        self.attempt = None;
        self.inner.failed(db, error);
    }

    fn applied(&mut self, db: &ObjectDatabase, oid: ObjectIdentifier) {
        self.inner.applied(db, oid);
    }
}

impl<T: TransportPort + 'static> ServerBuilder<T> {
    /// Set the hook told of each property a peer's WriteProperty or
    /// WritePropertyMultiple wrote; see [`ServerConfig::on_peer_write`].
    pub fn on_peer_write<F>(mut self, handler: F) -> Self
    where
        F: Fn(&PeerWrite) + Send + Sync + 'static,
    {
        self.config.on_peer_write = Some(Arc::new(handler));
        self
    }
}
