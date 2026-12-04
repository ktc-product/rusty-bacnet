//! Endpoint builder for a Device that routes: one session on several
//! networks at once, as the own application of a [`BACnetRouter`] on them.
//!
//! The first [`port`](RouterEndpointBuilder::port) is the endpoint's own
//! link: a send with no DNET leaves by it, and its network is the
//! endpoint's local network. Each port either forwards, so the router
//! relays between it and the other forwarding ports, or doesn't, so it
//! carries only the endpoint's own traffic
//! ([`RouterOptions::not_forwarding`]). The Device answers on every port.
//!
//! To rebuild the session on a new set of ports over the same objects,
//! stop it and take its database back with
//! [`EndpointSession::take_database`].
//!
//! ```no_run
//! use bacnet_endpoint::router::RouterEndpointBuilder;
//! use bacnet_endpoint::session::SessionRole;
//! use bacnet_transport::loopback::LoopbackTransport;
//!
//! # #[tokio::main]
//! # async fn main() -> Result<(), bacnet_types::error::Error> {
//! let (bip, _bip_peer) = LoopbackTransport::pair(vec![0x01], vec![0x02]);
//! let (trunk, _trunk_peer) = LoopbackTransport::pair(vec![0x01], vec![0x03]);
//! let mut session = RouterEndpointBuilder::new()
//!     .port(1, bip, true)
//!     .port(2, trunk, false)
//!     .role(SessionRole::Both)
//!     .build_session()?;
//! session.start().await?;
//! session.stop().await?;
//! # Ok(())
//! # }
//! ```
//!
//! [`BACnetRouter`]: bacnet_network::router::BACnetRouter

pub use bacnet_endpoint_core::endpoint_router::RouterSendPort;
use bacnet_network::router::{RouterOptions, RouterPort};
use bacnet_objects::database::ObjectDatabase;
use bacnet_server::server::{__endpoint_start_refused as start_refused, StartError};
use bacnet_transport::port::TransportPort;
use bacnet_types::error::Error;

use crate::session::{EndpointSession, SessionConfig, SessionRole};

/// Builder for an endpoint whose network layer is a router on several
/// ports.
pub struct RouterEndpointBuilder<T: TransportPort + 'static> {
    ports: Vec<RouterPort<T>>,
    options: RouterOptions,
    role: SessionRole,
    session: SessionConfig,
    database: Option<ObjectDatabase>,
    device_storage_path: Option<std::path::PathBuf>,
    identity: Option<crate::identity::DeviceIdentity>,
}

impl<T: TransportPort + 'static> Default for RouterEndpointBuilder<T> {
    fn default() -> Self {
        Self::new()
    }
}

impl<T: TransportPort + 'static> RouterEndpointBuilder<T> {
    /// A builder with no ports yet.
    pub fn new() -> Self {
        Self {
            ports: Vec::new(),
            options: RouterOptions::new(),
            role: SessionRole::Both,
            session: SessionConfig::default(),
            database: None,
            device_storage_path: None,
            identity: None,
        }
    }

    /// Adds a port on `network` over `transport`. The first is the
    /// endpoint's own link. With `forwarding` off the port carries only the
    /// endpoint's own traffic ([`RouterOptions::not_forwarding`]).
    pub fn port(mut self, network: u16, transport: T, forwarding: bool) -> Self {
        self.ports.push(RouterPort::new(transport, network));
        if !forwarding {
            self.options = self.options.not_forwarding(network);
        }
        self
    }

    /// Selects the composed roles (default [`Both`](SessionRole::Both)).
    pub fn role(mut self, role: SessionRole) -> Self {
        self.role = role;
        self
    }

    /// Sets the bounded queue capacity for every ingress/egress queue.
    /// Must be greater than zero, or [`build_session`](Self::build_session)
    /// fails.
    pub fn queue_capacity(mut self, capacity: usize) -> Self {
        self.session.queue_capacity = capacity;
        self
    }

    /// Sets the node's APDU timeout and retries, as
    /// [`BipEndpointBuilder::client_timers`](crate::bip::BipEndpointBuilder::client_timers)
    /// does.
    pub fn client_timers(mut self, timeout_ms: u64, retries: u8) -> Self {
        self.session.apdu_timeout_ms = timeout_ms;
        self.session.apdu_retries = retries;
        self
    }

    /// Least time between the client role's confirmed requests to one
    /// destination (default 0: no pacing); see
    /// [`SessionConfig::min_request_interval_ms`].
    pub fn min_request_interval_ms(mut self, ms: u64) -> Self {
        self.session.min_request_interval_ms = ms;
        self
    }

    /// Attaches the object database, which a server role's server serves:
    /// a new one, or the one a stopped session handed back
    /// ([`EndpointSession::take_database`]).
    pub fn database(mut self, db: ObjectDatabase) -> Self {
        self.database = Some(db);
        self
    }

    /// Keeps what peers write to the Device the session builds in the file
    /// at `path`; see [`EndpointSession::with_device_storage_path`].
    pub fn device_storage_path(mut self, path: impl Into<std::path::PathBuf>) -> Self {
        let path = path.into();
        self.device_storage_path = Some(std::path::absolute(&path).unwrap_or(path));
        self
    }

    /// Composes the single Device identity, as
    /// [`EndpointSession::device`] does. Its Network Ports, if it lists
    /// any, must be one per router port, on that port's network.
    pub fn device(mut self, identity: crate::identity::DeviceIdentity) -> Self {
        self.identity = Some(identity);
        self
    }

    /// Builds an unstarted session (caller drives `start()`/`stop()` once).
    /// Server options go on the session it returns, through
    /// [`EndpointSession::with_server`].
    ///
    /// Refuses no ports, an identity whose Network Ports aren't one per
    /// router port on its network, and session settings
    /// [`EndpointSession::new`] refuses; the [`StartError`] hands back the
    /// [`database`](Self::database). Starting fails as
    /// [`BACnetRouter::start`](bacnet_network::router::BACnetRouter::start)
    /// does, for a reserved or repeated network number among the ports.
    pub fn build_session(mut self) -> Result<EndpointSession<RouterSendPort<T>>, StartError> {
        let database = self.database.take();
        let checked = match &self.identity {
            Some(identity) => check_network_ports(identity, &self.ports),
            None => Ok(()),
        };
        let built = checked
            .and_then(|()| RouterSendPort::new(self.ports, self.options))
            .and_then(|port| {
                let deliveries = port.deliveries();
                EndpointSession::new(port, self.role, self.session)
                    .map(|session| session.with_router_deliveries(deliveries))
            });
        let mut endpoint = match built {
            Ok(endpoint) => endpoint,
            Err(error) => return Err(start_refused(error, database)),
        };
        if let Some(db) = database {
            endpoint = endpoint.with_database(db);
        }
        if let Some(path) = self.device_storage_path {
            endpoint = endpoint.with_device_storage_path(path);
        }
        if let Some(identity) = self.identity {
            endpoint = endpoint.device(identity);
        }
        Ok(endpoint)
    }
}

/// An identity that lists Network Ports lists one per router port, on that
/// port's network.
fn check_network_ports<T: TransportPort>(
    identity: &crate::identity::DeviceIdentity,
    ports: &[RouterPort<T>],
) -> Result<(), Error> {
    let entries = identity.network_ports();
    if entries.is_empty() {
        return Ok(());
    }
    let one_each = entries.len() == ports.len()
        && ports.iter().all(|port| {
            entries
                .iter()
                .filter(|entry| entry.network_number == u32::from(port.network_number))
                .count()
                == 1
        });
    if one_each {
        Ok(())
    } else {
        Err(Error::invalid_config(
            "a router endpoint's identity lists one Network Port per router port, on its network",
        ))
    }
}
