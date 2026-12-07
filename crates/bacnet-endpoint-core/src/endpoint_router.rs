//! A [`BACnetRouter`] as the transport under an endpoint's network layer:
//! the layer's sends go out as the router's own requests, and what the
//! router delivers to its application waits in a [`RouterDeliveries`] for
//! the endpoint's ingress.

use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

use bacnet_network::layer::ReceivedApdu;
use bacnet_network::router::{
    BACnetRouter, OriginateFailure, Path, PortId, Request, RouterOptions, RouterPort, StartedRouter,
};
use bacnet_npdu::{Address, GLOBAL_NETWORK, Npdu, NpduLimits};
use bacnet_transport::port::{
    GroupDestinations, ReceivedNpdu, TransportPort, stopped, stopped_for_good,
};
use bacnet_types::MacAddr;
use bacnet_types::data_link::DataLink;
use bacnet_types::error::{Error, Lifecycle};
use bacnet_types::sync::MutexExt;
use tokio::sync::mpsc;

/// What a [`RouterSendPort`]'s router delivers to its own application, for
/// the endpoint's ingress to take once the port has started. Clones share
/// one slot.
#[derive(Clone, Debug)]
pub struct RouterDeliveries {
    home: u16,
    apdus: Arc<Mutex<Option<mpsc::Receiver<ReceivedApdu>>>>,
    /// Per remote network a delivery came from through a router on another
    /// port than home: that port's network and the router's MAC.
    behind: Arc<Mutex<HashMap<u16, (u16, MacAddr)>>>,
}

impl RouterDeliveries {
    /// An empty slot for a router whose first port is on `home`.
    pub(crate) fn new(home: u16) -> Self {
        Self {
            home,
            apdus: Arc::default(),
            behind: Arc::default(),
        }
    }

    /// The first port's network: the endpoint's own link.
    pub fn home_network(&self) -> u16 {
        self.home
    }

    /// Note that `network` was heard through the router at `router` on the
    /// port to `arrival`.
    pub(crate) fn heard_behind(&self, network: u16, arrival: u16, router: &[u8]) {
        self.behind
            .locked()
            .insert(network, (arrival, MacAddr::from_slice(router)));
    }

    /// The network of the port `network` was last heard on through the
    /// router at `router`.
    pub(crate) fn arrival_behind(&self, network: u16, router: &[u8]) -> Option<u16> {
        match self.behind.locked().get(&network) {
            Some((arrival, heard)) if heard.as_slice() == router => Some(*arrival),
            _ => None,
        }
    }

    /// The router's local APDU receiver: `None` before the port starts,
    /// and once taken.
    pub fn take(&self) -> Option<mpsc::Receiver<ReceivedApdu>> {
        self.apdus.locked().take()
    }
}

/// A router's ports and options, until the port starts it.
struct RouterSetup<T: TransportPort> {
    ports: Vec<RouterPort<T>>,
    options: RouterOptions,
}

/// A [`TransportPort`] whose sends a [`BACnetRouter`] originates, for a
/// network layer whose node is the router's own application on every one
/// of its networks. The first port is the home link.
///
/// What the layer hands it, by the NPDU's destination:
///
/// - no DNET, to a MAC: to that MAC on the home port's network;
/// - a DNET and DADR, to a MAC: to a network the router is on, by its
///   table, which delivers to the DADR there; to any other, through the
///   router at that MAC ([`Path::Via`]), with no table lookup: on the port
///   a delivery from that network last came through that router, else on
///   the home port. With an empty MAC, by the table;
/// - a broadcast with no DNET: a local broadcast on every port;
/// - a broadcast with a DNET, a DADR or none: by the table.
///
/// It refuses a global broadcast (DNET 0xFFFF) and network messages. `Ok`
/// means queued on the egress port, not sent. A refusal is an
/// [`Error::Transport`] that [`OriginateFailure::from_error`] reads back.
///
/// The port's own receiver is never fed: what the router delivers goes to
/// [`Self::deliveries`]. It starts once; after a stop, or a failed start,
/// every send and start fails with an [`Error::State`] of
/// [`Lifecycle::Closed`].
pub struct RouterSendPort<T: TransportPort> {
    setup: Option<RouterSetup<T>>,
    /// Behind an async lock only for [`BACnetRouter::stop`], which takes
    /// `&mut`; nothing else holds it across an await.
    router: tokio::sync::Mutex<Option<BACnetRouter>>,
    deliveries: RouterDeliveries,
    networks: Vec<u16>,
    data_links: Vec<DataLink>,
    /// The home port's MAC: its transport's before start, the router's
    /// after.
    local_mac: MacAddr,
    receive_capacity: u16,
    egress_limit: u16,
    max_npdu: NpduLimits,
    groups: GroupDestinations,
    local_broadcasts: GroupDestinations,
    /// Keeps the never-fed receiver open until stop.
    idle: Mutex<Option<mpsc::Sender<ReceivedNpdu>>>,
    /// Set by a stop or an abort.
    stopped: AtomicBool,
}

impl<T: TransportPort + 'static> RouterSendPort<T> {
    /// A port for a router on `ports`, set up as `options` asks, started
    /// when the port starts. The first port is the home link. Each limit
    /// the port reports is the smallest of its ports', read now, before
    /// start; its group rule is the home port's.
    ///
    /// # Errors
    ///
    /// [`Error::InvalidArgument`] for no ports. The router's own checks
    /// run at start.
    pub fn new(ports: Vec<RouterPort<T>>, options: RouterOptions) -> Result<Self, Error> {
        let Some(home) = ports.first() else {
            return Err(Error::invalid_argument("a router send port needs a port"));
        };
        let transports = || ports.iter().map(|port| &port.transport);
        let smallest = |limit: fn(&T) -> u16| transports().map(limit).min().unwrap_or(0);
        let limits = transports().map(TransportPort::max_npdu);
        let max_npdu = limits
            .reduce(|smallest, port| NpduLimits {
                unicast: smallest.unicast.min(port.unicast),
                broadcast: smallest.broadcast.min(port.broadcast),
            })
            .unwrap_or_default();
        Ok(Self {
            deliveries: RouterDeliveries::new(home.network_number),
            networks: ports.iter().map(|port| port.network_number).collect(),
            data_links: transports().filter_map(TransportPort::data_link).collect(),
            local_mac: MacAddr::from_slice(home.transport.local_mac()),
            receive_capacity: smallest(TransportPort::local_receive_apdu_capacity),
            egress_limit: smallest(TransportPort::egress_apdu_limit),
            max_npdu,
            groups: home.transport.group_destinations(),
            local_broadcasts: home.transport.local_broadcast_destinations(),
            router: tokio::sync::Mutex::new(None),
            idle: Mutex::new(None),
            stopped: AtomicBool::new(false),
            setup: Some(RouterSetup { ports, options }),
        })
    }
}

impl<T: TransportPort> RouterSendPort<T> {
    /// Where the router's deliveries to its application wait once the port
    /// has started.
    pub fn deliveries(&self) -> RouterDeliveries {
        self.deliveries.clone()
    }

    /// Originate the NPDU the layer wrote: to `mac` for a unicast, or a
    /// broadcast for `None`.
    async fn send(&self, npdu: &[u8], mac: Option<&[u8]>) -> Result<(), Error> {
        let npdu = Npdu::decode(npdu)
            .map_err(|_| Error::invalid_argument("router send port: the NPDU doesn't decode"))?;
        if npdu.message_type.is_some() {
            return Err(Error::unsupported(
                "a router send port carries APDUs only; network messages are the router's own",
            ));
        }
        if npdu
            .destination
            .is_some_and(|destination| destination.network == GLOBAL_NETWORK)
        {
            return Err(Error::unsupported(
                "a router send port sends no global broadcast",
            ));
        }
        let router = self.router.lock().await;
        let Some(router) = router.as_ref() else {
            return Err(if self.setup.is_some() {
                stopped()
            } else {
                stopped_for_good()
            });
        };
        let send = |destination, path| originate(router, &npdu, destination, path);
        let home = self.deliveries.home;
        match (npdu.destination, mac) {
            (None, Some(mac)) => send(Address { network: home, mac }, Path::Table),
            (Some(destination), Some(next_hop)) => {
                let path = if next_hop.is_empty() || self.networks.contains(&destination.network) {
                    Path::Table
                } else {
                    Path::Via {
                        port: self.port_behind(destination.network, next_hop),
                        router: next_hop,
                    }
                };
                send(destination, path)
            }
            (Some(destination), None) => send(destination, Path::Table),
            (None, None) => self
                .networks
                .iter()
                .map(|&network| send(Address { network, mac: &[] }, Path::Table))
                .fold(Ok(()), Result::and),
        }
        .map_err(OriginateFailure::into_send_error)
    }

    /// The port to reach `network` through the router at `router` on.
    fn port_behind(&self, network: u16, router: &[u8]) -> PortId {
        let index = self
            .deliveries
            .arrival_behind(network, router)
            .and_then(|arrival| self.networks.iter().position(|&port| port == arrival))
            .unwrap_or(0);
        PortId(index as u8)
    }
}

/// `npdu`'s APDU, originated by `router` to `destination` by `path`.
fn originate(
    router: &BACnetRouter,
    npdu: &Npdu<'_>,
    destination: Address<'_>,
    path: Path<'_>,
) -> Result<(), OriginateFailure> {
    let mut request = Request::new(destination, npdu.payload);
    request.expecting_reply = npdu.expecting_reply;
    request.priority = npdu.priority;
    request.path = path;
    router.originate(&request)
}

impl<T: TransportPort + 'static> TransportPort for RouterSendPort<T> {
    /// Start the router. The receiver returned is never fed; the router's
    /// deliveries go to [`Self::deliveries`].
    async fn start(&mut self) -> Result<mpsc::Receiver<ReceivedNpdu>, Error> {
        let Some(RouterSetup { ports, options }) = self.setup.take() else {
            return Err(
                if !self.stopped.load(Ordering::Acquire) && self.router.get_mut().is_some() {
                    Error::state(
                        Lifecycle::AlreadyStarted,
                        "router send port already started",
                    )
                } else {
                    stopped_for_good()
                },
            );
        };
        let StartedRouter { router, apdus, .. } = BACnetRouter::start(ports, options).await?;
        if let Some(home) = router.ports().first() {
            self.local_mac = MacAddr::from_slice(home.local_mac());
        }
        *self.deliveries.apdus.locked() = Some(apdus);
        *self.router.get_mut() = Some(router);
        let (idle, receiver) = mpsc::channel(1);
        *self.idle.get_mut_locked() = Some(idle);
        Ok(receiver)
    }

    /// Stop the router. A stop while another runs waits for it, and a
    /// repeated stop returns the first one's result. A router port that
    /// failed to stop is an [`Error::Transport`] carrying the router's
    /// [`RouterStopError`](bacnet_network::router::RouterStopError).
    async fn stop(&self) -> Result<(), Error> {
        self.stopped.store(true, Ordering::Release);
        let mut router = self.router.lock().await;
        let result = match router.as_mut() {
            Some(router) => router
                .stop()
                .await
                .map_err(|error| Error::Transport(std::io::Error::other(error))),
            None => Ok(()),
        };
        self.idle.locked().take();
        result
    }

    /// Drop the router, which starts its cleanup in the background, unless
    /// a send or a stop holds it this moment. A stop after this has no
    /// router left to wait for.
    fn abort(&self) {
        self.stopped.store(true, Ordering::Release);
        if let Ok(mut router) = self.router.try_lock() {
            router.take();
        }
        self.idle.locked().take();
    }

    async fn send_unicast(&self, npdu: &[u8], mac: &[u8]) -> Result<(), Error> {
        self.send(npdu, Some(mac)).await
    }

    async fn send_broadcast(&self, npdu: &[u8]) -> Result<(), Error> {
        self.send(npdu, None).await
    }

    /// Every port's network, in port order.
    fn attached_networks(&self) -> &[u16] {
        &self.networks
    }

    /// Every port's data link, in port order, leaving out a port whose
    /// transport names none.
    fn attached_data_links(&self) -> &[DataLink] {
        &self.data_links
    }

    fn local_mac(&self) -> &[u8] {
        &self.local_mac
    }

    fn local_receive_apdu_capacity(&self) -> u16 {
        self.receive_capacity
    }

    fn egress_apdu_limit(&self) -> u16 {
        self.egress_limit
    }

    fn max_npdu(&self) -> NpduLimits {
        self.max_npdu
    }

    fn is_group_destination(&self, mac: &[u8]) -> bool {
        self.groups.contains(mac)
    }

    fn group_destinations(&self) -> GroupDestinations {
        self.groups.clone()
    }

    fn local_broadcast_destinations(&self) -> GroupDestinations {
        self.local_broadcasts.clone()
    }
}

#[cfg(test)]
#[path = "endpoint_router_tests.rs"]
mod tests;
