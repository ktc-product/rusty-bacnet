//! Where the session task takes received APDUs from: the network layer, or,
//! when a [`RouterSendPort`](crate::endpoint_router::RouterSendPort) is the
//! layer's transport, the router's deliveries to its own application.

use std::task::{Context, Poll};

use bacnet_encoding::npdu::NpduAddress;
use bacnet_network::layer::{ApduReceiver, ReceivedApdu};
use bacnet_network::network_number::LocalNetworkNumber;
use bacnet_types::network_number::NetworkNumber;
use tokio::sync::mpsc;

use crate::endpoint_router::RouterDeliveries;

/// The session task's receive source.
pub(super) enum ApduSource {
    /// The layer decodes what its transport receives.
    Layer(ApduReceiver),
    /// The router delivers; the layer's own receiver is kept, never fed.
    Router {
        apdus: mpsc::Receiver<ReceivedApdu>,
        deliveries: RouterDeliveries,
        _layer: ApduReceiver,
    },
}

impl ApduSource {
    /// The router's deliveries when there are any, else the layer's
    /// receiver. `None` when the deliveries hold no receiver: the port
    /// didn't fill them at start, or someone took them. With deliveries,
    /// the home port's network becomes the layer's local `number`: the node
    /// sends no What-Is-Network-Number over a router.
    pub(super) fn new(
        layer: ApduReceiver,
        deliveries: Option<&RouterDeliveries>,
        number: &LocalNetworkNumber,
    ) -> Option<Self> {
        let Some(deliveries) = deliveries else {
            return Some(Self::Layer(layer));
        };
        if let Some(home) = NetworkNumber::configured(deliveries.home_network()) {
            number.publish(home);
        }
        Some(Self::Router {
            apdus: deliveries.take()?,
            deliveries: deliveries.clone(),
            _layer: layer,
        })
    }

    /// Poll for the next APDU. Cancel safe: an APDU taken is returned in
    /// the same poll.
    pub(super) fn poll_recv(&mut self, cx: &mut Context<'_>) -> Poll<Option<ReceivedApdu>> {
        match self {
            Self::Layer(receiver) => receiver.poll_recv(cx),
            Self::Router {
                apdus, deliveries, ..
            } => apdus
                .poll_recv(cx)
                .map(|received| received.map(|received| set_source_network(received, deliveries))),
        }
    }
}

/// A delivery from a port other than the home port, with no SNET, gets
/// that port's network as SNET and the source MAC as SADR, so the same
/// station on two ports is two peers. One with an SNET came through a
/// router on that port, which `deliveries` notes, so that answers to it go
/// back out there.
fn set_source_network(mut received: ReceivedApdu, deliveries: &RouterDeliveries) -> ReceivedApdu {
    let Some(arrival) = received.ingress_network else {
        return received;
    };
    if arrival == deliveries.home_network() {
        return received;
    }
    match &received.source_network {
        Some(source) => deliveries.heard_behind(source.network, arrival, &received.source_mac),
        None => {
            received.source_network = Some(NpduAddress {
                network: arrival,
                mac_address: received.source_mac.clone(),
            });
        }
    }
    received
}

#[cfg(test)]
#[path = "endpoint_source_tests.rs"]
mod tests;
