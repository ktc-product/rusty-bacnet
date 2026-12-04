//! A session over a router's send port, and a stopped session's database
//! handed back for the next session.
use super::*;
use bacnet_endpoint_core::endpoint_router::RouterDeliveries;

impl<T: TransportPort + 'static> EndpointSession<T> {
    /// Have the ingress take what the router delivers to its own
    /// application, rather than what the layer's transport receives.
    pub(crate) fn with_router_deliveries(mut self, deliveries: RouterDeliveries) -> Self {
        self.ingress = self
            .ingress
            .take()
            .map(|ingress| ingress.with_local_deliveries(deliveries));
        self
    }

    /// The database of a stopped session, to start another session over,
    /// such as one built for a new set of ports. It comes back as a refused
    /// start hands it back ([`start`](Self::start)): with what the start
    /// set undone.
    ///
    /// `None` before the session has stopped, after the database was taken,
    /// and while anything else still holds a handle from
    /// [`database`](Self::database): drop those first. The session waits a
    /// few runtime turns for its own work to let go of it.
    pub async fn take_database(&mut self) -> Option<ObjectDatabase> {
        if self.lifecycle.load(Ordering::Acquire) != Lifecycle::Stopped as u8 {
            return None;
        }
        self.hand_back_database().await
    }
}
