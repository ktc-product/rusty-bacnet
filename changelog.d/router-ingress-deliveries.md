---
section: Added
---
- An endpoint ingress over a `RouterSendPort` takes what the router
  delivers to its application (`EndpointIngress::with_local_deliveries`);
  a request from a port other than the home port names that port's
  network and the station's MAC as its source.
