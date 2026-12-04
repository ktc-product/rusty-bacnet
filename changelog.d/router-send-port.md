---
section: Added
---
- `RouterSendPort` in `bacnet-endpoint-core`: a transport whose sends a
  `BACnetRouter` originates, from the router's address on each of its
  networks, so a network layer can stand on a router; `PortId` and
  `OriginateFailure::into_send_error` are now public in `bacnet-network`.
