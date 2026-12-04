---
section: Added
---
- `RouterEndpointBuilder`: one endpoint session as a router's own
  application on several networks, each port forwarding or not; the home
  port's network is its local network. `EndpointSession::take_database`
  hands back a stopped session's database for the next.
