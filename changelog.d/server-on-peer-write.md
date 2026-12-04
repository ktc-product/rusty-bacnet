---
section: Added
---
- `ServerBuilder::on_peer_write` (`ServerConfig::on_peer_write`): told of
  each property a peer's WriteProperty or WritePropertyMultiple wrote,
  with its source, once the database guard is released. Failed writes and
  local writes are not reported.
