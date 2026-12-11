---
section: Added
---
- BBMD: BDT rows may name their peer BBMD by host name, written to the
  Network Port's Broadcast Distribution Table or configured with
  `BipTransport::enable_bbmd_rows` (`BbmdOptions::bdt` now takes
  `BdtRow`). Names are looked up at start and after each activation, with
  the resolver `set_bbmd_resolver` sets. A name that doesn't resolve keeps
  the address it had; one that never resolved forwards nowhere and reads
  as an all-zero row in Read-BDT. The persisted-BDT file saves resolved
  names as their addresses.
