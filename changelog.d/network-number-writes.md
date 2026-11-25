---
section: Added
---
- A Network Port can take client writes of Network_Number, held until
  ReinitializeDevice ACTIVATE_CHANGES or WARMSTART and refused when two ports
  would share a number (`NetworkPortObject::allow_network_number_writes`,
  `ObjectDatabase::network_numbers_in_effect`).
