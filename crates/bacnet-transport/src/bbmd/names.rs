//! BDT rows that name their peer BBMD by host name (Clause 12.56.34).
//!
//! The core's table holds addresses only, so each name is looked up on the
//! host, with the resolver foreign mode uses
//! ([`BipTransport::set_bbmd_resolver`](crate::bip::BipTransport::set_bbmd_resolver)),
//! and the address it resolves to goes into the core's table. A name is
//! looked up when the BBMD starts and when a BDT is activated, and at no
//! other time; the names of one table are looked up one after another.
//!
//! - A name that doesn't resolve, or resolves only to addresses the row
//!   can't take, keeps the address it had, if any. One that never resolved
//!   has no row in the core's table, so nothing is forwarded to it, and
//!   Read-BDT reports it with an all-zero address.
//! - While the address in use is among the answers it stays, so round-robin
//!   answers don't move it; otherwise the row takes the first answer it can.
//! - A named row whose address conflicts with another row, as two rows for
//!   one address with different masks do, stays out of the core's table.
//! - The persisted-BDT file holds addresses only: after the lookups an
//!   activation started, each resolved name is saved as its address, and an
//!   unresolved one not at all.
//!
//! Lock order: the lookups' lock, then the BBMD's.

use std::collections::VecDeque;
use std::net::{IpAddr, Ipv4Addr, SocketAddrV4};
use std::sync::{Arc, Mutex, Weak};

use bacnet_bip_codec as codec;
use bacnet_bip_core::bbmd::validate_entry;
use bacnet_types::constructed::{BACnetBDTEntry, BACnetHostAddress, BACnetHostNPort};
use bacnet_types::error::{Error, Refusal};
use bacnet_types::sync::MutexExt;
use tracing::{debug, warn};

use super::persist::BdtFile;
use super::{BbmdState, BdtRow, lock};
use crate::bbmd_lookup::{
    BbmdLookupFailure, BbmdName, BbmdResolver, Ended, Failed, Lookups, NameTarget, choose,
    is_bbmd_host_name,
};
use crate::bip::ForeignBbmd;

/// Whether `mask` is contiguous and /8 or longer, as the core's row policy
/// asks of every row.
pub(super) fn mask_fits(mask: [u8; 4]) -> bool {
    let mask = u32::from_be_bytes(mask);
    let host = !mask;
    host & host.wrapping_add(1) == 0 && mask.count_ones() >= 8
}

/// Check the named rows of a configured BDT as a written one is checked: a
/// host name by the rule foreign mode's names follow, a nonzero port, a
/// mask [`mask_fits`] takes, and, `behind_nat`, an all-ones mask.
pub(crate) fn check_named_rows(rows: &[BdtRow], behind_nat: bool) -> Result<(), Error> {
    for row in rows {
        let ForeignBbmd::Name { host, port } = &row.bbmd else {
            continue;
        };
        if *port == 0
            || !is_bbmd_host_name(host)
            || !mask_fits(row.broadcast_mask)
            || (behind_nat && row.broadcast_mask != [0xFF; 4])
        {
            return Err(Error::InvalidConfig(Refusal::text(format!(
                "BDT row {host}:{port} mask {:?} can't be taken",
                row.broadcast_mask
            ))));
        }
    }
    Ok(())
}

/// A row's core entry, when the row names its BBMD by address.
fn address_entry(row: &BdtRow) -> Option<codec::BdtEntry> {
    match row.bbmd {
        ForeignBbmd::Address(address) => {
            Some(codec::BdtEntry::new(address, row.broadcast_mask.into()))
        }
        ForeignBbmd::Name { .. } => None,
    }
}

/// The address rows of `rows`, in order, as the core takes them.
pub(crate) fn address_rows(rows: &[BdtRow]) -> impl Iterator<Item = codec::BdtEntry> + '_ {
    rows.iter().filter_map(address_entry)
}

/// `rows` without repeats, in order.
pub(super) fn distinct(rows: Vec<BdtRow>) -> Vec<BdtRow> {
    let mut distinct: Vec<BdtRow> = Vec::with_capacity(rows.len());
    for row in rows {
        if !distinct.contains(&row) {
            distinct.push(row);
        }
    }
    distinct
}

/// A row's name as a lookup takes it, when the row names its BBMD by one.
pub(super) fn row_name(row: &BdtRow) -> Option<BbmdName> {
    match &row.bbmd {
        ForeignBbmd::Address(_) => None,
        ForeignBbmd::Name { host, port } => BbmdName::new(host, *port),
    }
}

impl BbmdState {
    /// The rows the core's table takes from `rows`: each address row, and
    /// each named row whose name resolved to an address it can take, in
    /// order. A named row that would clash with another row is left out.
    pub(super) fn core_rows(&self, rows: &[BdtRow]) -> Vec<codec::BdtEntry> {
        let addressed: Vec<codec::BdtEntry> = address_rows(rows).collect();
        let mut taken: Vec<codec::BdtEntry> = Vec::with_capacity(rows.len());
        for row in rows {
            if let Some(entry) = address_entry(row) {
                taken.push(entry);
                continue;
            }
            let Some(entry) = self.resolved_entry(row) else {
                continue;
            };
            let clashes = |other: &codec::BdtEntry| {
                other.address == entry.address && other.mask != entry.mask
            };
            if validate_entry(entry).is_ok()
                && !addressed.iter().any(clashes)
                && !taken.iter().any(clashes)
            {
                taken.push(entry);
            }
        }
        taken
    }

    /// The core row a named `row` stands for now, if its name resolved.
    fn resolved_entry(&self, row: &BdtRow) -> Option<codec::BdtEntry> {
        let name = row_name(row)?;
        self.resolved
            .iter()
            .find(|(resolved, _)| *resolved == name)
            .map(|(_, address)| codec::BdtEntry::new(*address, row.broadcast_mask.into()))
    }

    /// Put `rows` in as the BDT, with every name that resolved before and
    /// is still in the table at the address it had, and with the NAT
    /// setting `enabled` and `global`. On error nothing changes.
    pub(super) fn apply_rows(
        &mut self,
        enabled: bool,
        global: Option<SocketAddrV4>,
        rows: Vec<BdtRow>,
    ) -> Result<(), Error> {
        let rows = distinct(rows);
        let core = self.core_rows(&rows);
        self.apply_nat_and_bdt(enabled, global, &core)?;
        self.resolved
            .retain(|(name, _)| rows.iter().any(|row| row_name(row).as_ref() == Some(name)));
        self.rows = rows;
        Ok(())
    }

    /// Put `rows` in as the BDT at start, the NAT setting kept.
    pub(crate) fn set_rows(&mut self, rows: Vec<BdtRow>) -> Result<(), Error> {
        self.apply_rows(self.nat.enabled, self.nat.global, rows)
    }

    /// The distinct host names the BDT holds, in row order.
    pub(crate) fn names(&self) -> Vec<BbmdName> {
        let mut names: Vec<BbmdName> = Vec::new();
        for name in self.rows.iter().filter_map(row_name) {
            if !names.contains(&name) {
                names.push(name);
            }
        }
        names
    }

    /// `name` resolved to `answers`: the address its rows forward to from
    /// now on. Whether the core's table changed, or why none of the answers
    /// will do; then the name keeps the address it had.
    pub(crate) fn resolved_to(
        &mut self,
        name: &BbmdName,
        answers: &[Ipv4Addr],
    ) -> Result<bool, BbmdLookupFailure> {
        let masks: Vec<[u8; 4]> = self
            .rows
            .iter()
            .filter(|row| row_name(row).as_ref() == Some(name))
            .map(|row| row.broadcast_mask)
            .collect();
        if masks.is_empty() {
            return Ok(false);
        }
        let current = self
            .resolved
            .iter()
            .find(|(resolved, _)| resolved == name)
            .map(|(_, address)| *address.ip());
        let usable = |ip: Ipv4Addr| {
            masks.iter().all(|mask| {
                validate_entry(codec::BdtEntry::new(
                    SocketAddrV4::new(ip, name.port()),
                    (*mask).into(),
                ))
                .is_ok()
            })
        };
        let Some(ip) = choose(answers, current, usable, IpAddr::V4)? else {
            return Ok(false);
        };
        let before = self.tables.bdt.configured_rows().to_vec();
        let kept = self.resolved.clone();
        self.resolved.retain(|(resolved, _)| resolved != name);
        self.resolved
            .push((name.clone(), SocketAddrV4::new(ip, name.port())));
        let core = self.core_rows(&self.rows);
        if self
            .apply_nat_and_bdt(self.nat.enabled, self.nat.global, &core)
            .is_err()
        {
            self.resolved = kept;
            return Err(BbmdLookupFailure::Unusable(IpAddr::V4(ip)));
        }
        Ok(self.tables.bdt.configured_rows() != before.as_slice())
    }

    /// The own row the core appended, when it did.
    fn appended_own_row(&self) -> Option<codec::BdtEntry> {
        let all = self.tables.bdt.rows();
        (all.len() > self.tables.bdt.configured_rows().len())
            .then(|| all.last().copied())
            .flatten()
    }

    /// The BDT as BBMD_Broadcast_Distribution_Table entries: each row as
    /// written, a host name as its name, and the own row the core appended.
    pub fn bdt_entries(&self) -> Vec<BACnetBDTEntry> {
        let written = self.rows.iter().map(|row| BACnetBDTEntry {
            bbmd_address: match &row.bbmd {
                ForeignBbmd::Address(address) => {
                    BACnetHostNPort::from_socket_addr(std::net::SocketAddr::V4(*address))
                }
                ForeignBbmd::Name { host, port } => BACnetHostNPort {
                    host: BACnetHostAddress::Name(host.clone()),
                    port: *port,
                },
            },
            broadcast_mask: Some(row.broadcast_mask),
        });
        let own = self.appended_own_row().map(|row| BACnetBDTEntry {
            bbmd_address: BACnetHostNPort::from_socket_addr(std::net::SocketAddr::V4(row.address)),
            broadcast_mask: Some(row.mask.octets()),
        });
        written.chain(own).collect()
    }

    /// The BDT as a Read-BDT-Ack carries it: each row as written, a named
    /// one at the address it forwards to, or an all-zero address while it
    /// forwards to none, and the own row the core appended.
    pub(super) fn wire_rows(&self) -> Vec<codec::BdtEntry> {
        let in_use = self.tables.bdt.configured_rows();
        let written = self.rows.iter().map(|row| match row.bbmd {
            ForeignBbmd::Address(address) => {
                codec::BdtEntry::new(address, row.broadcast_mask.into())
            }
            ForeignBbmd::Name { .. } => self
                .resolved_entry(row)
                .filter(|entry| in_use.contains(entry))
                .unwrap_or(codec::BdtEntry::new(
                    SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, 0),
                    row.broadcast_mask.into(),
                )),
        });
        written.chain(self.appended_own_row()).collect()
    }
}

/// Which lookups are left in a round, under the lookups' lock.
struct Round {
    lookups: Lookups,
    /// Names still to look up, after the one [`Lookups`] holds.
    waiting: VecDeque<BbmdName>,
    /// The round follows an activation, so a changed table is saved.
    save: bool,
    /// Lookups whose result, an address or a failure, has been handled.
    #[cfg(test)]
    applied: u64,
}

/// The lookups of a running BBMD's host names: one round at start and one
/// after each activation, a round started while one runs taking its place.
pub(crate) struct BdtNames {
    state: Weak<Mutex<BbmdState>>,
    file: Option<Arc<BdtFile>>,
    round: Mutex<Round>,
    me: Weak<BdtNames>,
}

impl BdtNames {
    pub(crate) fn new(
        state: &Arc<Mutex<BbmdState>>,
        file: Option<Arc<BdtFile>>,
        resolver: Arc<dyn BbmdResolver>,
    ) -> Arc<Self> {
        Arc::new_cyclic(|me| Self {
            state: Arc::downgrade(state),
            file,
            round: Mutex::new(Round {
                lookups: Lookups::new(resolver, None),
                waiting: VecDeque::new(),
                save: false,
                #[cfg(test)]
                applied: 0,
            }),
            me: me.clone(),
        })
    }

    /// Lookups whose result, an address or a failure, has been handled.
    #[cfg(test)]
    pub(crate) fn applied(&self) -> u64 {
        self.round.locked().applied
    }

    fn target(&self) -> Weak<dyn NameTarget> {
        self.me.clone()
    }

    /// Look names up with `resolver` from now on.
    pub(crate) fn set_resolver(&self, resolver: Arc<dyn BbmdResolver>) {
        self.round.locked().lookups.set_resolver(resolver);
    }

    /// Look every host name in the BDT up, one after another: at start, and
    /// after an activation (`activated`), when a changed table is saved. A
    /// round that replaces an activation's unfinished one saves too. The
    /// caller holds no BBMD lock.
    pub(crate) fn look_up_all(&self, activated: bool) {
        let Some(state) = self.state.upgrade() else {
            return;
        };
        let lookup = {
            let mut round = self.round.locked();
            round.waiting = lock(&state).names().into();
            round.save |= activated;
            let first = round.waiting.pop_front();
            if first.is_none() {
                round.save = false;
            }
            round.lookups.renamed(first, &self.target())
        };
        if let Some(lookup) = lookup {
            lookup.start();
        }
    }
}

impl NameTarget for BdtNames {
    fn looked_up(&self, generation: u64, answer: Result<Vec<IpAddr>, Failed>) {
        let abandoned =
            matches!(&answer, Err(failed) if failed.failure == BbmdLookupFailure::Abandoned);
        let mut save = None;
        let next = {
            let mut round = self.round.locked();
            match round
                .lookups
                .ended(generation, abandoned, true, &self.target())
            {
                Ended::Stale(next) => next,
                Ended::Current(name) => {
                    if let Some(state) = self.state.upgrade() {
                        let mut state = lock(&state);
                        let resolved =
                            answer.map_err(|failed| failed.failure).and_then(|answers| {
                                let answers: Vec<Ipv4Addr> = answers
                                    .into_iter()
                                    .filter_map(|ip| match ip {
                                        IpAddr::V4(ip) => Some(ip),
                                        IpAddr::V6(_) => None,
                                    })
                                    .collect();
                                state.resolved_to(&name, &answers)
                            });
                        match resolved {
                            Ok(true) => {
                                debug!(host = %name.host(), "A BDT host name resolved");
                                if let Some(file) = self.file.as_ref().filter(|_| round.save) {
                                    save = Some((
                                        Arc::clone(file),
                                        file.next_generation(),
                                        state.configured_bdt(),
                                        state.nat_to_persist(false),
                                    ));
                                }
                            }
                            Ok(false) => {}
                            Err(failure) => {
                                warn!(host = %name.host(), ?failure, "A BDT host name doesn't resolve to an address the row can take; it stays as it was");
                            }
                        }
                    }
                    #[cfg(test)]
                    {
                        round.applied += 1;
                    }
                    let following = round.waiting.pop_front();
                    if following.is_none() {
                        round.save = false;
                    }
                    round.lookups.renamed(following, &self.target())
                }
            }
        };
        if let Some((file, generation, rows, nat)) = save {
            file.save_later(generation, rows, nat);
        }
        if let Some(next) = next {
            next.start();
        }
    }
}
