//! BDT rows that name their peer BBMD by host name: written through the
//! Network Port and activated (135.1 12.3.11.4), or configured at start.

use super::bdt_activation_persist_tests::{TempDir, bdt_changes, row, tables};
use super::own_broadcast_tests::{
    NPDU, assert_no_bvll, assert_own_forwarded, port_of, recv_bvll, udp,
};
use super::*;
use crate::bbmd::BdtRow;
use crate::bbmd_lookup::table::{Answer, Names};
use bacnet_types::constructed::{BACnetBDTEntry, BACnetHostAddress, BACnetHostNPort};

const LOCALHOST: [u8; 4] = [127, 0, 0, 1];

fn named(host: &str, port: u16) -> BACnetBDTEntry {
    BACnetBDTEntry {
        bbmd_address: BACnetHostNPort {
            host: BACnetHostAddress::Name(host.into()),
            port,
        },
        broadcast_mask: Some([0xFF; 4]),
    }
}

/// `peer.example` resolves to loopback; every other name fails as not found.
fn names() -> Arc<Names> {
    let names = Arc::new(Names::default());
    names.answer("peer.example", Answer::addresses([Ipv4Addr::LOCALHOST]));
    names
}

/// A BBMD on loopback that looks names up in `names`, started with `bdt`.
async fn bbmd(names: &Arc<Names>, bdt: Vec<BdtRow>) -> (BipTransport, ([u8; 4], u16)) {
    let mut bbmd = BipTransport::new(Ipv4Addr::LOCALHOST, 0, Ipv4Addr::LOCALHOST);
    bbmd.set_bbmd_resolver(names.clone());
    bbmd.enable_bbmd_rows(bdt);
    let _rx = bbmd.start().await.unwrap();
    let own = decode_bip_mac(bbmd.local_mac()).unwrap();
    (bbmd, own)
}

/// Wait until the BBMD has handled the results of `count` lookups since it
/// started.
async fn handled(bbmd: &BipTransport, count: u64) {
    let names = Arc::clone(bbmd.bdt_names.as_ref().unwrap());
    tokio::time::timeout(Duration::from_secs(2), async {
        while names.applied() < count {
            tokio::time::sleep(Duration::from_millis(1)).await;
        }
    })
    .await
    .expect("the lookups' results were handled");
}

/// Wait until the BBMD forwards to `address`: its name resolved.
async fn forwards_to(bbmd: &BipTransport, address: ([u8; 4], u16)) {
    let state = Arc::clone(bbmd.bbmd_state().unwrap());
    tokio::time::timeout(Duration::from_secs(2), async {
        while !bbmd::lock(&state)
            .bdt()
            .iter()
            .any(|row| (row.ip, row.port) == address)
        {
            tokio::time::sleep(Duration::from_millis(1)).await;
        }
    })
    .await
    .expect("the name resolved");
}

/// 12.3.11.4: the IUT, an address, a name that resolves and one that
/// doesn't. The property reads the four back as written; once activated
/// the BBMD forwards to the address and to the resolved name, and Read-BDT
/// lists the four in the same order, the unresolved name as zeros.
#[tokio::test]
async fn a_written_bdt_with_host_names_forwards_to_those_that_resolve() {
    let ip1 = udp().await;
    let ip2 = udp().await;
    let names = names();
    let (bbmd, own) = bbmd(&names, Vec::new()).await;
    let table = vec![
        row(own.0, own.1),
        row(LOCALHOST, port_of(&ip1)),
        named("peer.example", port_of(&ip2)),
        named("nowhere.example", 0xBAC0),
    ];
    let tables = tables(&bbmd);
    tables.check_value(&bdt_changes(table.clone())).unwrap();
    tables.check(&bdt_changes(table.clone())).unwrap();
    tables.activate(&bdt_changes(table.clone())).unwrap();
    assert_eq!(tables.broadcast_distribution_table(), table);
    forwards_to(&bbmd, (LOCALHOST, port_of(&ip2))).await;

    bbmd.send_broadcast(NPDU).await.unwrap();
    assert_own_forwarded(&recv_bvll(&ip1).await, own, "the address row");
    assert_own_forwarded(&recv_bvll(&ip2).await, own, "the resolved name");

    let mut client = BipTransport::new(Ipv4Addr::LOCALHOST, 0, Ipv4Addr::LOCALHOST);
    let _client_rx = client.start().await.unwrap();
    let read = client.read_bdt(bbmd.local_mac()).await.unwrap();
    let wire = |ip: [u8; 4], port| BdtEntry {
        ip,
        port,
        broadcast_mask: [0xFF; 4],
    };
    assert_eq!(
        read,
        [
            wire(own.0, own.1),
            wire(LOCALHOST, port_of(&ip1)),
            wire(LOCALHOST, port_of(&ip2)),
            wire([0, 0, 0, 0], 0),
        ]
    );
}

/// A configured BDT may name its peers too: each name is looked up at
/// start, and its row forwards once it resolves.
#[tokio::test]
async fn a_configured_host_name_is_looked_up_at_start() {
    let peer = udp().await;
    let names = names();
    let (bbmd, own) = bbmd(
        &names,
        vec![BdtRow {
            bbmd: ForeignBbmd::Name {
                host: "peer.example".into(),
                port: port_of(&peer),
            },
            broadcast_mask: [0xFF; 4],
        }],
    )
    .await;
    forwards_to(&bbmd, (LOCALHOST, port_of(&peer))).await;

    bbmd.send_broadcast(NPDU).await.unwrap();
    assert_own_forwarded(&recv_bvll(&peer).await, own, "the configured name");
}

/// A name that resolved keeps its address when a later lookup, after the
/// next activation, fails.
#[tokio::test]
async fn a_name_that_stops_resolving_keeps_its_address() {
    let peer = udp().await;
    let names = names();
    let (bbmd, own) = bbmd(&names, Vec::new()).await;
    let table = vec![named("peer.example", port_of(&peer))];
    let tables = tables(&bbmd);
    tables.activate(&bdt_changes(table.clone())).unwrap();
    forwards_to(&bbmd, (LOCALHOST, port_of(&peer))).await;

    names.answer("peer.example", Answer::Fails(std::io::ErrorKind::NotFound));
    tables.activate(&bdt_changes(table)).unwrap();
    handled(&bbmd, 2).await;

    bbmd.send_broadcast(NPDU).await.unwrap();
    assert_own_forwarded(&recv_bvll(&peer).await, own, "the address it had");
}

/// An unresolved name forwards nowhere: a broadcast reaches only the
/// address row.
#[tokio::test]
async fn an_unresolved_name_forwards_nowhere() {
    let ip1 = udp().await;
    let unresolved = udp().await;
    let names = names();
    let (bbmd, own) = bbmd(&names, Vec::new()).await;
    let tables = tables(&bbmd);
    tables
        .activate(&bdt_changes(vec![
            row(LOCALHOST, port_of(&ip1)),
            named("nowhere.example", port_of(&unresolved)),
        ]))
        .unwrap();
    handled(&bbmd, 1).await;

    bbmd.send_broadcast(NPDU).await.unwrap();
    assert_own_forwarded(&recv_bvll(&ip1).await, own, "the address row");
    assert_no_bvll(&unresolved, "the unresolved name's port").await;
}

/// The persisted-BDT file holds addresses: after an activation, a name
/// that resolves is saved as its address, and one that doesn't isn't saved.
#[tokio::test]
async fn an_activated_name_is_saved_as_its_address() {
    let dir = TempDir::new("bdt-names");
    let path = dir.file("bdt.bin");
    let names = names();
    let mut bbmd = BipTransport::new(Ipv4Addr::LOCALHOST, 0, Ipv4Addr::LOCALHOST);
    bbmd.set_bbmd_resolver(names.clone());
    bbmd.enable_bbmd(Vec::new());
    bbmd.set_bdt_persist_path(path.clone());
    let _rx = bbmd.start().await.unwrap();
    let own = decode_bip_mac(bbmd.local_mac()).unwrap();
    tables(&bbmd)
        .activate(&bdt_changes(vec![
            row(own.0, own.1),
            row([10, 0, 0, 2], 0xBAC0),
            named("peer.example", 47809),
            named("nowhere.example", 0xBAC0),
        ]))
        .unwrap();

    let want = vec![
        BdtEntry {
            ip: own.0,
            port: own.1,
            broadcast_mask: [0xFF; 4],
        },
        BdtEntry {
            ip: [10, 0, 0, 2],
            port: 0xBAC0,
            broadcast_mask: [0xFF; 4],
        },
        BdtEntry {
            ip: LOCALHOST,
            port: 47809,
            broadcast_mask: [0xFF; 4],
        },
    ];
    let saved = || {
        std::fs::read(&path)
            .ok()
            .and_then(|data| bbmd::decode_file(&data).ok())
            .map(|(rows, _)| rows)
    };
    let waited = tokio::time::timeout(Duration::from_secs(10), async {
        while saved().as_ref() != Some(&want) {
            tokio::time::sleep(Duration::from_millis(1)).await;
        }
    })
    .await;
    assert!(waited.is_ok(), "the file holds {:?}", saved());
}

/// The lookups at start save nothing: the file would otherwise replace the
/// configured BDT, names and all, at the next start. A save takes its
/// generation in the step that puts the address in, so none is taken once
/// the address is in use.
#[tokio::test]
async fn lookups_at_start_save_nothing() {
    let dir = TempDir::new("bdt-names-start");
    let path = dir.file("bdt.bin");
    let names = names();
    let mut bbmd = BipTransport::new(Ipv4Addr::LOCALHOST, 0, Ipv4Addr::LOCALHOST);
    bbmd.set_bbmd_resolver(names.clone());
    bbmd.enable_bbmd_rows(vec![BdtRow {
        bbmd: ForeignBbmd::Name {
            host: "peer.example".into(),
            port: 47809,
        },
        broadcast_mask: [0xFF; 4],
    }]);
    bbmd.set_bdt_persist_path(path.clone());
    let _rx = bbmd.start().await.unwrap();
    forwards_to(&bbmd, (LOCALHOST, 47809)).await;

    assert_eq!(bbmd.bdt_file.as_ref().unwrap().generations(), 0);
}
