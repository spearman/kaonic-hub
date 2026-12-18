//! Network settings spread over real links on the emulated channel: by digests and pulls, by
//! the admin's push, and to a node that joins after the change.

#[path = "../../kaonic-vpn/tests/common/mod.rs"]
mod common;

use std::sync::Arc;
use std::time::Duration;

use common::{ISSUED_AT, Keys, all_up, auth, init_log, node};
use kaonic_hub::sharing::sync::{self, Gossip};
use kaonic_pki::Certificate;
use kaonic_sim_air::{Air, MediumConfig};
use kaonic_trust::NetworkConfig;
use tokio::sync::mpsc;

struct Peer {
    node: common::Node,
    gossip: Arc<Gossip>,
    taken: mpsc::UnboundedReceiver<NetworkConfig>,
}

fn start_sync(node: common::Node, root: [u8; 32]) -> Peer {
    let gossip = Arc::new(Gossip::default());
    gossip.with(|engine| engine.set_root(Some(root)));
    let (accepted, taken) = mpsc::unbounded_channel();
    tokio::spawn(sync::run(node.links.clone(), gossip.clone(), accepted));
    Peer { node, gossip, taken }
}

/// Waits until `peer` took generation `generation`.
async fn takes(peer: &mut Peer, generation: u64) {
    let deadline = tokio::time::Instant::now() + Duration::from_secs(60);
    loop {
        match tokio::time::timeout_at(deadline, peer.taken.recv()).await {
            Ok(Some(blob)) if blob.generation() == generation => return,
            Ok(Some(_)) => {}
            _ => panic!("no generation {generation}: holding {:?}", peer.gossip.with(|engine| engine.key())),
        }
    }
}

#[tokio::test]
async fn network_settings_reach_every_node_and_a_late_one() {
    init_log();
    let air = Air::start("127.0.0.1:0".parse().unwrap(), MediumConfig::default(), 7).await.unwrap();
    let (admin_keys, b_keys, c_keys, d_keys) = (Keys::new(1), Keys::new(2), Keys::new(3), Keys::new(4));
    let root = Certificate::new_root(&admin_keys.identity(), &admin_keys.ed25519, ISSUED_AT).unwrap();
    let admin_id = admin_keys.identity().hash().0;
    let root_key = *root.public_key();
    let listed = [&b_keys, &c_keys, &d_keys];
    let a = node(&air, "a", &admin_keys, admin_id, auth(&admin_keys, &root, &admin_keys, &listed), "br0", Vec::new()).await;
    let b = node(&air, "b", &b_keys, admin_id, auth(&admin_keys, &root, &b_keys, &listed), "br0", Vec::new()).await;
    let c = node(&air, "c", &c_keys, admin_id, auth(&admin_keys, &root, &c_keys, &listed), "br0", Vec::new()).await;
    all_up(&[&a, &b, &c]).await;
    let mut a = start_sync(a, root_key);
    let mut b = start_sync(b, root_key);
    let mut c = start_sync(c, root_key);

    // Signed on the admin and only gossiped: the others pull it.
    let exit = b_keys.identity().hash();
    let first = NetworkConfig::sign(&admin_keys.ed25519, 1, &[exit], []).unwrap();
    assert!(a.gossip.with(|engine| engine.install(first)));
    a.gossip.kick(false);
    takes(&mut b, 1).await;
    takes(&mut c, 1).await;

    // Pushed when signed.
    let second = NetworkConfig::sign(&admin_keys.ed25519, 2, &[], []).unwrap();
    assert!(a.gossip.with(|engine| engine.install(second.clone())));
    a.gossip.kick(true);
    takes(&mut b, 2).await;
    takes(&mut c, 2).await;
    assert!(a.taken.try_recv().is_err(), "the admin took nothing back");

    // A node that joins later gets it from whoever it links to first.
    let d = node(&air, "d", &d_keys, admin_id, auth(&admin_keys, &root, &d_keys, &listed), "br0", Vec::new()).await;
    let mut d = start_sync(d, root_key);
    all_up(&[&a.node, &b.node, &c.node, &d.node]).await;
    takes(&mut d, 2).await;
    assert_eq!(d.gossip.with(|engine| engine.blob().cloned()), Some(second));
    // And the admin hears every node's digest.
    let deadline = tokio::time::Instant::now() + Duration::from_secs(60);
    while a.gossip.with(|engine| engine.heard().values().filter(|heard| heard.digest.generation == 2).count()) < 3 {
        assert!(tokio::time::Instant::now() < deadline, "the admin did not hear every node");
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
}
