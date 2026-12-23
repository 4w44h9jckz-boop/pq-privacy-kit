//! A sender finds a receiver's keys, and a receiver its channel's payments, without saying which.
use pqkit_interfaces::{
    Error,
    retrieval::{Checked, LookupServer, PrivateLookup},
    viewing::Notification,
};
use pqkit_pir::{Client, Rows, Table, directory, memos};
use std::collections::BTreeMap;

fn table(n: u32) -> BTreeMap<Vec<u8>, Vec<u8>> {
    (0..n)
        .map(|i| {
            let registrant: [u8; 20] = core::array::from_fn(|j| (i >> (8 * (j % 4))) as u8 ^ j as u8);
            (directory::key(3, &registrant), vec![i as u8; 30 + (i % 50) as usize])
        })
        .collect()
}

#[test]
fn finds_every_row_and_nothing_else() {
    let rows = table(300);
    let (server, public) = Table::build(&rows, [7; 32]).unwrap();
    let mut client = Client::new(&public, public.root).unwrap();
    for (k, v) in rows.iter().step_by(7) {
        let q = client.query(k).unwrap();
        assert_eq!(client.query(k), Err(Error::Malformed), "one open query per key");
        let r = server.respond(&q).unwrap();
        assert_eq!(client.answer(k, &r).unwrap().as_ref(), Some(v));
    }
    let absent = directory::key(3, &[0xee; 20]);
    let q = client.query(&absent).unwrap();
    assert_eq!(client.answer(&absent, &server.respond(&q).unwrap()), Ok(None));
    assert_eq!(client.answer(&absent, &[]), Err(Error::Malformed), "no open query");
}

/// A query adds its indicator modulo 2^32 (vendor/patches/0003-chalametpir-query-wraps.patch). On a
/// one-row table entries have 14 bits, and the published client refused about three queries in 2^14,
/// when the addition carried: these 2^16 lookups would meet about twelve refusals. Those that carry
/// decode like the rest.
#[test]
fn no_query_is_refused() {
    let rows = table(1);
    let (server, public) = Table::build(&rows, [9; 32]).unwrap();
    let mut client = Client::new(&public, public.root).unwrap();
    let (k, v) = rows.iter().next().unwrap();
    for _ in 0..1 << 16 {
        let q = client.query(k).unwrap();
        assert_eq!(client.answer(k, &server.respond(&q).unwrap()).unwrap().as_ref(), Some(v));
    }
}

#[test]
fn a_lying_server_is_caught() {
    let rows = table(64);
    let (honest, public) = Table::build(&rows, [1; 32]).unwrap();
    // A server that changed one value: its table has another root.
    let mut forged = rows.clone();
    let (k, _) = forged.iter().nth(5).map(|(k, v)| (k.clone(), v.clone())).unwrap();
    forged.insert(k.clone(), b"keys the attacker holds".to_vec());
    // The liar publishes the hint and filter of its own table; the wallet's root came from elsewhere.
    let (liar, liar_public) = Table::build(&forged, [1; 32]).unwrap();
    let mut client = Client::new(&liar_public, public.root).unwrap();
    let q = client.query(&k).unwrap();
    assert_eq!(client.answer(&k, &liar.respond(&q).unwrap()), Err(Error::WrongKey));
    // Against the honest hint, a forged table gives noise, which reads as an absent key. A server can
    // always deny that a key exists; it cannot make up a value.
    let mut client = Client::new(&public, public.root).unwrap();
    let q = client.query(&k).unwrap();
    assert_eq!(client.answer(&k, &liar.respond(&q).unwrap()), Ok(None));

    // Rows are bound to their key, position and root. (A rebuilt table has another filter, so the
    // honest server is the first one.)
    let mut c2 = Client::new(&public, public.root).unwrap();
    let q = c2.query(&k).unwrap();
    let r = honest.respond(&q).unwrap();
    assert!(c2.answer(&k, &r).unwrap().is_some());
    assert!(Rows::check(&public.root, &k, &[0; 8]).is_none());
    let mut c3 = Client::new(&public, [0; 32]).unwrap();
    let q = c3.query(&k).unwrap();
    assert_eq!(c3.answer(&k, &honest.respond(&q).unwrap()), Err(Error::WrongKey), "another root");
}

#[test]
fn memos_by_address() {
    let ns: Vec<Notification> =
        (0u8..40).map(|i| Notification { target: vec![i; 20], parts: vec![vec![], vec![i ^ 0x5a]] }).collect();
    let rows: BTreeMap<_, _> = ns.iter().enumerate().map(|(b, n)| memos::row(b as u64 + 100, n).unwrap()).collect();
    let (server, public) = Table::build(&rows, [3; 32]).unwrap();
    let mut client = Client::new(&public, public.root).unwrap();
    // The receiver's window: two addresses that were paid and one that was not.
    for (address, want) in
        [(vec![3; 20], Some((103, ns[3].clone()))), (vec![39; 20], Some((139, ns[39].clone()))), (vec![77; 20], None)]
    {
        let q = client.query(&address).unwrap();
        let got = client.answer(&address, &server.respond(&q).unwrap()).unwrap();
        assert_eq!(got.and_then(|v| memos::notification(&address, &v)), want);
    }
    assert!(memos::row(1, &Notification { target: vec![1; 32], parts: vec![vec![], vec![]] }).is_none());
    assert!(memos::notification(&[1; 20], &[0; 9]).is_none());
}
