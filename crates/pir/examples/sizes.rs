//! What a private lookup costs: `cargo run --release -p pqkit-pir --example sizes -- ROWS BYTES`.
use pqkit_interfaces::retrieval::{LookupServer, PrivateLookup};
use pqkit_pir::{Client, Table};
use std::{collections::BTreeMap, time::Instant};

fn main() {
    let mut args = std::env::args().skip(1).map(|a| a.parse::<usize>().expect("a number"));
    let (n, bytes) = (args.next().unwrap_or(1 << 14), args.next().unwrap_or(1634));
    let rows: BTreeMap<Vec<u8>, Vec<u8>> = (0..n as u64)
        .map(|i| ([&3u64.to_be_bytes()[..], &[0; 12], &i.to_be_bytes()].concat(), vec![i as u8; bytes]))
        .collect();
    let t = Instant::now();
    let (server, public) = Table::build(&rows, [9; 32]).expect("table");
    let setup = t.elapsed();
    let mut client = Client::new(&public, public.root).expect("client");
    let key = rows.keys().nth(n / 2).unwrap().clone();
    let t = Instant::now();
    let q = client.query(&key).unwrap();
    let query = t.elapsed();
    let t = Instant::now();
    let r = server.respond(&q).unwrap();
    let respond = t.elapsed();
    let got = client.answer(&key, &r).unwrap();
    assert_eq!(got.as_ref(), rows.get(&key));
    println!(
        "rows {n}, value {bytes} B: hint {} B, filter {} B, query {} B, response {} B; setup {:.2?}, query {:.2?}, respond {:.2?}",
        public.hint.len(),
        public.filter.len(),
        q.len(),
        r.len(),
        setup,
        query,
        respond
    );
}
