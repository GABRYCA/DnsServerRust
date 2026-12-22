//! Micro-benchmarks for the hot paths.
//!
//! Run with `cargo bench -p tdns-core`.

use std::hint::black_box;

use criterion::{Criterion, criterion_group, criterion_main};
use hickory_proto::op::Query;
use hickory_proto::rr::{Name, RecordType};
use tdns_core::{blocklist::BlockList, config::BlocklistConfig, zone::ZoneStore};
use tdns_proto::{dns::Message, wire};

const ZONE: &str = r"
$ORIGIN example.com.
$TTL 300
@ IN SOA ns1.example.com. hostmaster.example.com. 1 3600 600 604800 300
@ IN NS ns1.example.com.
ns1 IN A 192.0.2.1
www IN A 192.0.2.10
www IN AAAA 2001:db8::10
";

fn name(value: &str) -> Name {
    Name::from_ascii(value).unwrap()
}

fn zone_lookup(criterion: &mut Criterion) {
    let dir = tempfile::tempdir().unwrap();
    let store = ZoneStore::new(dir.path().to_path_buf(), 300, name("dns-server."));
    let origin = name("example.com.");
    store.import(&origin, ZONE).unwrap();
    let qname = name("www.example.com.");

    criterion.bench_function("zone lookup A (hit)", |bencher| {
        bencher.iter(|| store.query(black_box(&qname), RecordType::A, false))
    });
    criterion.bench_function("zone lookup MX (nodata)", |bencher| {
        bencher.iter(|| store.query(black_box(&qname), RecordType::MX, false))
    });
}

fn blocklist_check(criterion: &mut Criterion) {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("list.txt");
    std::fs::write(
        &path,
        "0.0.0.0 ads.example.com\n0.0.0.0 tracker.example.net\n",
    )
    .unwrap();
    let list = BlockList::new(BlocklistConfig {
        enabled: true,
        files: vec![path],
        ..BlocklistConfig::default()
    })
    .unwrap();
    let runtime = tokio::runtime::Runtime::new().unwrap();
    runtime.block_on(list.reload()).unwrap();
    let blocked = name("sub.ads.example.com.");
    let allowed = name("good.example.org.");

    criterion.bench_function("blocklist check (blocked)", |bencher| {
        bencher.iter(|| list.check(black_box(&blocked)))
    });
    criterion.bench_function("blocklist check (allowed)", |bencher| {
        bencher.iter(|| list.check(black_box(&allowed)))
    });
}

fn wire_codec(criterion: &mut Criterion) {
    let mut query = Message::query();
    query.add_query(Query::query(name("www.example.com."), RecordType::A));
    let bytes = wire::encode(&query).unwrap();

    criterion.bench_function("wire decode query", |bencher| {
        bencher.iter(|| wire::decode(black_box(&bytes)))
    });
    criterion.bench_function("wire encode query", |bencher| {
        bencher.iter(|| wire::encode(black_box(&query)))
    });
}

criterion_group!(benches, zone_lookup, blocklist_check, wire_codec);
criterion_main!(benches);
