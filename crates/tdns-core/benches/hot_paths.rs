//! Micro-benchmarks for the hot paths.
//!
//! Run with `cargo bench -p tdns-core`.

use std::hint::black_box;

use criterion::{Criterion, criterion_group, criterion_main};
use hickory_proto::op::{Message, Query};
use hickory_proto::rr::{Name, RecordType};
use tdns_core::{
    auth::AuthService,
    blocklist::BlockList,
    config::{BlocklistConfig, Config, RecursionMode, ServerConfig},
    control::ServerControl,
    ratelimit::{QueryClass, RateLimiter},
    server::handle_packet,
    zone::ZoneStore,
};
use tdns_proto::{message::Transport, wire};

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

fn zone_lookup_many_zones(criterion: &mut Criterion) {
    let dir = tempfile::tempdir().unwrap();
    let store = ZoneStore::new(dir.path().to_path_buf(), 300, name("dns-server."));
    for index in 0..1000 {
        let origin = name(&format!("zone{index}.example."));
        let text = format!(
            "$ORIGIN {origin}\n$TTL 300\n\
             @ IN SOA ns1.{origin} hostmaster.{origin} 1 3600 600 604800 300\n\
             @ IN NS ns1.{origin}\n\
             ns1 IN A 192.0.2.1\n\
             www IN A 192.0.2.10\n"
        );
        store.import(&origin, &text).unwrap();
    }
    let qname = name("www.zone500.example.");
    criterion.bench_function("zone lookup A (hit, 1000 zones)", |bencher| {
        bencher.iter(|| store.query(black_box(&qname), RecordType::A, false))
    });
}

fn packet_path(criterion: &mut Criterion) {
    let dir = tempfile::tempdir().unwrap();
    let mut config = Config::default();
    config.zones.dir = dir.path().join("zones");
    config.api.auth_file = dir.path().join("auth.json");
    config.server.qpm_enabled = false;
    config.blocklist.enabled = false;
    config.recursion.mode = RecursionMode::Deny;
    let auth = std::sync::Arc::new(AuthService::load(&config.api).unwrap().service);
    let control = ServerControl::new(config, auth).unwrap();

    let origin = name("bench.example.");
    control.zones().create(&origin).unwrap();
    let mut text = String::new();
    for index in 0..10_000 {
        text.push_str(&format!(
            "host{index} 60 IN A 10.{}.{}.{}\n",
            (index >> 16) as u8,
            (index >> 8) as u8,
            index as u8
        ));
    }
    let records = tdns_core::zone::parse_records(&origin, &text).unwrap();
    control.zones().add_records(&origin, &records).unwrap();

    let mut query = Message::query();
    query.metadata.recursion_desired = true;
    query.add_query(Query::query(name("host5000.bench.example."), RecordType::A));
    let packet = wire::encode(&query).unwrap();
    let peer = "127.0.0.1".parse().unwrap();
    let runtime = tokio::runtime::Runtime::new().unwrap();

    criterion.bench_function("handle_packet authoritative A hit", |bencher| {
        bencher.iter(|| {
            runtime.block_on(handle_packet(
                black_box(&control),
                black_box(&packet),
                black_box(peer),
                Transport::Udp,
            ))
        })
    });

    // Split the packet path: resolution (decode, pipeline, stats) versus
    // response encoding.
    let request = wire::decode(&packet).unwrap();
    let view = tdns_proto::message::RequestView::new(&request).unwrap();
    criterion.bench_function("resolve authoritative A hit", |bencher| {
        bencher.iter(|| {
            runtime.block_on(control.resolve_transport(
                black_box(&view),
                black_box(peer),
                Transport::Udp,
            ))
        })
    });
    let response = runtime.block_on(async {
        match handle_packet(&control, &packet, peer, Transport::Udp).await {
            Some(tdns_core::server::PacketOutcome::Response(bytes)) => {
                wire::decode(&bytes).unwrap()
            }
            _ => panic!("expected a response"),
        }
    });
    criterion.bench_function("encode authoritative A hit", |bencher| {
        bencher.iter(|| wire::encode(black_box(&response)))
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

fn qpm_check(criterion: &mut Criterion) {
    let limiter = RateLimiter::new(&ServerConfig::default()).unwrap();
    let peer = "192.0.2.10".parse().unwrap();
    // A fixed timestamp keeps the minute buckets stable across iterations.
    let now = 1_700_000_000;
    criterion.bench_function("qpm check (default limits)", |bencher| {
        bencher.iter(|| limiter.check_at(black_box(peer), QueryClass::Udp, black_box(now)))
    });
}

criterion_group!(
    benches,
    zone_lookup,
    zone_lookup_many_zones,
    packet_path,
    blocklist_check,
    qpm_check,
    wire_codec
);
criterion_main!(benches);
