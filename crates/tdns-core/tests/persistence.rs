//! Stats and cache persistence across restarts.

use std::{path::Path, sync::Arc};

use tdns_core::{
    auth::AuthService,
    cache::{CacheKey, DnsCache},
    config::Config,
    dnssec_validate::SecurityStatus,
    server::DnsServer,
    stats::QuerySource,
};
use tdns_proto::{
    dns::{Message, Name, OpCode, Query, RecordType, ResponseCode},
    message::RequestView,
    record as rr,
};

fn name(value: &str) -> Name {
    Name::from_ascii(value).unwrap()
}

fn config(dir: &Path) -> Config {
    let mut config = Config::default();
    config.zones.dir = dir.join("zones");
    config.api.auth_file = dir.join("auth.json");
    config.server.listen = vec!["127.0.0.1:0".parse().unwrap()];
    config.logging.console = false;
    config.cache.persist = true;
    config.cache.persist_file = Some(dir.join("state/cache.json"));
    config.server.stats_file = Some(dir.join("state/stats.json"));
    config
}

fn key() -> CacheKey {
    let mut query = Message::query();
    query.add_query(Query::query(name("example.com."), RecordType::A));
    let view = RequestView::new(&query).unwrap();
    DnsCache::key_for(&view)
}

fn answer() -> Message {
    let mut response = Message::response(0, OpCode::Query);
    response.add_query(Query::query(name("example.com."), RecordType::A));
    response.add_answer(rr::a(
        name("example.com."),
        300,
        "192.0.2.1".parse().unwrap(),
    ));
    response
}

#[tokio::test]
async fn stats_and_cache_survive_a_restart() {
    let dir = tempfile::tempdir().unwrap();
    let key = key();
    {
        let config = config(dir.path());
        let auth = Arc::new(AuthService::load(&config.api).unwrap().service);
        let server = DnsServer::bind(config, auth).await.unwrap();
        let control = Arc::clone(server.control());
        control
            .stats()
            .record(QuerySource::Cache, ResponseCode::NoError, RecordType::A);
        control.stats().record(
            QuerySource::Forwarder,
            ResponseCode::NoError,
            RecordType::AAAA,
        );
        control.stats().record_stale_served();
        control
            .cache()
            .insert(key.clone(), &answer(), SecurityStatus::Secure)
            .await;
        control.save_persisted_state().await.unwrap();
        control.shutdown().cancel();
    }

    assert!(dir.path().join("state/cache.json").is_file());
    assert!(dir.path().join("state/stats.json").is_file());

    let config = config(dir.path());
    let auth = Arc::new(AuthService::load(&config.api).unwrap().service);
    let server = DnsServer::bind(config, auth).await.unwrap();
    let control = server.control();

    let snapshot = control.stats().snapshot(control.cache().stats());
    assert_eq!(snapshot.total_queries, 2);
    assert_eq!(snapshot.stale_served, 1);
    assert!(
        snapshot
            .by_qtype
            .iter()
            .any(|(label, count)| label == "A" && *count == 1)
    );
    assert_eq!(control.cache().stats().inserts, 1);

    let (message, security) = control
        .cache()
        .get(&key)
        .await
        .expect("restored cache entry");
    assert_eq!(security, SecurityStatus::Secure);
    assert_eq!(message.answers.len(), 1);
    assert_eq!(message.answers[0].name, name("example.com."));
    control.shutdown().cancel();
}

#[tokio::test]
async fn corrupt_state_files_start_the_server_cold() {
    let dir = tempfile::tempdir().unwrap();
    let state = dir.path().join("state");
    std::fs::create_dir_all(&state).unwrap();
    std::fs::write(state.join("cache.json"), b"not a snapshot").unwrap();
    std::fs::write(state.join("stats.json"), b"{corrupt").unwrap();

    let config = config(dir.path());
    let auth = Arc::new(AuthService::load(&config.api).unwrap().service);
    let server = DnsServer::bind(config, auth).await.unwrap();
    let control = server.control();
    let snapshot = control.stats().snapshot(control.cache().stats());
    assert_eq!(snapshot.total_queries, 0);
    assert_eq!(control.cache().stats().inserts, 0);
    assert!(control.cache().get(&key()).await.is_none());
    control.shutdown().cancel();
}
