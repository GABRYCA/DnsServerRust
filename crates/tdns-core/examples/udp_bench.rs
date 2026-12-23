//! End-to-end UDP throughput and latency benchmark for the DNS server.
//!
//! Starts an in-process authoritative server with a generated primary zone,
//! drives it from pipelined UDP clients and reports throughput plus a
//! microsecond latency histogram. Only the authoritative answer path is
//! measured: recursion is denied, rate limiting and blocking are off.
//!
//! ```text
//! cargo run -p tdns-core --release --example udp_bench -- \
//!     --records 10000 --clients 32 --outstanding 16 --seconds 5 --warmup 1
//! ```

use std::{
    net::{Ipv4Addr, SocketAddr},
    process::ExitCode,
    str::FromStr,
    sync::Arc,
    time::Duration,
};

use hickory_proto::{
    op::{Message, Query},
    rr::{Name, RecordType},
};
use tdns_core::{
    Error, Result,
    auth::AuthService,
    config::{Config, RecursionMode},
    server::DnsServer,
    zone,
};
use tdns_proto::wire;
use tokio::{
    net::UdpSocket,
    task::JoinSet,
    time::{Instant, timeout, timeout_at},
};

/// Origin of the generated benchmark zone.
const ZONE: &str = "bench.example.";

/// Longest a client waits for one response before treating the oldest
/// in-flight query as lost.
const RECEIVE_TIMEOUT: Duration = Duration::from_secs(1);

/// How long the server may take to wind down after the benchmark.
const SHUTDOWN_TIMEOUT: Duration = Duration::from_secs(5);

const USAGE: &str = "\
usage: udp_bench [--records N] [--clients C] [--outstanding O] [--seconds S] [--warmup S] [--workers W]

  --records N      A records in the benchmark zone (default 10000, max 65536)
  --clients C      concurrent UDP client sockets (default 32)
  --outstanding O  queries kept in flight per client (default 16)
  --seconds S      measurement duration in seconds (default 5)
  --warmup S       warmup duration in seconds, discarded (default 1)
  --workers W      UDP receive loops per socket (0 = one per CPU, default 0)
  --listeners L    UDP listener sockets on 127.0.0.1..L (default 1)
  --echo           measure a trivial UDP echo server instead of the DNS server";

#[tokio::main]
async fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.iter().any(|arg| arg == "-h" || arg == "--help") {
        println!("{USAGE}");
        return ExitCode::SUCCESS;
    }
    let options = match Options::parse(args) {
        Ok(options) => options,
        Err(message) => {
            eprintln!("udp_bench: {message}\n\n{USAGE}");
            return ExitCode::from(2);
        }
    };
    match run(options).await {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("udp_bench: {error}");
            ExitCode::FAILURE
        }
    }
}

/// Benchmark one server instance and print the report.
async fn run(options: Options) -> Result<()> {
    if options.echo {
        return run_echo(options).await;
    }    // Server setup mirrors tests/server.rs::start, with everything that
    // would add noise to the measurement switched off.
    let dir = tempfile::tempdir()?;
    let mut config = Config::default();
    config.zones.dir = dir.path().join("zones");
    config.api.auth_file = dir.path().join("auth.json");
    config.server.listen = (0..options.listeners)
        .map(|index| SocketAddr::from((Ipv4Addr::new(127, 0, 0, 1 + index as u8), 0)))
        .collect();
    config.server.udp_workers = options.workers;
    config.logging.console = false;
    config.recursion.mode = RecursionMode::Deny;
    // Pure authoritative path: no rate limiting and no block list.
    config.server.qpm_enabled = false;
    config.blocklist.enabled = false;

    let auth = Arc::new(AuthService::load(&config.api)?.service);
    let server = DnsServer::bind(config, auth).await?;
    let addresses = server.udp_addresses();
    let Some(address) = addresses.first().copied() else {
        return Err(Error::internal("no UDP listener was bound"));
    };
    let control = Arc::clone(server.control());
    let server_task = tokio::spawn(server.run());

    // One primary zone with every benchmark name.
    let origin = name(ZONE)?;
    control.zones().create(&origin)?;
    let mut text = String::new();
    for index in 0..options.records {
        let ip = record_address(index);
        text.push_str(&format!("host{index} 60 IN A {ip}\n"));
    }
    let parsed = zone::parse_records(&origin, &text)?;
    let added = control.zones().add_records(&origin, &parsed)?;
    println!("udp_bench: {added} A records loaded in {ZONE} on {address}");
    println!(
        "udp_bench: {} clients x {} outstanding, {}s measured after {}s warmup",
        options.clients, options.outstanding, options.seconds, options.warmup
    );

    // The pre-encoded query pool is shared read-only by every client.
    let pool = Arc::new(query_pool(options.records)?);
    let warmup = Duration::from_secs(options.warmup);
    let measure = Duration::from_secs(options.seconds);
    let client_result = run_clients(&addresses, Arc::clone(&pool), &options, warmup, measure).await;

    // Stop the server and wait, bounded, for its tasks to wind down.
    control.shutdown().cancel();
    match timeout(SHUTDOWN_TIMEOUT, server_task).await {
        Ok(Ok(Ok(()))) => {}
        Ok(Ok(Err(error))) => return Err(error),
        Ok(Err(join_error)) => {
            return Err(Error::internal(format!("server task failed: {join_error}")));
        }
        Err(_elapsed) => return Err(Error::internal("server did not stop in time")),
    }

    let total = client_result?;
    report(&options, &total);
    Ok(())
}

/// Measure a trivial UDP echo server, to bound what the client itself can
/// drive: any DNS number at or below this is limited by the harness.
async fn run_echo(options: Options) -> Result<()> {
    let socket = Arc::new(UdpSocket::bind(SocketAddr::from((Ipv4Addr::LOCALHOST, 0))).await?);
    let address = socket.local_addr()?;
    let workers = if options.workers == 0 {
        4
    } else {
        options.workers
    };
    for _ in 0..workers {
        let socket = Arc::clone(&socket);
        tokio::spawn(async move {
            let mut buffer = [0u8; 4096];
            loop {
                match socket.recv_from(&mut buffer).await {
                    Ok((received, peer)) => {
                        let _ = socket.send_to(&buffer[..received], peer).await;
                    }
                    Err(_) => return,
                }
            }
        });
    }
    println!("udp_bench: echo server with {workers} loops on {address}");
    let pool = Arc::new(query_pool(options.records)?);
    let warmup = Duration::from_secs(options.warmup);
    let measure = Duration::from_secs(options.seconds);
    let stats = run_clients(&[address], pool, &options, warmup, measure).await?;
    report(&options, &stats);
    Ok(())
}

/// Print the counters of one finished run.
fn report(options: &Options, total: &ClientStats) {
    let lost = total.sent.saturating_sub(total.received);
    let lost_percent = if total.sent == 0 {
        0.0
    } else {
        100.0 * lost as f64 / total.sent as f64
    };
    let qps = total.received as f64 / options.seconds as f64;
    println!(
        "udp_bench: sent {}  received {}  lost {} ({lost_percent:.2}%)",
        total.sent, total.received, lost
    );
    println!("udp_bench: {qps:.0} queries/s");
    println!(
        "udp_bench: latency p50 {} us  p99 {} us  max {} us",
        total.latency.percentile(0.50),
        total.latency.percentile(0.99),
        total.latency.max
    );
}

/// Command-line options; every flag is optional.
#[derive(Clone, Copy)]
struct Options {
    records: u32,
    clients: usize,
    outstanding: usize,
    seconds: u64,
    warmup: u64,
    workers: usize,
    listeners: usize,
    echo: bool,
}

impl Default for Options {
    fn default() -> Self {
        Self {
            records: 10_000,
            clients: 32,
            outstanding: 16,
            seconds: 5,
            warmup: 1,
            workers: 0,
            listeners: 1,
            echo: false,
        }
    }
}

impl Options {
    /// Parse `--flag value` pairs.
    fn parse(args: impl IntoIterator<Item = String>) -> std::result::Result<Self, String> {
        let mut options = Self::default();
        let mut args = args.into_iter();
        while let Some(argument) = args.next() {
            match argument.as_str() {
                "--records" => options.records = number(&mut args, "--records")?,
                "--clients" => options.clients = number(&mut args, "--clients")?,
                "--outstanding" => options.outstanding = number(&mut args, "--outstanding")?,
                "--seconds" => options.seconds = number(&mut args, "--seconds")?,
                "--warmup" => options.warmup = number(&mut args, "--warmup")?,
                "--workers" => options.workers = number(&mut args, "--workers")?,
                "--listeners" => options.listeners = number(&mut args, "--listeners")?,
                "--echo" => options.echo = true,
                other => return Err(format!("unknown argument {other:?}")),
            }
        }
        // One pool entry per record name with a unique 16-bit ID.
        if !(1..=65_536).contains(&options.records) {
            return Err("--records must be between 1 and 65536".into());
        }
        if options.clients == 0 {
            return Err("--clients must be at least 1".into());
        }
        if options.outstanding == 0 {
            return Err("--outstanding must be at least 1".into());
        }
        if options.seconds == 0 {
            return Err("--seconds must be at least 1".into());
        }
        Ok(options)
    }
}

/// Parse the value following `flag`.
fn number<T>(args: &mut impl Iterator<Item = String>, flag: &str) -> std::result::Result<T, String>
where
    T: FromStr,
    T::Err: std::fmt::Display,
{
    let raw = args
        .next()
        .ok_or_else(|| format!("{flag} requires a value"))?;
    raw.parse()
        .map_err(|error| format!("invalid value for {flag}: {error}"))
}

/// Parse a DNS name, mapping hickory's error onto the engine error type.
fn name(value: &str) -> Result<Name> {
    Name::from_ascii(value)
        .map_err(|error| Error::config(format!("invalid DNS name {value:?}: {error}")))
}

/// Unique `10.x.y.z` address for record `index` (`records` is capped well
/// below 2^24, so the address never repeats).
fn record_address(index: u32) -> Ipv4Addr {
    Ipv4Addr::new(10, (index >> 16) as u8, (index >> 8) as u8, index as u8)
}

/// One pre-encoded query packet with the DNS ID it carries.
struct QueryPacket {
    id: u16,
    bytes: Vec<u8>,
}

/// Pre-encode one A query per record name. IDs are unique across the pool
/// (`records <= 65536`), which lets clients match responses to in-flight
/// queries by ID alone.
fn query_pool(records: u32) -> Result<Vec<QueryPacket>> {
    let mut pool = Vec::with_capacity(records as usize);
    for index in 0..records {
        let id = index as u16;
        let mut message = Message::query();
        message.metadata.id = id;
        message.metadata.recursion_desired = true;
        message.add_query(Query::query(
            name(&format!("host{index}.{ZONE}"))?,
            RecordType::A,
        ));
        pool.push(QueryPacket {
            id,
            bytes: wire::encode(&message)?,
        });
    }
    Ok(pool)
}

/// One pipelined UDP client: a connected socket with a bounded number of
/// queries in flight.
struct Client {
    socket: UdpSocket,
    pool: Arc<Vec<QueryPacket>>,
    outstanding: usize,
    /// Queries sent but not answered yet: DNS ID and send time.
    in_flight: Vec<(u16, Instant)>,
    /// Next pool entry to send, wrapping around.
    next: usize,
    buffer: [u8; 4096],
}

impl Client {
    async fn connect(
        address: SocketAddr,
        pool: Arc<Vec<QueryPacket>>,
        outstanding: usize,
        start: usize,
    ) -> std::io::Result<Self> {
        let socket = UdpSocket::bind(SocketAddr::from((Ipv4Addr::LOCALHOST, 0))).await?;
        socket.connect(address).await?;
        Ok(Self {
            socket,
            pool,
            outstanding,
            in_flight: Vec::with_capacity(outstanding),
            next: start,
            buffer: [0u8; 4096],
        })
    }

    /// Send the next pool query and remember when it was sent.
    async fn send(&mut self, stats: &mut ClientStats) -> std::io::Result<()> {
        let packet = &self.pool[self.next];
        self.next = (self.next + 1) % self.pool.len();
        let sent_at = Instant::now();
        self.socket.send(&packet.bytes).await?;
        self.in_flight.push((packet.id, sent_at));
        stats.sent += 1;
        Ok(())
    }

    /// Remove the in-flight query with `id`, returning when it was sent.
    fn retire(&mut self, id: u16) -> Option<Instant> {
        let position = self
            .in_flight
            .iter()
            .position(|(sent_id, _)| *sent_id == id)?;
        Some(self.in_flight.remove(position).1)
    }

    /// Match one received packet against the in-flight queries and record
    /// its latency. Unrelated or duplicate responses are ignored.
    fn receive(&mut self, received: usize, now: Instant, stats: &mut ClientStats) {
        if received < 2 {
            return;
        }
        let id = u16::from_be_bytes([self.buffer[0], self.buffer[1]]);
        if let Some(sent_at) = self.retire(id) {
            stats.received += 1;
            stats
                .latency
                .record(now.duration_since(sent_at).as_micros() as u64);
        }
    }

    /// Keep `outstanding` queries in flight and record every matched
    /// response into `stats` until `deadline`.
    ///
    /// One deadline timer covers the whole run: a per-receive `timeout`
    /// would register a timer for every packet and dominate the measurement.
    async fn run_until(
        &mut self,
        deadline: Instant,
        stats: &mut ClientStats,
    ) -> std::io::Result<()> {
        while self.in_flight.len() < self.outstanding {
            self.send(stats).await?;
        }
        let result = timeout_at(deadline, async {
            loop {
                match self.socket.recv(&mut self.buffer).await {
                    Ok(received) => {
                        self.receive(received, Instant::now(), stats);
                        if self.in_flight.len() < self.outstanding {
                            self.send(stats).await?;
                        }
                    }
                    Err(error) => return Err(error),
                }
            }
        })
        .await;
        match result {
            Ok(outcome) => outcome,
            // The deadline elapsed: in-flight queries are counted as lost.
            Err(_elapsed) => Ok(()),
        }
    }

    /// Receive and discard warmup responses so their IDs cannot be matched
    /// against measurement sends. Gives up on the first lost response.
    async fn drain(&mut self) {
        while !self.in_flight.is_empty() {
            match timeout(RECEIVE_TIMEOUT, self.socket.recv(&mut self.buffer)).await {
                Ok(Ok(received)) => {
                    if received >= 2 {
                        let id = u16::from_be_bytes([self.buffer[0], self.buffer[1]]);
                        self.retire(id);
                    }
                }
                // Lost or late: drop the rest and move on.
                Ok(Err(_)) | Err(_) => self.in_flight.clear(),
            }
        }
    }
}

/// Counters collected by one client during the measurement window.
#[derive(Default)]
struct ClientStats {
    sent: u64,
    received: u64,
    latency: Histogram,
}

impl ClientStats {
    fn merge(&mut self, other: &Self) {
        self.sent += other.sent;
        self.received += other.received;
        self.latency.merge(&other.latency);
    }
}

/// Run one client: warm up with identical traffic, drain it, then measure.
async fn run_client(
    address: SocketAddr,
    pool: Arc<Vec<QueryPacket>>,
    outstanding: usize,
    start: usize,
    warmup: Duration,
    measure: Duration,
) -> std::io::Result<ClientStats> {
    let mut client = Client::connect(address, pool, outstanding, start).await?;
    if !warmup.is_zero() {
        let mut discarded = ClientStats::default();
        client
            .run_until(Instant::now() + warmup, &mut discarded)
            .await?;
    }
    client.drain().await;

    let mut stats = ClientStats::default();
    client
        .run_until(Instant::now() + measure, &mut stats)
        .await?;
    Ok(stats)
}

/// Spawn every client and merge their counters.
async fn run_clients(
    addresses: &[SocketAddr],
    pool: Arc<Vec<QueryPacket>>,
    options: &Options,
    warmup: Duration,
    measure: Duration,
) -> std::io::Result<ClientStats> {
    // Each client starts at a different point of the pool so the load
    // spreads over all record names, and round-robins over the listeners.
    let mut clients = JoinSet::new();
    for index in 0..options.clients {
        let start = index * pool.len() / options.clients;
        let address = addresses[index % addresses.len()];
        clients.spawn(run_client(
            address,
            Arc::clone(&pool),
            options.outstanding,
            start,
            warmup,
            measure,
        ));
    }
    let mut total = ClientStats::default();
    while let Some(joined) = clients.join_next().await {
        total.merge(&joined.map_err(std::io::Error::other)??);
    }
    Ok(total)
}

/// Linear buckets below this many microseconds.
const LINEAR_BUCKETS: usize = 128;

/// Enough buckets for any `u64` microsecond value: four buckets per power of
/// two above the linear range.
const BUCKET_COUNT: usize = LINEAR_BUCKETS + (u64::BITS as usize - 7) * 4;

/// Bucket for a latency in microseconds: exact below 128 µs, then four
/// buckets per power of two.
fn bucket_index(micros: u64) -> usize {
    if micros < LINEAR_BUCKETS as u64 {
        micros as usize
    } else {
        let shift = (u64::BITS - 1 - micros.leading_zeros()) as usize;
        let sub = ((micros >> (shift - 2)) & 0b11) as usize;
        LINEAR_BUCKETS + (shift - 7) * 4 + sub
    }
}

/// Lower bound, in microseconds, of a histogram bucket.
fn bucket_lower(index: usize) -> u64 {
    if index < LINEAR_BUCKETS {
        index as u64
    } else {
        let offset = index - LINEAR_BUCKETS;
        let shift = 7 + offset / 4;
        (1u64 << shift) | (((offset % 4) as u64) << (shift - 2))
    }
}

/// Fixed-bucket microsecond latency histogram.
///
/// Memory use is constant regardless of the sample count. Percentiles report
/// the lower bound of the bucket they land in; the maximum is exact.
struct Histogram {
    buckets: Vec<u64>,
    max: u64,
    count: u64,
}

impl Default for Histogram {
    fn default() -> Self {
        Self {
            buckets: vec![0; BUCKET_COUNT],
            max: 0,
            count: 0,
        }
    }
}

impl Histogram {
    fn record(&mut self, micros: u64) {
        self.buckets[bucket_index(micros)] += 1;
        self.max = self.max.max(micros);
        self.count += 1;
    }

    fn merge(&mut self, other: &Self) {
        for (mine, theirs) in self.buckets.iter_mut().zip(&other.buckets) {
            *mine += theirs;
        }
        self.max = self.max.max(other.max);
        self.count += other.count;
    }

    /// Latency below which `fraction` of the samples fall.
    fn percentile(&self, fraction: f64) -> u64 {
        if self.count == 0 {
            return 0;
        }
        let target = (((self.count as f64) * fraction).ceil() as u64).max(1);
        let mut seen = 0;
        for (index, &count) in self.buckets.iter().enumerate() {
            seen += count;
            if seen >= target {
                return bucket_lower(index);
            }
        }
        self.max
    }
}
