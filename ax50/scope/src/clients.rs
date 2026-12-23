//! DNS totals per client, and connections by domain for an allowlist of client addresses.

use std::{
    collections::{BTreeMap, HashMap, HashSet},
    fmt::Write as _,
    net::Ipv4Addr,
    rc::Rc,
    time::{Duration, Instant},
};

use anyhow::{Context, Result};
use aya::Ebpf;

use crate::{
    export::header,
    monotonic_ns, names,
    probe::{
        self,
        Hook::{Kprobe, Tracepoint},
    },
    types::*,
};

/// The owner's machines (amd-pc, work, odroid). Never add a family device: its browsing would get names.
pub const DEFAULT: [Ipv4Addr; 3] = [
    Ipv4Addr::new(192, 168, 0, 249),
    Ipv4Addr::new(192, 168, 0, 83),
    Ipv4Addr::new(192, 168, 0, 102),
];

const MAX_DOMAINS: usize = 200;
const MAX_ADDRESSES: usize = 8192;
const SWEEP_PERIOD: Duration = Duration::from_secs(5);
const UNANSWERED_NS: u64 = 10_000_000_000;

const OTHER: &str = "other";
const UNNAMED: &str = "unnamed";
const WARP: &str = "cloudflare-warp-tunnel";

const EVENT_DNS: u16 = 0;

/// Public suffixes of two labels that matter here; a full list would cost more memory than the rest.
const SUFFIXES: [&str; 14] = [
    "com.pl", "net.pl", "org.pl", "edu.pl", "gov.pl", "waw.pl", "co.uk", "org.uk", "ac.uk",
    "gov.uk", "com.au", "com.br", "co.jp", "com.tr",
];

type Counter = (&'static str, &'static str, fn(&DestVal) -> f64);

const DEST_COUNTERS: [Counter; 7] = [
    (
        "ax50_client_connections_total",
        "Connections to the internet by destination domain",
        |v| v[0] as f64,
    ),
    (
        "ax50_client_internet_rtt_seconds_sum",
        "SYN to SYN-ACK by destination domain",
        |v| v[1] as f64 / 1e6,
    ),
    (
        "ax50_client_internet_rtt_seconds_count",
        "Connections timed by destination domain",
        |v| v[2] as f64,
    ),
    (
        "ax50_client_tcp_sent_bytes_total",
        "TCP payload to the internet from sequence numbers, counted when a flow ends or goes idle",
        |v| v[3] as f64,
    ),
    (
        "ax50_client_tcp_received_bytes_total",
        "TCP payload from the internet from sequence numbers, counted when a flow ends or goes idle",
        |v| v[4] as f64,
    ),
    (
        "ax50_client_offloaded_sent_packets_total",
        "Packets to the internet counted by the packet engine",
        |v| v[5] as f64,
    ),
    (
        "ax50_client_offloaded_received_packets_total",
        "Packets from the internet counted by the packet engine",
        |v| v[6] as f64,
    ),
];

#[derive(PartialEq, Eq, PartialOrd, Ord)]
struct DestLabel {
    client: Ipv4Addr,
    domain: Rc<str>,
    class: &'static str,
    proto: &'static str,
}

pub struct Clients {
    bpf: Ebpf,
    domains: Domains,
    /// Domain last seen for a server address, per client.
    addresses: HashMap<(u32, u32), Rc<str>>,
    /// The same for any client, used when this client's own name was missed.
    servers: HashMap<u32, Rc<str>>,
    last_sweep: Instant,
    unanswered: BTreeMap<Ipv4Addr, u64>,
    lookups: BTreeMap<(Ipv4Addr, Rc<str>, &'static str), u64>,
    seen: HashMap<DestKey, DestVal>,
    dests: BTreeMap<DestLabel, DestVal>,
}

impl Clients {
    /// `named` are the clients whose destinations get names; empty for DNS totals only.
    /// `pae_probes` also counts their offloaded packets, with kprobes that have crashed the kernel.
    pub fn load(named: &[Ipv4Addr], pae_probes: bool) -> Result<Self> {
        let hooks = [
            Tracepoint("on_client_rx", "net", "netif_receive_skb"),
            Tracepoint("on_client_tx", "net", "net_dev_queue"),
            Kprobe("on_session_add", "grx500_pae_session_add"),
            Kprobe("on_session_added", "grx500_pae_session_add"),
            Kprobe("on_session_stats", "grx500_pae_session_hit_stats"),
            Kprobe("on_session_stats_done", "grx500_pae_session_hit_stats"),
        ];
        let hooks = if named.is_empty() || !pae_probes {
            &hooks[..2]
        } else {
            &hooks[..]
        };
        let mut bpf = probe::load(probe::CLIENTS, None, hooks)?;
        let map = bpf.map_mut("allowed").context("no map allowed")?;
        let mut allowed: aya::maps::HashMap<_, u32, u32> = map.try_into()?;
        for client in named {
            allowed.insert(&u32::from_ne_bytes(client.octets()), &1, 0)?;
        }
        Ok(Self {
            bpf,
            domains: Domains::default(),
            addresses: HashMap::new(),
            servers: HashMap::new(),
            last_sweep: Instant::now(),
            unanswered: BTreeMap::new(),
            lookups: BTreeMap::new(),
            seen: HashMap::new(),
            dests: BTreeMap::new(),
        })
    }

    /// Reads names from captured packets; the packets are dropped here.
    pub fn poll(&mut self) -> Result<()> {
        for event in probe::drain::<ClientEvent>(&mut self.bpf, "events")? {
            let data = &event.data[..usize::from(event.len).min(event.data.len())];
            if event.kind == EVENT_DNS {
                self.on_answer(event.client, data);
            } else if let Some(host) = server_name(data) {
                let domain = self.domains.get(&host);
                self.remember(event.client, event.server, domain);
            }
        }
        if self.last_sweep.elapsed() >= SWEEP_PERIOD {
            self.last_sweep = Instant::now();
            self.sweep()?;
        }
        Ok(())
    }

    fn on_answer(&mut self, client: u32, data: &[u8]) {
        let Some(answer) = parse_answer(data) else {
            return;
        };
        let domain = self.domains.get(&answer.name);
        let result = match answer.rcode {
            0 => "ok",
            3 => "nxdomain",
            _ => "error",
        };
        for address in answer.addresses {
            self.remember(client, address, domain.clone());
        }
        *self
            .lookups
            .entry((ip(client), domain, result))
            .or_default() += 1;
    }

    fn remember(&mut self, client: u32, server: u32, domain: Rc<str>) {
        // Starting over is cheaper than tracking age; names come back with the next connection.
        if self.addresses.len() >= MAX_ADDRESSES {
            self.addresses.clear();
            self.servers.clear();
        }
        self.servers.insert(server, domain.clone());
        self.addresses.insert((client, server), domain);
    }

    fn sweep(&mut self) -> Result<()> {
        let now = monotonic_ns();
        let mut old = probe::entries::<DnsKey, ClientQuery>(&self.bpf, "pending")?;
        old.retain(|(_, query)| now.saturating_sub(query.ts) > UNANSWERED_NS);
        if old.is_empty() {
            return Ok(());
        }
        let map = self.bpf.map_mut("pending").context("no map pending")?;
        let mut pending: aya::maps::HashMap<_, DnsKey, ClientQuery> = map.try_into()?;
        for (key, query) in old {
            // Gone means the answer came after all.
            if pending.remove(&key).is_err() {
                continue;
            }
            let client = ip(key.client);
            *self.unanswered.entry(client).or_default() += 1;
            // The name is only stored for clients on the allowlist.
            if query.name[0] != 0 {
                let domain = self.domains.get(&names::dns_name(&query.name));
                *self
                    .lookups
                    .entry((client, domain, "unanswered"))
                    .or_default() += 1;
            }
        }
        Ok(())
    }

    fn update_dests(&mut self) -> Result<()> {
        let mut seen = HashMap::new();
        for (key, val) in probe::entries::<DestKey, DestVal>(&self.bpf, "dests")? {
            let before = self.seen.get(&key).copied().unwrap_or_default();
            let domain = self
                .addresses
                .get(&(key.client, key.server))
                .or_else(|| self.servers.get(&key.server))
                .cloned()
                .unwrap_or_else(|| unnamed(ip(key.server)).into());
            let label = DestLabel {
                client: ip(key.client),
                domain,
                class: class(key.class),
                proto: if i32::from(key.proto) == libc::IPPROTO_UDP {
                    "udp"
                } else {
                    "tcp"
                },
            };
            let total = self.dests.entry(label).or_default();
            for ((total, now), before) in total.iter_mut().zip(val).zip(before) {
                // Smaller than before: evicted and started again.
                *total += now.checked_sub(before).unwrap_or(now);
            }
            seen.insert(key, val);
        }
        self.seen = seen;
        Ok(())
    }

    pub fn render(&mut self, out: &mut String) -> Result<()> {
        self.update_dests()?;
        let name = "ax50_dns_client_queries_total";
        header(out, name, "counter", "DNS queries by client");
        let clients = probe::entries::<u32, DnsClient>(&self.bpf, "dns_clients")?;
        for (client, val) in &clients {
            let _ = writeln!(out, "{name}{{ip=\"{}\"}} {}", ip(*client), val.queries);
        }
        let name = "ax50_dns_client_results_total";
        header(out, name, "counter", "DNS answers by client and result");
        for (client, val) in &clients {
            let client = ip(*client);
            let unanswered = self.unanswered.get(&client).copied().unwrap_or(0);
            for (result, count) in [
                ("ok", val.ok),
                ("nxdomain", val.nxdomain),
                ("error", val.error),
                ("unanswered", unanswered),
            ] {
                let _ = writeln!(out, "{name}{{ip=\"{client}\",result=\"{result}\"}} {count}");
            }
        }
        if !self.lookups.is_empty() {
            let name = "ax50_dns_client_domain_queries_total";
            header(
                out,
                name,
                "counter",
                "DNS queries by domain, for allowlisted clients",
            );
            for ((client, domain, result), count) in &self.lookups {
                let _ = writeln!(
                    out,
                    "{name}{{ip=\"{client}\",domain=\"{domain}\",result=\"{result}\"}} {count}"
                );
            }
        }
        if self.dests.is_empty() {
            return Ok(());
        }
        for (name, help, value) in DEST_COUNTERS {
            header(out, name, "counter", help);
            for (label, val) in self.dests.iter().filter(|(_, val)| value(val) > 0.0) {
                let DestLabel {
                    client,
                    domain,
                    class,
                    proto,
                } = label;
                let _ = writeln!(
                    out,
                    "{name}{{ip=\"{client}\",domain=\"{domain}\",class=\"{class}\",proto=\"{proto}\"}} {}",
                    value(val)
                );
            }
        }
        Ok(())
    }
}

/// Domains with their own label: the first 200 seen, so that a counter never moves between labels.
#[derive(Default)]
struct Domains {
    known: HashSet<Rc<str>>,
}

impl Domains {
    fn get(&mut self, host: &str) -> Rc<str> {
        let host = host.to_ascii_lowercase();
        let domain = registrable(&host).unwrap_or(OTHER);
        if let Some(known) = self.known.get(domain) {
            return known.clone();
        }
        if domain == OTHER || self.known.len() >= MAX_DOMAINS {
            return OTHER.into();
        }
        let domain: Rc<str> = domain.into();
        self.known.insert(domain.clone());
        domain
    }
}

fn class(dscp: u8) -> &'static str {
    match dscp {
        10 => "claude",
        12 => "opencode",
        14 => "agent_child",
        _ => "none",
    }
}

/// Cloudflare publishes these ranges as the entry points of WARP and Zero Trust.
fn unnamed(server: Ipv4Addr) -> &'static str {
    match server.octets() {
        [162, 159, 192 | 193 | 197, _] => WARP,
        _ => UNNAMED,
    }
}

/// The part of a host name somebody registered: "api.example.co.uk" gives "example.co.uk".
fn registrable(host: &str) -> Option<&str> {
    let host = host.strip_suffix('.').unwrap_or(host);
    let valid = |label: &str| {
        !label.is_empty()
            && label
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    };
    if !host.split('.').all(valid) {
        return None;
    }
    let last = |n: usize| {
        let start = host
            .rmatch_indices('.')
            .nth(n - 1)
            .map_or(0, |(i, _)| i + 1);
        &host[start..]
    };
    let top = last(1);
    if top.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    // Reverse lookups and names without a dot say nothing useful beyond their kind.
    if matches!(top, "arpa" | "lan" | "local") {
        return Some(top);
    }
    if !host.contains('.') {
        return Some("local");
    }
    Some(if SUFFIXES.contains(&last(2)) {
        last(3)
    } else {
        last(2)
    })
}

struct Answer {
    name: String,
    rcode: u8,
    addresses: Vec<u32>,
}

/// A DNS response with one question; stops at the first record that is cut off.
fn parse_answer(data: &[u8]) -> Option<Answer> {
    let mut reader = Reader(data);
    let header = reader.take(12)?;
    let (questions, records) = (be16(&header[4..]), be16(&header[6..]));
    if questions != 1 {
        return None;
    }
    let question = reader.0;
    skip_name(&mut reader)?;
    let name = names::dns_name(&question[..question.len() - reader.0.len()]);
    reader.take(4)?;
    let mut addresses = Vec::new();
    for _ in 0..records {
        let Some((kind, value)) = record(&mut reader) else {
            break;
        };
        if let (1, &[a, b, c, d]) = (kind, value) {
            addresses.push(u32::from_ne_bytes([a, b, c, d]));
        }
    }
    Some(Answer {
        name,
        rcode: header[3] & 0xf,
        addresses,
    })
}

fn record<'a>(reader: &mut Reader<'a>) -> Option<(u16, &'a [u8])> {
    skip_name(reader)?;
    let fixed = reader.take(10)?;
    Some((be16(fixed), reader.take(be16(&fixed[8..]).into())?))
}

fn skip_name(reader: &mut Reader) -> Option<()> {
    loop {
        match reader.u8()? {
            0 => return Some(()),
            // a compression pointer ends the name
            len if len & 0xc0 == 0xc0 => return reader.take(1).map(drop),
            len => reader.take(len.into())?,
        };
    }
}

/// The SNI host name of a TLS ClientHello, which may be cut off after it.
fn server_name(data: &[u8]) -> Option<String> {
    let mut reader = Reader(data);
    // record header, handshake header, version, random
    reader.take(5 + 4 + 2 + 32)?;
    let session = reader.u8()?;
    reader.take(session.into())?;
    let ciphers = reader.u16()?;
    reader.take(ciphers.into())?;
    let compression = reader.u8()?;
    reader.take(compression.into())?;
    reader.u16()?;
    loop {
        let (kind, len) = (reader.u16()?, reader.u16()?);
        let mut body = Reader(reader.take(len.into())?);
        if kind == 0 {
            // list length, then type 0 for a host name
            body.u16()?;
            if body.u8()? != 0 {
                return None;
            }
            let len = body.u16()?;
            return String::from_utf8(body.take(len.into())?.to_vec()).ok();
        }
    }
}

struct Reader<'a>(&'a [u8]);

impl<'a> Reader<'a> {
    fn take(&mut self, len: usize) -> Option<&'a [u8]> {
        let (head, tail) = self.0.split_at_checked(len)?;
        self.0 = tail;
        Some(head)
    }

    fn u8(&mut self) -> Option<u8> {
        self.take(1).map(|b| b[0])
    }

    fn u16(&mut self) -> Option<u16> {
        self.take(2).map(be16)
    }
}

fn be16(bytes: &[u8]) -> u16 {
    u16::from_be_bytes([bytes[0], bytes[1]])
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hello(host: &str) -> Vec<u8> {
        let mut out = vec![0x16, 3, 1, 0, 0, 1, 0, 0, 0, 3, 3];
        out.extend([0; 32]);
        out.extend([2, 9, 9]); // session id
        out.extend([0, 2, 0x13, 1]); // ciphers
        out.extend([1, 0]); // compression
        out.extend([0xff, 0xff]); // extensions length, unused
        out.extend([0x0a, 0x0a, 0, 1, 0]); // an unrelated extension first
        let len = host.len() as u8;
        out.extend([0, 0, 0, len + 5, 0, len + 3, 0, 0, len]);
        out.extend(host.bytes());
        out
    }

    #[test]
    fn reads_server_name() {
        let data = hello("api.example.com");
        assert_eq!(server_name(&data).as_deref(), Some("api.example.com"));
        assert_eq!(server_name(&data[..data.len() - 1]), None);
        assert_eq!(server_name(&data[..20]), None);
    }

    #[test]
    fn reads_dns_answers() {
        let mut data = vec![0, 7, 0x81, 0x80, 0, 1, 0, 3, 0, 0, 0, 0];
        data.extend(b"\x03www\x07example\x03com\x00\x00\x01\x00\x01");
        data.extend(b"\xc0\x0c\x00\x05\x00\x01\x00\x00\x00\x3c\x00\x02\xc0\x10");
        data.extend(b"\xc0\x10\x00\x01\x00\x01\x00\x00\x00\x3c\x00\x04\x01\x02\x03\x04");
        data.extend(b"\xc0\x10\x00\x01\x00\x01\x00");
        let answer = parse_answer(&data).unwrap();
        assert_eq!(answer.name, "www.example.com");
        assert_eq!(answer.rcode, 0);
        assert_eq!(
            answer.addresses.into_iter().map(ip).collect::<Vec<_>>(),
            [Ipv4Addr::new(1, 2, 3, 4)]
        );
        data[3] = 0x83;
        assert_eq!(parse_answer(&data).unwrap().rcode, 3);
        assert!(parse_answer(&data[..14]).is_none());
    }

    #[test]
    fn finds_registrable_domains() {
        for (host, domain) in [
            ("api.anthropic.com", Some("anthropic.com")),
            ("anthropic.com.", Some("anthropic.com")),
            ("shop.example.co.uk", Some("example.co.uk")),
            ("co.uk", Some("co.uk")),
            ("4.3.2.1.in-addr.arpa", Some("arpa")),
            ("printer", Some("local")),
            ("192.168.0.1", None),
            ("a..b", None),
            ("evil\"}.com", None),
        ] {
            assert_eq!(registrable(host), domain, "{host}");
        }
    }

    #[test]
    fn folds_domains_over_the_cap() {
        let mut domains = Domains::default();
        for i in 0..MAX_DOMAINS {
            assert_ne!(&*domains.get(&format!("d{i}.com")), OTHER);
        }
        assert_eq!(&*domains.get("late.com"), OTHER);
        assert_eq!(&*domains.get("WWW.d3.com"), "d3.com");
    }

    #[test]
    fn labels_what_has_no_name() {
        assert_eq!(unnamed(Ipv4Addr::new(162, 159, 197, 2)), WARP);
        assert_eq!(unnamed(Ipv4Addr::new(162, 159, 140, 220)), UNNAMED);
    }
}
