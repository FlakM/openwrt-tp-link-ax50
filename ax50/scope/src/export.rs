//! Prometheus exporter: one request at a time, metrics read from the eBPF maps on each scrape.

use std::{
    collections::HashMap,
    fmt::Write as _,
    hash::Hash,
    io::{ErrorKind, Read, Write},
    net::{TcpListener, TcpStream},
    sync::atomic::Ordering,
    thread::sleep,
    time::Duration,
};

use anyhow::{Context, Result};
use aya::{
    Ebpf,
    maps::{Array, MapData},
};

use crate::{
    STOP,
    clients::Clients,
    leg,
    names::{self, Names},
    probe::{self, Hook::Tracepoint},
    types::*,
};

/// Log2 buckets exported as histogram bounds: 256 us to 4.2 s.
const BOUNDS: std::ops::RangeInclusive<usize> = 7..=21;

/// Ports worth their own series; the rest is "other" to keep the series count fixed.
const KNOCK_PORTS: [u32; 16] = [
    21, 22, 23, 25, 80, 443, 445, 1433, 3306, 3389, 5060, 5432, 5555, 5900, 8080, 8443,
];

type Field = fn(&SynVal) -> u64;

struct Exporter {
    names: Names,
    drops: Ebpf,
    dns: Ebpf,
    rtt: Ebpf,
    clients: Clients,
    dropped: Totals<DropKey, (u32, u32)>,
    knocks: Totals<u32, Option<u32>>,
}

/// Monotonic totals per label from map counters that LRU eviction can reset.
struct Totals<K, L> {
    seen: HashMap<K, u64>,
    totals: HashMap<L, u64>,
}

impl<K: Eq + Hash, L: Eq + Hash> Totals<K, L> {
    fn new() -> Self {
        Self {
            seen: HashMap::new(),
            totals: HashMap::new(),
        }
    }

    fn update(&mut self, counters: impl Iterator<Item = (K, u64)>, label: impl Fn(&K) -> L) {
        let mut seen = HashMap::new();
        for (key, count) in counters {
            let before = self.seen.get(&key).copied().unwrap_or(0);
            // Smaller than before: evicted and started again.
            let new = count.checked_sub(before).unwrap_or(count);
            *self.totals.entry(label(&key)).or_default() += new;
            seen.insert(key, count);
        }
        self.seen = seen;
    }
}

pub fn serve(address: &str, drops: Ebpf, dns: Ebpf, clients: Clients) -> Result<()> {
    let hooks = [Tracepoint("on_tcp", "net", "netif_receive_skb")];
    let mut exporter = Exporter {
        names: Names::reasons_only()?,
        drops,
        dns,
        rtt: probe::load(probe::RTT, None, &hooks)?,
        clients,
        dropped: Totals::new(),
        knocks: Totals::new(),
    };
    let listener = TcpListener::bind(address).with_context(|| format!("listening on {address}"))?;
    // accept() would restart after a signal, so poll for the stop flag instead.
    listener.set_nonblocking(true)?;
    eprintln!("serving http://{address}/metrics");
    while !STOP.load(Ordering::Relaxed) {
        exporter.clients.poll()?;
        match listener.accept() {
            Ok((stream, _)) => {
                let body = exporter.render()?;
                // A client that hangs up only loses its own scrape.
                let _ = respond(stream, &body);
            }
            Err(error) if error.kind() == ErrorKind::WouldBlock => {
                sleep(Duration::from_millis(100));
            }
            Err(error) => return Err(error).context("accepting a connection"),
        }
    }
    Ok(())
}

fn respond(mut stream: TcpStream, body: &str) -> std::io::Result<()> {
    stream.set_nonblocking(false)?;
    stream.set_read_timeout(Some(Duration::from_secs(1)))?;
    stream.set_write_timeout(Some(Duration::from_secs(2)))?;
    let _ = stream.read(&mut [0; 2048])?;
    write!(
        stream,
        "HTTP/1.1 200 OK\r\nContent-Type: text/plain; version=0.0.4\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len(),
    )
}

impl Exporter {
    fn render(&mut self) -> Result<String> {
        let mut out = String::new();
        self.handshakes(&mut out)?;
        self.dns(&mut out)?;
        self.dropped(&mut out)?;
        self.knocks(&mut out)?;
        self.clients.render(&mut out)?;
        Ok(out)
    }

    fn handshakes(&self, out: &mut String) -> Result<()> {
        let mut internet = Histogram::default();
        let mut clients = Vec::new();
        for (key, val) in probe::entries::<RttKey, RttVal>(&self.rtt, "rtt")? {
            if key.side == 0 {
                internet.add(&val.bucket, val.sum_us);
            } else {
                let mut lan = Histogram::default();
                lan.add(&val.bucket, val.sum_us);
                clients.push((ip(key.client), lan));
            }
        }
        let name = "ax50_tcp_internet_rtt_seconds";
        header(
            out,
            name,
            "histogram",
            "SYN to SYN-ACK of real connections, measured at the router",
        );
        internet.write(out, name, "");
        let name = "ax50_tcp_client_rtt_seconds";
        header(
            out,
            name,
            "histogram",
            "SYN-ACK to ACK: router to client and back",
        );
        for (client, histogram) in clients {
            histogram.write(out, name, &format!("ip=\"{client}\""));
        }
        let syns = probe::entries::<u32, SynVal>(&self.rtt, "syns")?;
        let counters: [(&str, &str, Field); 3] = [
            (
                "ax50_tcp_connects_total",
                "Connections opened through the router",
                |v| v.syns,
            ),
            ("ax50_tcp_syn_retries_total", "Retransmitted SYNs", |v| {
                v.retries
            }),
            ("ax50_tcp_handshakes_total", "Completed handshakes", |v| {
                v.done
            }),
        ];
        for (name, help, value) in counters {
            header(out, name, "counter", help);
            for (client, val) in &syns {
                let _ = writeln!(out, "{name}{{ip=\"{}\"}} {}", ip(*client), value(val));
            }
        }
        Ok(())
    }

    fn dns(&self, out: &mut String) -> Result<()> {
        let map = self.dns.map("dns_hist").context("no map dns_hist")?;
        let counts: Array<&MapData, u64> = map.try_into()?;
        let name = "ax50_dns_latency_seconds";
        header(
            out,
            name,
            "histogram",
            "DNS query to answer; the sum is estimated from the buckets",
        );
        for side in 0..2 {
            let buckets: Vec<u64> = (0..32)
                .map(|bucket| counts.get(&(side * 32 + bucket), 0))
                .collect::<Result<_, _>>()?;
            let estimate = buckets
                .iter()
                .enumerate()
                .map(|(i, n)| n * (3 << i) / 2)
                .sum();
            let mut histogram = Histogram::default();
            histogram.add(&buckets, estimate);
            histogram.write(out, name, &format!("leg=\"{}\"", leg(side)));
        }
        Ok(())
    }

    fn dropped(&mut self, out: &mut String) -> Result<()> {
        let rows = probe::entries::<DropKey, DropVal>(&self.drops, "drops")?;
        let rows = rows.into_iter().map(|(key, val)| (key, val.count));
        self.dropped.update(rows, |key| (key.reason, key.iif));
        let name = "ax50_kernel_drops_total";
        header(
            out,
            name,
            "counter",
            "Packets dropped on the CPU path by reason",
        );
        for ((reason, iif), total) in &self.dropped.totals {
            let (reason, device) = (self.names.reason(*reason), names::interface(*iif));
            let _ = writeln!(
                out,
                "{name}{{reason=\"{reason}\",device=\"{device}\"}} {total}"
            );
        }
        Ok(())
    }

    fn knocks(&mut self, out: &mut String) -> Result<()> {
        let rows = probe::entries::<u32, u64>(&self.rtt, "knocks")?;
        self.knocks.update(rows.into_iter(), |port| {
            KNOCK_PORTS.contains(port).then_some(*port)
        });
        let name = "ax50_wan_knocks_total";
        header(
            out,
            name,
            "counter",
            "Unsolicited TCP SYNs from the internet by port",
        );
        for (port, total) in &self.knocks.totals {
            let port = port.map_or("other".into(), |port| port.to_string());
            let _ = writeln!(out, "{name}{{port=\"{port}\"}} {total}");
        }
        Ok(())
    }
}

/// Counts per log2(usec) bucket; bucket i holds values below 2^(i + 1) us.
#[derive(Default)]
struct Histogram {
    buckets: [u64; 32],
    sum_us: u64,
}

impl Histogram {
    fn add(&mut self, buckets: &[u64], sum_us: u64) {
        for (total, count) in self.buckets.iter_mut().zip(buckets) {
            *total += count;
        }
        self.sum_us += sum_us;
    }

    fn write(&self, out: &mut String, name: &str, labels: &str) {
        let comma = if labels.is_empty() { "" } else { "," };
        for bound in BOUNDS {
            let below: u64 = self.buckets[..=bound].iter().sum();
            let le = (2u64 << bound) as f64 / 1e6;
            let _ = writeln!(out, "{name}_bucket{{{labels}{comma}le=\"{le}\"}} {below}");
        }
        let count: u64 = self.buckets.iter().sum();
        let _ = writeln!(out, "{name}_bucket{{{labels}{comma}le=\"+Inf\"}} {count}");
        let _ = writeln!(out, "{name}_sum{{{labels}}} {}", self.sum_us as f64 / 1e6);
        let _ = writeln!(out, "{name}_count{{{labels}}} {count}");
    }
}

pub fn header(out: &mut String, name: &str, kind: &str, help: &str) {
    let _ = writeln!(out, "# HELP {name} {help}\n# TYPE {name} {kind}");
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn totals_survive_eviction() {
        let mut totals = Totals::new();
        for count in [5, 9, 2] {
            totals.update([(1u32, count)].into_iter(), |_| ());
        }
        totals.update([].into_iter(), |_| ());
        totals.update([(1, 3)].into_iter(), |_| ());
        assert_eq!(totals.totals[&()], 14);
    }

    #[test]
    fn writes_cumulative_buckets() {
        let mut histogram = Histogram::default();
        let mut buckets = [0; 24];
        (buckets[0], buckets[9], buckets[23]) = (1, 2, 4);
        histogram.add(&buckets, 1_500_000);
        let mut out = String::new();
        histogram.write(&mut out, "x", "ip=\"a\"");
        assert!(out.starts_with("x_bucket{ip=\"a\",le=\"0.000256\"} 1\n"));
        assert!(out.contains("le=\"0.001024\"} 3\n"));
        assert!(out.contains("le=\"4.194304\"} 3\n"));
        assert!(out.contains("le=\"+Inf\"} 7\n"));
        assert!(out.ends_with("x_sum{ip=\"a\"} 1.5\nx_count{ip=\"a\"} 7\n"));
    }
}
