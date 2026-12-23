//! eBPF diagnostics for the Archer AX50: runs the programs in ax50/bpf and prints readable results.

mod clients;
mod export;
mod names;
mod probe;
mod types;

use std::{
    collections::HashMap,
    env,
    ffi::CString,
    fs,
    io::{Write, stdout},
    net::Ipv4Addr,
    process,
    sync::atomic::{AtomicBool, Ordering},
    thread::sleep,
    time::{Duration, Instant},
};

use anyhow::{Context, Result, bail};
use aya::{
    Ebpf,
    maps::{Array, MapData},
};

use names::Names;
use probe::Hook::{Kprobe, Tracepoint};
use types::*;

const USAGE: &str = "\
ax50-scope <command> [-s seconds] [-n rows] [--slow-ms ms] [--min-drops n] [--syslog]
           [--listen address:port] [--client-domains] [--clients address,...] [--pae-probes]
  drops    packets dropped by the kernel: reason, code location, last flow
  flows    busiest flows on the CPU path, with their conntrack offload state
  dns      query latency from clients and to upstream, slow and unanswered queries
  stalls   long softirq runs and work items
  watch    drops, slow DNS, stalls and refused hardware NAT sessions as they happen
  export   Prometheus metrics over HTTP until stopped: latency of real connections, DNS, drops
           --client-domains adds domains, but only for the devices in --clients
watch reports a kind of drop from 500 packets in 5 s (--min-drops); less is broadcast and scan noise
-s 0 runs watch until interrupted; --syslog also sends watch events to the system log
--pae-probes adds refused sessions to watch and offloaded packets to export, by probing the
hardware NAT driver: that has crashed the kernel after hours, so use it for minutes at most";

const WATCH_PERIOD: Duration = Duration::from_secs(5);
const MAX_LINES_PER_PERIOD: usize = 10;
const DNS_TIMEOUT_NS: u64 = 2_000_000_000;

static STOP: AtomicBool = AtomicBool::new(false);

struct Options {
    command: String,
    duration: Duration,
    rows: usize,
    slow: Option<Duration>,
    min_drops: u64,
    syslog: bool,
    listen: String,
    client_domains: bool,
    clients: Vec<Ipv4Addr>,
    pae_probes: bool,
}

impl Options {
    fn parse(mut args: impl Iterator<Item = String>) -> Result<Self> {
        let mut options = Self {
            command: args.next().context(USAGE)?,
            duration: Duration::from_secs(10),
            rows: 15,
            slow: None,
            min_drops: 500,
            syslog: false,
            listen: "192.168.0.1:9101".into(),
            client_domains: false,
            clients: clients::DEFAULT.to_vec(),
            pae_probes: false,
        };
        while let Some(arg) = args.next() {
            let mut number = || -> Result<u64> {
                let value = args
                    .next()
                    .with_context(|| format!("{arg} needs a value"))?;
                value
                    .parse()
                    .with_context(|| format!("bad value for {arg}: {value}"))
            };
            match arg.as_str() {
                "-s" => options.duration = Duration::from_secs(number()?),
                "-n" => options.rows = number()?.try_into()?,
                "--slow-ms" => options.slow = Some(Duration::from_millis(number()?)),
                "--min-drops" => options.min_drops = number()?,
                "--listen" => options.listen = args.next().context("--listen needs a value")?,
                "--client-domains" => options.client_domains = true,
                "--clients" => {
                    let list = args.next().context("--clients needs a value")?;
                    options.clients = list
                        .split(',')
                        .map(str::parse)
                        .collect::<Result<_, _>>()
                        .with_context(|| format!("bad value for --clients: {list}"))?;
                }
                "--syslog" => options.syslog = true,
                "--pae-probes" => options.pae_probes = true,
                _ => bail!("unknown option {arg}\n{USAGE}"),
            }
        }
        Ok(options)
    }

    fn slow_ns(&self, default_ms: u64) -> Option<u64> {
        let slow = self.slow.unwrap_or(Duration::from_millis(default_ms));
        Some(slow.as_nanos() as u64)
    }
}

extern "C" fn on_signal(_: libc::c_int) {
    STOP.store(true, Ordering::Relaxed);
}

fn main() {
    if let Err(error) = run() {
        eprintln!("ax50-scope: {error:#}");
        process::exit(1);
    }
}

fn run() -> Result<()> {
    let options = Options::parse(env::args().skip(1))?;
    for signal in [libc::SIGINT, libc::SIGTERM, libc::SIGHUP] {
        // SAFETY: the handler only stores to an atomic.
        unsafe { libc::signal(signal, on_signal as *const () as libc::sighandler_t) };
    }
    names::check_kernel()?;
    match options.command.as_str() {
        "drops" => drops(&options),
        "flows" => flows(&options),
        "dns" => dns(&options),
        "stalls" => stalls(&options),
        "watch" => watch(&options),
        "export" => {
            let named: &[Ipv4Addr] = if options.client_domains {
                &options.clients
            } else {
                &[]
            };
            let clients = clients::Clients::load(named, options.pae_probes)?;
            export::serve(&options.listen, load_drops()?, load_dns(&options)?, clients)
        }
        other => bail!("unknown command {other}\n{USAGE}"),
    }
}

/// Sleeps for `duration`, or less when a signal arrives.
fn wait(duration: Duration) {
    let end = Instant::now() + duration;
    while !STOP.load(Ordering::Relaxed) {
        let left = end.saturating_duration_since(Instant::now());
        if left.is_zero() {
            break;
        }
        sleep(left.min(Duration::from_millis(200)));
    }
}

fn load_drops() -> Result<Ebpf> {
    probe::load(
        probe::DROPS,
        None,
        &[Tracepoint("on_drop", "skb", "kfree_skb")],
    )
}

fn load_dns(options: &Options) -> Result<Ebpf> {
    let hooks = [
        Tracepoint("on_dns_rx", "net", "netif_receive_skb"),
        Tracepoint("on_dns_tx", "net", "net_dev_queue"),
    ];
    probe::load(probe::DNS, options.slow_ns(200), &hooks)
}

fn load_stalls(options: &Options) -> Result<Ebpf> {
    let hooks = [
        Tracepoint("on_softirq", "irq", "softirq_entry"),
        Tracepoint("on_softirq_exit", "irq", "softirq_exit"),
        Tracepoint("on_work", "workqueue", "workqueue_execute_start"),
        Tracepoint("on_work_end", "workqueue", "workqueue_execute_end"),
    ];
    probe::load(probe::STALLS, options.slow_ns(5), &hooks)
}

fn drop_text(names: &Names, key: &DropKey, last: &Flow) -> String {
    format!(
        "{} at {} in={} proto={:#06x} last: {last}",
        names.reason(key.reason),
        names.symbol(key.location),
        names::interface(key.iif),
        key.protocol,
    )
}

fn slow_dns_text(slow: &DnsSlow) -> String {
    format!(
        "{} ms {} {} > {} {}",
        slow.usec / 1000,
        leg(slow.query.leg),
        ip(slow.key.client),
        ip(slow.key.server),
        names::dns_name(&slow.query.name),
    )
}

fn stall_text(names: &Names, stall: &Stall) -> String {
    let what = match stall.kind {
        0 => format!("softirq {}", names::softirq(stall.what)),
        _ => format!("work {}", names.symbol(stall.what)),
    };
    format!(
        "{:.1} ms cpu{} {what}",
        f64::from(stall.usec) / 1000.0,
        stall.cpu
    )
}

fn leg(leg: u32) -> &'static str {
    if leg == 0 { "client" } else { "upstream" }
}

fn drops(options: &Options) -> Result<()> {
    let names = Names::load()?;
    let bpf = load_drops()?;
    wait(options.duration);
    let mut rows = probe::entries::<DropKey, DropVal>(&bpf, "drops")?;
    rows.sort_by_key(|(_, val)| std::cmp::Reverse(val.count));
    println!("{:>8}  drop", "packets");
    for (key, val) in rows.iter().take(options.rows) {
        println!("{:>8}  {}", val.count, drop_text(&names, key, &val.last));
    }
    Ok(())
}

fn flows(options: &Options) -> Result<()> {
    let bpf = probe::load(
        probe::FLOWS,
        None,
        &[Tracepoint("on_rx", "net", "netif_receive_skb")],
    )?;
    let start = Instant::now();
    wait(options.duration);
    let secs = start.elapsed().as_secs_f64();
    let mut rows = probe::entries::<FlowKey, FlowVal>(&bpf, "flows")?;
    drop(bpf);
    let states = conntrack_states()?;
    rows.sort_by_key(|(_, val)| std::cmp::Reverse(val.packets));
    let packets: u64 = rows.iter().map(|(_, val)| val.packets).sum();
    println!(
        "{} flows, {:.0} packets/s on the CPU path",
        rows.len(),
        packets as f64 / secs
    );
    println!(
        "{:>8} {:>9}  {:<8} {:<10} flow",
        "pkt/s", "kbit/s", "in", "offload"
    );
    for (key, val) in rows.iter().take(options.rows) {
        println!(
            "{:>8.1} {:>9.1}  {:<8} {:<10} {}",
            val.packets as f64 / secs,
            val.bytes as f64 * 8.0 / 1000.0 / secs,
            names::c_string(&key.dev),
            states.get(&key.flow).copied().unwrap_or("untracked"),
            key.flow,
        );
    }
    Ok(())
}

/// Offload state of every tracked IPv4 flow, keyed by each direction's tuple.
fn conntrack_states() -> Result<HashMap<Flow, &'static str>> {
    let table = fs::read_to_string("/proc/net/nf_conntrack").context("reading conntrack")?;
    Ok(table.lines().flat_map(conntrack_line).collect())
}

fn conntrack_line(line: &str) -> Vec<(Flow, &'static str)> {
    let state = if line.contains("[HW_OFFLOAD]") {
        "hw"
    } else if line.contains("[OFFLOAD]") {
        "sw"
    } else {
        "none"
    };
    let Some(proto) = line.split_whitespace().nth(3).and_then(|p| p.parse().ok()) else {
        return Vec::new();
    };
    let values = |name: &str| -> Vec<&str> {
        line.split_whitespace()
            .filter_map(|field| field.strip_prefix(name)?.strip_prefix('='))
            .collect()
    };
    let address = |text: &str| -> Option<u32> {
        let addr: std::net::Ipv4Addr = text.parse().ok()?;
        Some(u32::from_ne_bytes(addr.octets()))
    };
    let (src, dst, sport, dport) = (
        values("src"),
        values("dst"),
        values("sport"),
        values("dport"),
    );
    (0..src.len().min(dst.len()))
        .filter_map(|i| {
            let port = |ports: &[&str]| ports.get(i).and_then(|p| p.parse().ok()).unwrap_or(0);
            let flow = Flow {
                saddr: address(src[i])?,
                daddr: address(dst[i])?,
                sport: port(&sport),
                dport: port(&dport),
                proto,
                pad: [0; 3],
            };
            Some((flow, state))
        })
        .collect()
}

fn dns(options: &Options) -> Result<()> {
    let mut bpf = load_dns(options)?;
    let mut slow = Vec::new();
    let end = Instant::now() + options.duration;
    while Instant::now() < end && !STOP.load(Ordering::Relaxed) {
        wait(Duration::from_secs(1).min(end.saturating_duration_since(Instant::now())));
        slow.extend(probe::drain::<DnsSlow>(&mut bpf, "slow")?);
    }
    let hist: Array<&MapData, u64> = bpf.map("dns_hist").context("no map dns_hist")?.try_into()?;
    for side in 0..2 {
        let counts: Vec<u64> = (0..32)
            .map(|bucket| hist.get(&(side * 32 + bucket), 0))
            .collect::<Result<_, _>>()?;
        println!("{}: {} answers", leg(side), counts.iter().sum::<u64>());
        for (bucket, count) in counts.iter().enumerate().filter(|(_, count)| **count > 0) {
            println!(
                "  < {:>10.3} ms {count:>6}",
                (2u64 << bucket) as f64 / 1000.0
            );
        }
    }
    slow.sort_by_key(|slow| std::cmp::Reverse(slow.usec));
    println!("slow answers: {}", slow.len());
    for slow in slow.iter().take(options.rows) {
        println!("  {}", slow_dns_text(slow));
    }
    let unanswered = unanswered(&bpf)?;
    println!("no answer after 2 s: {}", unanswered.len());
    for (key, query) in unanswered.iter().take(options.rows) {
        println!("  {}", unanswered_text(key, query));
    }
    Ok(())
}

fn unanswered(bpf: &Ebpf) -> Result<Vec<(DnsKey, DnsQuery)>> {
    let now = monotonic_ns();
    let mut rows = probe::entries::<DnsKey, DnsQuery>(bpf, "pending")?;
    rows.retain(|(_, query)| now.saturating_sub(query.ts) > DNS_TIMEOUT_NS);
    Ok(rows)
}

fn unanswered_text(key: &DnsKey, query: &DnsQuery) -> String {
    format!(
        "{} {} > {} {}",
        leg(query.leg),
        ip(key.client),
        ip(key.server),
        names::dns_name(&query.name),
    )
}

/// The clock behind bpf_ktime_get_ns().
fn monotonic_ns() -> u64 {
    let mut ts = libc::timespec {
        tv_sec: 0,
        tv_nsec: 0,
    };
    // SAFETY: ts is a valid out pointer.
    unsafe { libc::clock_gettime(libc::CLOCK_MONOTONIC, &mut ts) };
    ts.tv_sec as u64 * 1_000_000_000 + ts.tv_nsec as u64
}

fn stalls(options: &Options) -> Result<()> {
    let names = Names::load()?;
    let mut bpf = load_stalls(options)?;
    wait(options.duration);
    let mut events = probe::drain::<Stall>(&mut bpf, "stalls")?;
    events.sort_by_key(|stall| std::cmp::Reverse(stall.usec));
    println!("long runs: {}", events.len());
    for stall in events.iter().take(options.rows) {
        println!("  {}", stall_text(&names, stall));
    }
    let mut work = probe::entries::<u32, WorkStat>(&bpf, "work_time")?;
    work.sort_by_key(|(_, stat)| std::cmp::Reverse(stat.total_ns));
    println!(
        "{:>8} {:>10} {:>9}  work item",
        "runs", "total ms", "max ms"
    );
    for (function, stat) in work.iter().take(options.rows) {
        println!(
            "{:>8} {:>10.2} {:>9.2}  {}",
            stat.runs,
            stat.total_ns as f64 / 1e6,
            stat.max_ns as f64 / 1e6,
            names.symbol(*function),
        );
    }
    Ok(())
}

struct Reporter {
    syslog: bool,
}

impl Reporter {
    fn new(syslog: bool) -> Self {
        if syslog {
            // SAFETY: the identifier is a static C string, as openlog keeps the pointer.
            unsafe { libc::openlog(c"ax50-scope".as_ptr(), 0, libc::LOG_DAEMON) };
        }
        Self { syslog }
    }

    fn report(&self, lines: &[String]) {
        let hidden = lines.len().saturating_sub(MAX_LINES_PER_PERIOD);
        for line in lines.iter().take(MAX_LINES_PER_PERIOD) {
            self.line(line);
        }
        if hidden > 0 {
            self.line(&format!("{hidden} more events in this period"));
        }
    }

    fn line(&self, line: &str) {
        // A closed pipe must not stop the syslog copy.
        let _ = writeln!(stdout(), "{line}");
        if self.syslog
            && let Ok(line) = CString::new(line)
        {
            // SAFETY: both pointers are valid C strings and the format takes one string.
            unsafe { libc::syslog(libc::LOG_WARNING, c"%s".as_ptr(), line.as_ptr()) };
        }
    }
}

fn watch(options: &Options) -> Result<()> {
    let names = Names::load()?;
    let reporter = Reporter::new(options.syslog);
    let drops = load_drops()?;
    let mut dns = load_dns(options)?;
    let mut stalls = load_stalls(options)?;
    let offload_hooks = [
        Kprobe("on_add", "grx500_pae_session_add"),
        Kprobe("on_add_ret", "grx500_pae_session_add"),
    ];
    let offload = options
        .pae_probes
        .then(|| probe::load(probe::OFFLOAD, None, &offload_hooks))
        .transpose()?;
    let mut seen_drops: HashMap<DropKey, u64> = HashMap::new();
    let mut seen_returns: HashMap<i32, u64> = HashMap::new();
    let mut last_unanswered = monotonic_ns();
    let end = (!options.duration.is_zero()).then(|| Instant::now() + options.duration);

    reporter.line("watching");
    while !STOP.load(Ordering::Relaxed) && end.is_none_or(|end| Instant::now() < end) {
        wait(WATCH_PERIOD);
        let mut lines = Vec::new();
        let returns = match &offload {
            Some(offload) => probe::entries::<i32, u64>(offload, "pae_ret")?,
            None => Vec::new(),
        };
        for (ret, count) in returns {
            let new = count.saturating_sub(seen_returns.insert(ret, count).unwrap_or(0));
            if ret != 0 && new > 0 {
                lines.push(format!("offload: {new} sessions refused, error {ret}"));
            }
        }
        for stall in probe::drain::<Stall>(&mut stalls, "stalls")? {
            lines.push(format!("stall: {}", stall_text(&names, &stall)));
        }
        for slow in probe::drain::<DnsSlow>(&mut dns, "slow")? {
            lines.push(format!("dns slow: {}", slow_dns_text(&slow)));
        }
        let now = monotonic_ns();
        for (key, query) in unanswered(&dns)? {
            if query.ts + DNS_TIMEOUT_NS > last_unanswered {
                lines.push(format!("dns no answer: {}", unanswered_text(&key, &query)));
            }
        }
        last_unanswered = now;
        let mut dropped: Vec<_> = probe::entries::<DropKey, DropVal>(&drops, "drops")?
            .into_iter()
            .map(|(key, val)| {
                let seen = seen_drops.insert(key, val.count).unwrap_or(0);
                (
                    val.count.checked_sub(seen).unwrap_or(val.count),
                    key,
                    val.last,
                )
            })
            .filter(|(new, ..)| *new >= options.min_drops.max(1))
            .collect();
        dropped.sort_by_key(|(new, ..)| std::cmp::Reverse(*new));
        lines.extend(
            dropped
                .iter()
                .map(|(new, key, last)| format!("drop: {new}x {}", drop_text(&names, key, last))),
        );
        reporter.report(&lines);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_conntrack_tuples() {
        let line = "ipv4     2 tcp      6 src=192.168.0.2 dst=1.1.1.1 sport=50000 dport=443 packets=7 bytes=1 src=1.1.1.1 dst=10.0.0.1 sport=443 dport=50000 packets=5 bytes=1 [HW_OFFLOAD] mark=0 zone=0 use=3";
        let states = conntrack_line(line);
        assert_eq!(states.len(), 2);
        assert_eq!(states[0].1, "hw");
        assert_eq!(
            states[0].0.to_string(),
            "tcp 192.168.0.2:50000 > 1.1.1.1:443"
        );
        assert_eq!(states[1].0.to_string(), "tcp 1.1.1.1:443 > 10.0.0.1:50000");
    }
}
