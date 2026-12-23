//! Kernel symbol, drop reason and interface names, read on the running router.

use std::{collections::HashMap, fs, ops::Range};

use anyhow::{Context, Result, ensure};

const SOFTIRQS: [&str; 10] = [
    "HI", "TIMER", "NET_TX", "NET_RX", "BLOCK", "IRQ_POLL", "TASKLET", "SCHED", "HRTIMER", "RCU",
];

pub struct Names {
    symbols: Vec<(u32, String)>,
    /// Modules are stripped, so their symbols only cover exported functions.
    modules: Vec<(Range<u32>, String)>,
    reasons: HashMap<u32, String>,
}

impl Names {
    pub fn load() -> Result<Self> {
        let kallsyms = fs::read_to_string("/proc/kallsyms").context("reading /proc/kallsyms")?;
        let mut symbols: Vec<_> = kallsyms.lines().filter_map(parse_symbol).collect();
        symbols.sort_by_key(|(addr, _)| *addr);
        let modules = fs::read_to_string("/proc/modules").context("reading /proc/modules")?;
        Ok(Self {
            symbols,
            modules: modules.lines().filter_map(parse_module).collect(),
            ..Self::reasons_only()?
        })
    }

    /// Without the symbol table, which costs a few MB in a long-running process.
    pub fn reasons_only() -> Result<Self> {
        let format = fs::read_to_string("/sys/kernel/tracing/events/skb/kfree_skb/format")
            .context("reading the kfree_skb format (is tracefs mounted?)")?;
        Ok(Self {
            symbols: Vec::new(),
            modules: Vec::new(),
            reasons: parse_reasons(&format),
        })
    }

    pub fn symbol(&self, addr: u32) -> String {
        let module = self.modules.iter().find(|(range, _)| range.contains(&addr));
        let start = module.map_or(0, |(range, _)| range.start);
        let next = self.symbols.partition_point(|(a, _)| *a <= addr);
        let symbol = next.checked_sub(1).map(|i| &self.symbols[i]);
        match (symbol.filter(|(base, _)| *base >= start), module) {
            (Some((base, name)), None) => format!("{name}+{:#x}", addr - base),
            (Some((base, name)), Some((_, module))) => {
                format!("{name}+{:#x} [{module}]", addr - base)
            }
            (None, Some((_, module))) => format!("{:#x} [{module}]", addr - start),
            (None, None) => format!("{addr:#x}"),
        }
    }

    pub fn reason(&self, reason: u32) -> String {
        self.reasons
            .get(&reason)
            .cloned()
            .unwrap_or_else(|| format!("reason {reason}"))
    }
}

/// The eBPF objects contain struct offsets of one kernel build; refuse to run on another.
pub fn check_kernel() -> Result<()> {
    let kallsyms = fs::read_to_string("/proc/kallsyms").context("reading /proc/kallsyms")?;
    for symbol in env!("AX50_KERNEL_SYMS").split(',') {
        let (addr, name) = symbol.split_once(':').context("bad AX50_KERNEL_SYMS")?;
        let expected = format!("{addr} T {name}");
        ensure!(
            kallsyms.lines().any(|line| line == expected),
            "built for another kernel: {name} is not at {addr}"
        );
    }
    Ok(())
}

pub fn softirq(vec: u32) -> &'static str {
    SOFTIRQS.get(vec as usize).copied().unwrap_or("?")
}

pub fn interface(index: u32) -> String {
    let mut buf = [0u8; libc::IF_NAMESIZE];
    // SAFETY: buf holds IF_NAMESIZE bytes, as if_indextoname requires.
    let ptr = unsafe { libc::if_indextoname(index, buf.as_mut_ptr().cast()) };
    if ptr.is_null() {
        return if index == 0 {
            "-".into()
        } else {
            format!("if{index}")
        };
    }
    c_string(&buf)
}

pub fn c_string(bytes: &[u8]) -> String {
    let end = bytes.iter().position(|b| *b == 0).unwrap_or(bytes.len());
    String::from_utf8_lossy(&bytes[..end]).into_owned()
}

/// Decodes length-prefixed DNS labels; a name cut off by the capture ends in "..".
pub fn dns_name(wire: &[u8]) -> String {
    let mut name = String::new();
    let mut rest = wire;
    while let Some((&len, tail)) = rest.split_first() {
        let len = usize::from(len);
        if len == 0 {
            return if name.is_empty() { ".".into() } else { name };
        }
        if !name.is_empty() {
            name.push('.');
        }
        let label = &tail[..len.min(tail.len())];
        name.extend(label.iter().map(|b| {
            if b.is_ascii_graphic() {
                *b as char
            } else {
                '?'
            }
        }));
        rest = &tail[label.len()..];
    }
    name + ".."
}

fn parse_symbol(line: &str) -> Option<(u32, String)> {
    let mut parts = line.split_whitespace();
    let addr = u32::from_str_radix(parts.next()?, 16).ok()?;
    let kind = parts.next()?;
    let name = parts.next()?;
    kind.eq_ignore_ascii_case("t")
        .then(|| (addr, name.to_owned()))
}

fn parse_module(line: &str) -> Option<(Range<u32>, String)> {
    let mut parts = line.split_whitespace();
    let name = parts.next()?;
    let size: u32 = parts.next()?.parse().ok()?;
    let addr = parts.find_map(|part| part.strip_prefix("0x"))?;
    let start = u32::from_str_radix(addr, 16).ok()?;
    Some((start..start.checked_add(size)?, name.to_owned()))
}

fn parse_reasons(format: &str) -> HashMap<u32, String> {
    let Some((_, list)) = format.split_once("REC->reason,") else {
        return HashMap::new();
    };
    list.split('{')
        .filter_map(|entry| {
            let (value, rest) = entry.split_once(',')?;
            let name = rest.split('"').nth(1)?;
            Some((value.trim().parse().ok()?, name.to_owned()))
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn decodes_dns_names() {
        assert_eq!(
            dns_name(b"\x03www\x07example\x03com\x00\x00\x01"),
            "www.example.com"
        );
        assert_eq!(dns_name(b"\x00\x00\x02"), ".");
        assert_eq!(dns_name(b"\x03www\x07exam"), "www.exam..");
    }

    #[test]
    fn parses_drop_reasons() {
        let format = r#"print fmt: "...", REC->location, __print_symbolic(REC->reason, { 2, "NOT_SPECIFIED" }, { 12, "NETFILTER_DROP" })"#;
        let reasons = parse_reasons(format);
        assert_eq!(reasons[&2], "NOT_SPECIFIED");
        assert_eq!(reasons[&12], "NETFILTER_DROP");
    }

    #[test]
    fn parses_modules() {
        let line = "ppp_generic 45056 6 pppoe,ppp_async, Live 0x65470000";
        assert_eq!(
            parse_module(line),
            Some((0x6547_0000..0x6547_b000, "ppp_generic".into()))
        );
    }

    #[test]
    fn resolves_symbols() {
        let names = Names {
            symbols: vec![(0x100, "a".into()), (0x200, "b".into())],
            modules: vec![(0x180..0x300, "m".into()), (0x300..0x400, "n".into())],
            reasons: HashMap::new(),
        };
        assert_eq!(names.symbol(0x110), "a+0x10");
        assert_eq!(names.symbol(0x190), "0x10 [m]");
        assert_eq!(names.symbol(0x204), "b+0x4 [m]");
        assert_eq!(names.symbol(0x304), "0x4 [n]");
        assert_eq!(names.symbol(0x10), "0x10");
    }
}
