//! Map layouts shared with ax50/bpf/*.bpf.c.

use std::{fmt, net::Ipv4Addr};

use aya::Pod;

macro_rules! pod {
    ($($t:ty),*) => { $(
        // SAFETY: repr(C), integers only, no implicit padding, any bit pattern is valid.
        unsafe impl Pod for $t {}
    )* };
}

#[repr(C)]
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct Flow {
    pub saddr: u32,
    pub daddr: u32,
    pub sport: u16,
    pub dport: u16,
    pub proto: u8,
    pub pad: [u8; 3],
}

impl fmt::Display for Flow {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let (src, dst) = (ip(self.saddr), ip(self.daddr));
        let (sport, dport) = (self.sport, self.dport);
        match i32::from(self.proto) {
            0 => write!(f, "-"),
            libc::IPPROTO_ICMP => write!(f, "icmp {src} > {dst}"),
            libc::IPPROTO_TCP => write!(f, "tcp {src}:{sport} > {dst}:{dport}"),
            libc::IPPROTO_UDP => write!(f, "udp {src}:{sport} > {dst}:{dport}"),
            proto => write!(f, "proto {proto} {src} > {dst}"),
        }
    }
}

pub fn ip(addr: u32) -> Ipv4Addr {
    Ipv4Addr::from(addr.to_ne_bytes())
}

#[repr(C)]
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct DropKey {
    pub reason: u32,
    pub location: u32,
    pub iif: u32,
    pub protocol: u32,
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct DropVal {
    pub count: u64,
    pub last: Flow,
}

#[repr(C)]
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct FlowKey {
    pub flow: Flow,
    pub dev: [u8; 8],
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct FlowVal {
    pub packets: u64,
    pub bytes: u64,
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct DnsKey {
    pub client: u32,
    pub server: u32,
    pub port: u16,
    pub id: u16,
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct DnsQuery {
    pub ts: u64,
    pub leg: u32,
    pub name: [u8; 44],
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct DnsSlow {
    pub key: DnsKey,
    pub usec: u32,
    pub query: DnsQuery,
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct Stall {
    pub kind: u32,
    pub what: u32,
    pub cpu: u32,
    pub usec: u32,
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct WorkStat {
    pub runs: u64,
    pub total_ns: u64,
    pub max_ns: u64,
}

#[repr(C)]
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct RttKey {
    pub client: u32,
    pub side: u32,
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct RttVal {
    pub sum_us: u64,
    pub bucket: [u64; 24],
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct SynVal {
    pub syns: u64,
    pub retries: u64,
    pub done: u64,
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct ClientQuery {
    pub ts: u64,
    pub name: [u8; 64],
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct DnsClient {
    pub queries: u64,
    pub ok: u64,
    pub nxdomain: u64,
    pub error: u64,
}

#[repr(C)]
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct DestKey {
    pub client: u32,
    pub server: u32,
    pub class: u8,
    pub proto: u8,
    pub pad: [u8; 2],
}

/// Counters in the order of `struct dest`.
pub type DestVal = [u64; 7];

#[repr(C)]
#[derive(Clone, Copy)]
pub struct ClientEvent {
    pub client: u32,
    pub server: u32,
    pub kind: u16,
    pub len: u16,
    pub data: [u8; 1440],
}

pod!(ClientQuery, DnsClient, DestKey, ClientEvent);
pod!(RttKey, RttVal, SynVal);
pod!(
    Flow, DropKey, DropVal, FlowKey, FlowVal, DnsKey, DnsQuery, DnsSlow, Stall, WorkStat
);

// Sizes clang gives the C structs; a mismatch would make every map read fail or lie.
const _: () = {
    assert!(size_of::<Flow>() == 16);
    assert!(size_of::<DropVal>() == 24);
    assert!(size_of::<FlowKey>() == 24);
    assert!(size_of::<DnsQuery>() == 56);
    assert!(size_of::<DnsSlow>() == 72);
    assert!(size_of::<ClientQuery>() == 72);
    assert!(size_of::<DestKey>() == 12);
    assert!(size_of::<ClientEvent>() == 1452);
};
