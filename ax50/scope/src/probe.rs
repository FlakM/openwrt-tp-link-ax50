//! Loads one of the embedded eBPF objects and attaches its programs.

use anyhow::{Context, Result, bail};
use aya::{
    Ebpf, EbpfLoader, Pod, include_bytes_aligned,
    maps::{HashMap, MapData, Queue},
    programs::{KProbe, Program, TracePoint},
};

pub static DROPS: &[u8] = include_bytes_aligned!(concat!(env!("AX50_BPF_DIR"), "/drops.o"));
pub static FLOWS: &[u8] = include_bytes_aligned!(concat!(env!("AX50_BPF_DIR"), "/flows.o"));
pub static DNS: &[u8] = include_bytes_aligned!(concat!(env!("AX50_BPF_DIR"), "/dns.o"));
pub static STALLS: &[u8] = include_bytes_aligned!(concat!(env!("AX50_BPF_DIR"), "/stalls.o"));
pub static RTT: &[u8] = include_bytes_aligned!(concat!(env!("AX50_BPF_DIR"), "/rtt.o"));
pub static CLIENTS: &[u8] = include_bytes_aligned!(concat!(env!("AX50_BPF_DIR"), "/clients.o"));
pub static OFFLOAD: &[u8] =
    include_bytes_aligned!(concat!(env!("AX50_BPF_DIR"), "/offload_path.o"));

pub enum Hook {
    Tracepoint(&'static str, &'static str, &'static str),
    /// Entry or return probe, decided by the section the program is in.
    Kprobe(&'static str, &'static str),
}

pub fn load(object: &[u8], slow_ns: Option<u64>, hooks: &[Hook]) -> Result<Ebpf> {
    let mut loader = EbpfLoader::new();
    if let Some(ns) = slow_ns.as_ref() {
        loader.override_global("slow_ns", ns, true);
    }
    let mut bpf = loader.load(object).context("loading the eBPF object")?;
    for hook in hooks {
        let (Hook::Tracepoint(name, ..) | Hook::Kprobe(name, _)) = hook;
        let program = bpf
            .program_mut(name)
            .with_context(|| format!("no program {name}"))?;
        attach(program, hook).with_context(|| format!("attaching {name}"))?;
    }
    Ok(bpf)
}

fn attach(program: &mut Program, hook: &Hook) -> Result<()> {
    match *hook {
        Hook::Tracepoint(_, group, event) => {
            let program: &mut TracePoint = program.try_into()?;
            program.load()?;
            program.attach(group, event)?;
        }
        Hook::Kprobe(_, function) => {
            let program: &mut KProbe = program.try_into()?;
            program.load()?;
            program.attach(function, 0)?;
        }
    }
    Ok(())
}

pub fn entries<K: Pod, V: Pod>(bpf: &Ebpf, name: &str) -> Result<Vec<(K, V)>> {
    let Some(map) = bpf.map(name) else {
        bail!("no map {name}")
    };
    let map: HashMap<&MapData, K, V> = map.try_into()?;
    // An entry may be evicted between listing its key and reading it.
    Ok(map.iter().filter_map(Result::ok).collect())
}

pub fn drain<V: Pod>(bpf: &mut Ebpf, name: &str) -> Result<Vec<V>> {
    let Some(map) = bpf.map_mut(name) else {
        bail!("no map {name}")
    };
    let mut queue: Queue<&mut MapData, V> = map.try_into()?;
    Ok(std::iter::from_fn(|| queue.pop(0).ok()).collect())
}
