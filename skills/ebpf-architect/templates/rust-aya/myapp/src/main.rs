// SPDX-License-Identifier: MIT OR GPL-2.0
//! Loader for the XDP firewall. Usage: sudo ./target/release/myapp --iface eth0 --block 203.0.113.7
use std::{net::Ipv4Addr, time::Duration};

use anyhow::Context as _;
use aya::{
    include_bytes_aligned,
    maps::{HashMap, PerCpuHashMap},
    programs::{Xdp, XdpFlags},
    Ebpf,
};
use clap::Parser;
use log::{info, warn};
use myapp_common::SrcStats;

#[derive(Debug, Parser)]
struct Opt {
    /// Interface to attach to
    #[clap(short, long, default_value = "eth0")]
    iface: String,
    /// IPv4 source to drop (repeatable)
    #[clap(short, long)]
    block: Vec<Ipv4Addr>,
    /// Use generic (SKB) mode: for veth, VMs, or drivers without native XDP
    #[clap(short, long)]
    skb_mode: bool,
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    let opt = Opt::parse();
    env_logger::init();

    // Kernels before 5.11 charge BPF memory to RLIMIT_MEMLOCK.
    let rlim = libc::rlimit { rlim_cur: libc::RLIM_INFINITY, rlim_max: libc::RLIM_INFINITY };
    if unsafe { libc::setrlimit(libc::RLIMIT_MEMLOCK, &rlim) } != 0 {
        warn!("could not raise RLIMIT_MEMLOCK");
    }

    // Built by `make ebpf` (cargo build --release in myapp-ebpf) before this crate compiles.
    let mut ebpf = Ebpf::load(include_bytes_aligned!(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../myapp-ebpf/target/bpfel-unknown-none/release/myapp"
    )))?;
    if let Err(e) = aya_log::EbpfLogger::init(&mut ebpf) {
        warn!("eBPF logger not active: {e}");
    }

    let program: &mut Xdp = ebpf.program_mut("xdp_fw").context("program xdp_fw not found")?.try_into()?;
    program.load()?;
    let flags = if opt.skb_mode { XdpFlags::SKB_MODE } else { XdpFlags::default() };
    program
        .attach(&opt.iface, flags)
        .with_context(|| format!("attach to {} failed (try --skb-mode)", opt.iface))?;

    let mut blocklist: HashMap<_, u32, u8> =
        HashMap::try_from(ebpf.take_map("BLOCKLIST").context("map BLOCKLIST not found")?)?;
    for ip in &opt.block {
        blocklist.insert(u32::from(*ip), 1, 0)?;
    }
    let stats: PerCpuHashMap<_, u32, SrcStats> =
        PerCpuHashMap::try_from(ebpf.take_map("STATS").context("map STATS not found")?)?;

    info!("attached to {}; Ctrl-C to exit", opt.iface);
    let mut tick = tokio::time::interval(Duration::from_secs(2));
    loop {
        tokio::select! {
            _ = tokio::signal::ctrl_c() => break,
            _ = tick.tick() => {
                println!("\n{:<16} {:>12} {:>14} {:>10}", "SOURCE", "PACKETS", "BYTES", "DROPPED");
                for item in stats.iter() {
                    let (src, per_cpu) = item?;
                    let sum = per_cpu.iter().fold(SrcStats::default(), |mut acc, s| {
                        acc.packets += s.packets;
                        acc.bytes += s.bytes;
                        acc.dropped += s.dropped;
                        acc
                    });
                    println!("{:<16} {:>12} {:>14} {:>10}", Ipv4Addr::from(src), sum.packets, sum.bytes, sum.dropped);
                }
            }
        }
    }
    info!("detaching");
    Ok(()) // dropping `ebpf` detaches the program
}
