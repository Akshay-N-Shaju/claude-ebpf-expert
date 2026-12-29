// SPDX-License-Identifier: MIT OR GPL-2.0
//! XDP firewall: drop IPv4 sources in BLOCKLIST, count packets per source in STATS.
#![no_std]
#![no_main]

use aya_ebpf::{
    bindings::{xdp_action, BPF_NOEXIST},
    macros::{map, xdp},
    maps::{HashMap, LruPerCpuHashMap},
    programs::XdpContext,
};
use aya_log_ebpf::debug;
use core::mem;
use myapp_common::SrcStats;

const ETH_P_IP: u16 = 0x0800;

/// Ethernet header. `packed` because packet data has no alignment guarantee.
#[repr(C, packed)]
#[allow(dead_code)]
struct EthHdr {
    dst: [u8; 6],
    src: [u8; 6],
    ether_type: u16, // network byte order
}

/// IPv4 header without options.
#[repr(C, packed)]
#[allow(dead_code)]
struct Ipv4Hdr {
    version_ihl: u8,
    tos: u8,
    tot_len: u16,
    id: u16,
    frag_off: u16,
    ttl: u8,
    proto: u8,
    check: u16,
    saddr: u32, // network byte order
    daddr: u32,
}

/// Blocked IPv4 sources, host byte order. Filled by user space.
#[map]
static BLOCKLIST: HashMap<u32, u8> = HashMap::with_max_entries(4096, 0);

/// Per-source counters, host byte order keys. LRU so new sources evict old ones.
#[map]
static STATS: LruPerCpuHashMap<u32, SrcStats> = LruPerCpuHashMap::with_max_entries(65536, 0);

#[xdp]
pub fn xdp_fw(ctx: XdpContext) -> u32 {
    match try_xdp_fw(&ctx) {
        Ok(action) => action,
        Err(()) => xdp_action::XDP_PASS,
    }
}

/// Bounds-checked pointer into the packet: the verifier requires this before every read.
#[inline(always)]
fn ptr_at<T>(ctx: &XdpContext, offset: usize) -> Result<*const T, ()> {
    let start = ctx.data();
    let end = ctx.data_end();
    if start + offset + mem::size_of::<T>() > end {
        return Err(());
    }
    Ok((start + offset) as *const T)
}

fn try_xdp_fw(ctx: &XdpContext) -> Result<u32, ()> {
    let eth: *const EthHdr = ptr_at(ctx, 0)?;
    if u16::from_be(unsafe { (*eth).ether_type }) != ETH_P_IP {
        return Ok(xdp_action::XDP_PASS);
    }
    let ip: *const Ipv4Hdr = ptr_at(ctx, mem::size_of::<EthHdr>())?;
    let src = u32::from_be(unsafe { (*ip).saddr });
    let len = (ctx.data_end() - ctx.data()) as u64;

    let blocked = unsafe { BLOCKLIST.get(&src) }.is_some();
    record(src, len, blocked);
    if blocked {
        debug!(ctx, "drop {:i}", src);
        return Ok(xdp_action::XDP_DROP);
    }
    Ok(xdp_action::XDP_PASS)
}

#[inline(always)]
fn record(src: u32, len: u64, dropped: bool) {
    let stats = match STATS.get_ptr_mut(&src) {
        Some(s) => s,
        None => {
            if STATS.insert(&src, &SrcStats::default(), BPF_NOEXIST as u64).is_err() {
                return;
            }
            match STATS.get_ptr_mut(&src) {
                Some(s) => s,
                None => return,
            }
        }
    };
    // Per-CPU value: no other CPU writes it, so plain adds are safe.
    unsafe {
        (*stats).packets += 1;
        (*stats).bytes += len;
        if dropped {
            (*stats).dropped += 1;
        }
    }
}

#[cfg(not(test))]
#[panic_handler]
fn panic(_info: &core::panic::PanicInfo) -> ! {
    loop {}
}

#[link_section = "license"]
#[no_mangle]
static LICENSE: [u8; 13] = *b"Dual MIT/GPL\0";
