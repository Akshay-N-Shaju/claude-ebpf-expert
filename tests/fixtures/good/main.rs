// SPDX-License-Identifier: MIT OR GPL-2.0
#![no_std]
#![no_main]

use aya_ebpf::{
    bindings::xdp_action,
    macros::{map, xdp},
    maps::{PerCpuArray, RingBuf},
    programs::XdpContext,
};
use core::mem;

const MAX_SCAN: usize = 16;

#[map]
static EVENTS: RingBuf = RingBuf::with_byte_size(256 * 1024, 0);

#[map]
static COUNT: PerCpuArray<u64> = PerCpuArray::with_max_entries(1, 0);

#[inline(always)]
fn ptr_at<T>(ctx: &XdpContext, offset: usize) -> Result<*const T, ()> {
    let start = ctx.data();
    let end = ctx.data_end();
    if start + offset + mem::size_of::<T>() > end {
        return Err(());
    }
    Ok((start + offset) as *const T)
}

#[xdp]
pub fn count_packets(ctx: XdpContext) -> u32 {
    match try_count(&ctx) {
        Ok(ret) => ret,
        Err(_) => xdp_action::XDP_ABORTED,
    }
}

fn try_count(ctx: &XdpContext) -> Result<u32, ()> {
    let first: *const u8 = ptr_at(ctx, 0)?;
    let mut buf = [0u8; 32];
    for i in 0..MAX_SCAN {
        buf[i] = unsafe { *first };
    }
    if let Some(c) = COUNT.get_ptr_mut(0) {
        unsafe { *c += 1 };
    }
    if let Some(mut entry) = EVENTS.reserve::<u8>(0) {
        entry.write(buf[0]);
        entry.submit(0);
    }
    Ok(xdp_action::XDP_PASS)
}

#[cfg(not(test))]
#[panic_handler]
fn panic(_info: &core::panic::PanicInfo) -> ! {
    loop {}
}

#[unsafe(link_section = "license")]
#[unsafe(no_mangle)]
static LICENSE: [u8; 13] = *b"Dual MIT/GPL\0";
