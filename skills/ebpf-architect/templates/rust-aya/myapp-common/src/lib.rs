// SPDX-License-Identifier: MIT OR GPL-2.0
//! Types shared by the eBPF program and user space. Keep them #[repr(C)], fixed-size, and
//! free of references, Option, or enums with data.
#![no_std]

/// Per-source counters, stored per CPU; user space sums across CPUs.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
pub struct SrcStats {
    pub packets: u64,
    pub bytes: u64,
    pub dropped: u64,
}

#[cfg(feature = "user")]
unsafe impl aya::Pod for SrcStats {}
