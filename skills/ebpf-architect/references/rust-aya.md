# Rust with Aya

Aya is pure Rust on both sides: `aya-ebpf` for the kernel side (built for `bpfel-unknown-none`
with nightly and `bpf-linker`) and `aya` for user space (stable Rust, no libbpf, no libc bindings
needed at runtime). Starter project: `templates/rust-aya/`, or
`cargo generate https://github.com/aya-rs/aya-template`.

## Toolchain

```bash
rustup toolchain install stable
rustup toolchain install nightly --component rust-src
cargo install bpf-linker            # on macOS/ARM use: cargo install bpf-linker --no-default-features (needs LLVM)
cargo install cargo-generate        # optional, for the template
```

## Workspace layout (current template, build.rs based)

```
myapp/
  Cargo.toml                 # workspace: members = ["myapp", "myapp-common", "myapp-ebpf"]
  myapp-common/              # #![no_std] shared types, used by both sides
  myapp-ebpf/                # kernel side: #![no_std] #![no_main], bin target
    src/main.rs
  myapp/                     # user space: tokio + aya
    build.rs                 # aya_build::build_ebpf(...) compiles myapp-ebpf
    src/main.rs
```
Older projects use `cargo xtask build-ebpf` instead of build.rs. Both work; follow what the repo has.
Run: `cargo run --release --config 'target."cfg(all())".runner="sudo -E"' -- --iface eth0`.

## Shared types

```rust
// myapp-common/src/lib.rs
#![no_std]

#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct Event {
    pub pid: u32,
    pub len: u32,
    pub comm: [u8; 16],
}

#[cfg(feature = "user")]
unsafe impl aya::Pod for Event {}
```
Use `#[repr(C)]` and fixed-size fields only. Add explicit padding fields so both sides agree on
layout, and never put references, `Option` or enums with data in shared structs.

## Kernel side

```rust
// myapp-ebpf/src/main.rs
#![no_std]
#![no_main]

use aya_ebpf::{
    helpers::{bpf_get_current_comm, bpf_get_current_pid_tgid},
    macros::{map, tracepoint},
    maps::RingBuf,
    programs::TracePointContext,
};
use aya_log_ebpf::info;
use myapp_common::Event;

#[map]
static EVENTS: RingBuf = RingBuf::with_byte_size(256 * 1024, 0);

#[tracepoint]
pub fn sched_exec(ctx: TracePointContext) -> u32 {
    match try_sched_exec(&ctx) {
        Ok(()) => 0,
        Err(_) => 1,
    }
}

fn try_sched_exec(ctx: &TracePointContext) -> Result<(), i64> {
    let pid = (bpf_get_current_pid_tgid() >> 32) as u32;
    if let Some(mut entry) = EVENTS.reserve::<Event>(0) {
        let comm = bpf_get_current_comm().unwrap_or([0u8; 16]);
        entry.write(Event { pid, len: 0, comm });
        entry.submit(0);
    }
    info!(ctx, "exec pid={}", pid);
    Ok(())
}

#[cfg(not(test))]
#[panic_handler]
fn panic(_info: &core::panic::PanicInfo) -> ! {
    loop {}
}

#[unsafe(link_section = "license")]
#[unsafe(no_mangle)]
static LICENSE: [u8; 13] = *b"Dual MIT/GPL\0";
```
(On the 2021 edition write `#[link_section = "license"]` and `#[no_mangle]` without `unsafe(...)`.)

Program macros: `#[xdp]`, `#[classifier]`, `#[kprobe]`, `#[kretprobe]`, `#[uprobe]`, `#[uretprobe]`,
`#[tracepoint]`, `#[raw_tracepoint]`, `#[btf_tracepoint]`, `#[fentry]`, `#[fexit]`, `#[lsm]`,
`#[cgroup_skb]`, `#[cgroup_sock_addr]`, `#[sock_ops]`, `#[sk_msg]`, `#[perf_event]`, `#[socket_filter]`.

Context access:
- kprobe: `ctx.arg::<*const T>(0)`; kretprobe: `ctx.ret::<i64>()`
- tracepoint: `unsafe { ctx.read_at::<u32>(OFFSET) }`, with offsets from
  `/sys/kernel/tracing/events/<cat>/<ev>/format`
- fentry/lsm/btf_tracepoint: `unsafe { ctx.arg::<*const task_struct>(0) }`
- reading kernel memory: `unsafe { bpf_probe_read_kernel(&(*task).pid) }`; user memory:
  `bpf_probe_read_user`, `bpf_probe_read_user_str_bytes(ptr, &mut buf)`

## Packet parsing (XDP/TC)

```rust
#[inline(always)]
fn ptr_at<T>(ctx: &XdpContext, offset: usize) -> Result<*const T, ()> {
    let start = ctx.data();
    let end = ctx.data_end();
    let len = core::mem::size_of::<T>();
    if start + offset + len > end {
        return Err(());
    }
    Ok((start + offset) as *const T)
}

let eth: *const EthHdr = ptr_at(&ctx, 0)?;
match unsafe { (*eth).ether_type } { EtherType::Ipv4 => {}, _ => return Ok(xdp_action::XDP_PASS) }
let ip: *const Ipv4Hdr = ptr_at(&ctx, EthHdr::LEN)?;
```
The `network-types` crate provides `EthHdr`, `Ipv4Hdr`, `TcpHdr` and `UdpHdr`. For TC, use
`ctx.load::<T>(offset)` (bpf_skb_load_bytes) or the same `ptr_at` pattern on `TcContext`.

## Kernel types and CO-RE: the main limit of Aya

Rust has no `preserve_access_index`, so **field reads from Rust kernel code are not relocated**.
Bindings generated with `aya-tool generate task_struct > src/vmlinux.rs` hard-code the offsets
of the kernel you generated them on. For portability:
1. Prefer hooks whose arguments carry what you need (tracepoint fields, fentry args, packet data).
2. Generate bindings per target kernel if you must walk kernel structs.
3. Or write the kernel side in C with CO-RE and load the `.o` with Aya (Aya applies BTF
   relocations to C objects), or use libbpf-rs.

## User space

```rust
use aya::{maps::RingBuf, programs::TracePoint, Ebpf};
use tokio::io::unix::AsyncFd;

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    let mut ebpf = Ebpf::load(aya::include_bytes_aligned!(concat!(env!("OUT_DIR"), "/myapp")))?;
    if let Err(e) = aya_log::EbpfLogger::init(&mut ebpf) {
        log::warn!("no eBPF logger: {e}");   // fine if the program has no log statements
    }
    let prog: &mut TracePoint = ebpf.program_mut("sched_exec").unwrap().try_into()?;
    prog.load()?;
    prog.attach("sched", "sched_process_exec")?;

    let ring = RingBuf::try_from(ebpf.take_map("EVENTS").unwrap())?;
    let mut fd = AsyncFd::new(ring)?;
    loop {
        tokio::select! {
            _ = tokio::signal::ctrl_c() => break,
            guard = fd.readable_mut() => {
                let mut guard = guard?;
                let ring = guard.get_inner_mut();
                while let Some(item) = ring.next() {
                    let ev: myapp_common::Event = unsafe { core::ptr::read_unaligned(item.as_ptr() as *const _) };
                    println!("{} {}", ev.pid, String::from_utf8_lossy(&ev.comm).trim_end_matches('\0'));
                }
                guard.clear_ready();
            }
        }
    }
    Ok(())
}
```

- Globals: `EbpfLoader::new().set_global("TARGET_PID", &pid, true).load(bytes)`, with the kernel
  side `#[no_mangle] static TARGET_PID: u32 = 0;` read through `core::ptr::read_volatile(&TARGET_PID)`.
- Attach: `Xdp::attach(iface, XdpFlags::default())` (use `XdpFlags::SKB_MODE` in VMs),
  `SchedClassifier::attach(iface, TcAttachType::Ingress)` after `tc::qdisc_add_clsact(iface)`,
  `KProbe::attach("fn", 0)`, `UProbe::attach(Some("fn"), 0, "/path", None)`,
  `FEntry::load("fn", &btf)` + `attach()`, `Lsm::load("file_open", &btf)`.
- Attach signatures change between Aya releases (0.12 → 0.13 → later). Check docs.rs/aya for the
  version in Cargo.lock before copying these.
- Pinning: `prog.pin("/sys/fs/bpf/x")`, `map.pin(...)`; links survive with `take_link` + `FdLink::pin`.
- Verifier log: `EbpfLoader::new().verifier_log_level(VerifierLogLevel::VERBOSE | VerifierLogLevel::STATS)`.

## Aya-specific pitfalls
- Build errors about `core` or the `bpfel-unknown-none` target mean `rust-src` is missing from nightly.
- Bounds checks can be optimized away by LLVM. Keep `ptr_at` `#[inline(always)]`, and check the
  full size you read.
- `info!` (aya-log) is cheap but not free: each call writes to a ring buffer. Leave it out of hot paths.
- Use `unsafe { *ptr }` only after `ptr_at` has proven the bounds. Use `core::ptr::read_unaligned`
  for packet fields that may be unaligned.
- Avoid slices and iterators with runtime lengths in kernel code. Loop over constant ranges.
