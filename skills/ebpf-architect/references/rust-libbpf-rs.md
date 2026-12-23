# Rust user space with libbpf-rs

Kernel side in C (full CO-RE, the libbpf toolchain), user space in Rust. `libbpf-cargo` compiles
`*.bpf.c` in `build.rs` and generates a Rust skeleton. Use this when you want:
- CO-RE field access across kernels (which Aya's Rust kernel code cannot relocate)
- to port existing libbpf C tools to a Rust loader
- the exact libbpf behaviour (attach APIs, USDT, struct_ops, sched_ext via `scx_utils`)

## Layout

```
myapp/
  Cargo.toml
  build.rs
  src/
    bpf/myapp.bpf.c
    bpf/vmlinux.h           # or use the vmlinux crate / vendored headers
    bpf/myapp.h
    main.rs
```

```toml
[dependencies]
libbpf-rs = "0.24"
plain = "0.2"
anyhow = "1"

[build-dependencies]
libbpf-cargo = "0.24"
```
Keep `libbpf-rs` and `libbpf-cargo` on the same version.

## build.rs

```rust
use libbpf_cargo::SkeletonBuilder;
use std::{env, path::PathBuf};

const SRC: &str = "src/bpf/myapp.bpf.c";

fn main() {
    let out = PathBuf::from(env::var_os("OUT_DIR").unwrap()).join("myapp.skel.rs");
    let arch = env::var("CARGO_CFG_TARGET_ARCH").unwrap();
    SkeletonBuilder::new()
        .source(SRC)
        .clang_args([
            "-Isrc/bpf",
            &format!("-D__TARGET_ARCH_{}", match arch.as_str() {
                "x86_64" => "x86", "aarch64" => "arm64", other => other,
            }),
        ])
        .build_and_generate(&out)
        .unwrap();
    println!("cargo:rerun-if-changed={SRC}");
}
```

## main.rs

```rust
use std::mem::MaybeUninit;
use std::time::Duration;
use anyhow::Result;
use libbpf_rs::skel::{OpenSkel, Skel, SkelBuilder};
use libbpf_rs::RingBufferBuilder;

mod myapp { include!(concat!(env!("OUT_DIR"), "/myapp.skel.rs")); }
use myapp::*;

#[repr(C)]
#[derive(Default, Clone, Copy)]
struct Event { pid: i32, filename: [u8; 256] }
unsafe impl plain::Plain for Event {}

fn main() -> Result<()> {
    let builder = MyappSkelBuilder::default();
    let mut storage = MaybeUninit::uninit();
    let mut open = builder.open(&mut storage)?;
    open.maps.rodata_data.targ_pid = 0;      // const volatile globals, before load
    let mut skel = open.load()?;
    skel.attach()?;

    let mut rb = RingBufferBuilder::new();
    rb.add(&skel.maps.events, |data: &[u8]| {
        let mut ev = Event::default();
        if plain::copy_from_bytes(&mut ev, data).is_ok() {
            println!("{} {}", ev.pid, String::from_utf8_lossy(&ev.filename).trim_end_matches('\0'));
        }
        0
    })?;
    let rb = rb.build()?;
    loop { rb.poll(Duration::from_millis(100))?; }
}
```

Notes:
- The skeleton API changed around 0.23/0.24: `open(&mut MaybeUninit)`, and `maps`/`progs`
  became fields instead of methods. Match the examples in the libbpf-rs repo for the version you use.
- Types for globals and maps are generated into the skeleton module (`myapp::types::event` if the
  struct is used in a map or global). You can use them directly instead of redefining them.
- Set `kernel_log_level` / `ObjectBuilder::debug(true)` to see verifier output.
- The `libbpf-sys` dependency builds libbpf from source by default (static). Enable the
  `vendored` or `static` features to get a self-contained binary.
- Lint the C side with `scripts/ebpf_lint.py src/bpf`. Every C rule applies.
