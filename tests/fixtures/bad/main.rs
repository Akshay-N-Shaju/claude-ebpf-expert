use aya_ebpf::{macros::{map, xdp}, maps::{HashMap, RingBuf}, programs::XdpContext};

#[map]
static EVENTS: RingBuf = RingBuf::with_byte_size(5000, 0);

#[map]
static SEEN: HashMap<u32, u32> = HashMap::with_max_entries(0, 0);

#[xdp]
pub fn bad(ctx: XdpContext) -> u32 {
    let start = ctx.data();
    let mut big = [0u64; 128];
    let n = start as usize;
    let v: Vec<u8> = Vec::new();
    let r = 1.5f32;
    for i in 0..n {
        big[i] = 1;
    }
    loop {
        if n == 0 { break; }
    }
    let x = unsafe { SEEN.get(&1) }.unwrap();
    EVENTS.reserve::<u64>(0);
    0
}

#[link_section = "license"]
#[no_mangle]
static LICENSE: [u8; 11] = *b"Proprietary";
