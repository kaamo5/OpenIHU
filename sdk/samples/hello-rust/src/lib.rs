//! Rust on Windows CE 7: heap, collections, floats, errors and threads. Prints its results with OutputDebugStringW.
#![no_std]
extern crate alloc;
use alloc::{boxed::Box, collections::BTreeMap, format, string::String, sync::Arc, vec::Vec};
use core::{alloc::{GlobalAlloc, Layout}, ffi::c_void, sync::atomic::{AtomicU32, Ordering}};
// Call system functions through the SDK's ihu_x_ thunks: direct imports need relocations that CE 7 rejects.
extern "C" {
    #[link_name = "ihu_x_OutputDebugStringW"] fn OutputDebugStringW(s: *const u16);
    fn ihu_alloc(n: usize) -> *mut c_void;
    fn ihu_free(p: *mut c_void);
    #[link_name = "ihu_x_CreateThread"] fn CreateThread(a: *mut c_void, stack: u32, f: extern "C" fn(*mut c_void) -> u32, arg: *mut c_void, fl: u32, id: *mut u32) -> *mut c_void;
    #[link_name = "ihu_x_WaitForSingleObject"] fn WaitForSingleObject(h: *mut c_void, ms: u32) -> u32;
    #[link_name = "ihu_x_GetTickCount"] fn GetTickCount() -> u32;
    #[link_name = "ihu_x_Sleep"] fn Sleep(ms: u32);
    #[link_name = "ihu_x_CloseHandle"] fn CloseHandle(h: *mut c_void) -> i32;
}
struct Ce;
unsafe impl GlobalAlloc for Ce {
    unsafe fn alloc(&self, l: Layout) -> *mut u8 { if l.align() > 8 { return core::ptr::null_mut() } ihu_alloc(l.size()) as _ }
    unsafe fn dealloc(&self, p: *mut u8, _: Layout) { ihu_free(p as _) }
}
#[global_allocator] static A: Ce = Ce;
fn log(s: &str) { let v: Vec<u16> = format!("[rust] {s}\r\n\0").encode_utf16().collect(); unsafe { OutputDebugStringW(v.as_ptr()) } }
#[panic_handler] fn panic(i: &core::panic::PanicInfo) -> ! { log(&format!("PANIC {i}")); loop { unsafe { Sleep(1000) } } }
extern "C" fn worker(p: *mut c_void) -> u32 {
    let n = unsafe { Arc::from_raw(p as *const AtomicU32) };
    for _ in 0..100_000 { n.fetch_add(1, Ordering::SeqCst); } 0
}
fn parse(b: &[u8]) -> Result<u32, String> { b.get(..4).map(|x| u32::from_be_bytes(x.try_into().unwrap())).ok_or_else(|| format!("only {} bytes", b.len())) }
#[no_mangle] pub extern "C" fn ihu_main() -> i32 {
    log("hello from Rust on Windows CE");
    log(&format!("heap aligned to 8: {}", (1..200usize).all(|n| Vec::<u64>::with_capacity(n).as_ptr() as usize % 8 == 0)));
    let mut v: Vec<u32> = (0..20_000).map(|x: u32| x.wrapping_mul(2654435761) >> 7).collect(); v.sort();
    log(&format!("sort {}", v.windows(2).all(|w| w[0] <= w[1])));
    let mut m = BTreeMap::new(); for i in 0..500u32 { m.insert(format!("k{i}"), i); }
    log(&format!("map {} -> {:?}", m.len(), m.get("k321")));
    log(&format!("float {:.4}, i64 div {}, div {}", 748.0f64 / 840.0, core::hint::black_box(9_000_000_000i64) / core::hint::black_box(7), core::hint::black_box(100u32) / core::hint::black_box(7)));
    log(&format!("bounds check: {:?}", parse(&[1, 2, 3]))); log(&format!("parse: {:?}", parse(&[0, 0, 2, 236])));
    let n = Arc::new(AtomicU32::new(0)); let t = unsafe { GetTickCount() };
    let hs: Vec<_> = (0..4).map(|_| unsafe { let mut id = 0; CreateThread(core::ptr::null_mut(), 0, worker, Arc::into_raw(n.clone()) as _, 0, &mut id) }).collect();
    for h in hs { unsafe { WaitForSingleObject(h, 10_000); CloseHandle(h); } }
    log(&format!("4 threads counted {} in {} ms, refs {}", n.load(Ordering::SeqCst), unsafe { GetTickCount() } - t, Arc::strong_count(&n)));
    let b: Box<dyn Fn(u32) -> u32> = Box::new(move |x| x + 1); log(&format!("closure {}", b(41))); log("done"); 0
}
// 64-bit division helpers that Microsoft's runtime normally supplies: divisor first, then dividend.
// shortcut: one bit at a time, use a faster routine if 64-bit division gets hot
fn udiv(d: u64, mut n: u64) -> u64 { if d == 0 { panic!("divide by zero") } let (mut q, mut r) = (0u64, 0u64); for _ in 0..64 { r = r << 1 | n >> 63; n <<= 1; q <<= 1; if r >= d { r -= d; q |= 1 } } q }
#[no_mangle] extern "C" fn __rt_udiv64(d: u64, n: u64) -> u64 { udiv(d, n) }
#[no_mangle] extern "C" fn __rt_sdiv64(d: i64, n: i64) -> i64 { let q = udiv(d.unsigned_abs(), n.unsigned_abs()) as i64; if (d < 0) != (n < 0) { q.wrapping_neg() } else { q } }
