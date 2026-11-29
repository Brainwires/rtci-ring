// rtci fork: an RSA key pair's private values are overwritten before their heap allocations are
// freed. A checking global allocator looks at every block as it is freed while the check is on:
// a block that still holds the low limbs of the prime p (as ring stores them: native-endian
// limbs, least significant first) is a key left behind.
//
// Fails on ring 0.17.14 as published (its `BoxedLimbs` and `PrivateExponent` free their limbs
// as they are); passes with the fork's `Drop` impls.

use ring::{rand, rsa, signature};
use std::alloc::{GlobalAlloc, Layout, System};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::Mutex;

static CHECKING: AtomicBool = AtomicBool::new(false);
static LEFT_BEHIND: AtomicUsize = AtomicUsize::new(0);
static NEEDLE: Mutex<Vec<u8>> = Mutex::new(Vec::new());

struct Checking;

unsafe impl GlobalAlloc for Checking {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        unsafe { System.alloc(layout) }
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        if CHECKING.swap(false, Ordering::SeqCst) {
            // SAFETY: `ptr` is a live block of `layout.size()` bytes until it is freed below.
            let block = unsafe { std::slice::from_raw_parts(ptr, layout.size()) };
            if let Ok(needle) = NEEDLE.try_lock() {
                if !needle.is_empty()
                    && block.len() >= needle.len()
                    && block.windows(needle.len()).any(|w| w == needle.as_slice())
                {
                    LEFT_BEHIND.fetch_add(1, Ordering::SeqCst);
                }
            }
            CHECKING.store(true, Ordering::SeqCst);
        }
        unsafe { System.dealloc(ptr, layout) }
    }
}

#[global_allocator]
static ALLOCATOR: Checking = Checking;

static SERIAL: Mutex<()> = Mutex::new(());

/// One DER element: (tag, contents, rest).
fn der(input: &[u8]) -> (u8, &[u8], &[u8]) {
    let tag = input[0];
    let (len, header) = match input[1] {
        n if n < 0x80 => (usize::from(n), 2),
        0x81 => (usize::from(input[2]), 3),
        0x82 => ((usize::from(input[2]) << 8) | usize::from(input[3]), 4),
        other => panic!("unexpected DER length form {other:#x}"),
    };
    (tag, &input[header..header + len], &input[header + len..])
}

/// The prime p of the PKCS#8 RSA key, big-endian, without a leading zero.
fn prime_p(pkcs8: &[u8]) -> Vec<u8> {
    let (_, outer, _) = der(pkcs8);
    let (_, _version, rest) = der(outer);
    let (_, _algorithm, rest) = der(rest);
    let (tag, private_key, _) = der(rest);
    assert_eq!(tag, 0x04, "the PKCS#8 private key OCTET STRING");
    let (_, mut fields, _) = der(private_key);
    let mut integers = Vec::new();
    while !fields.is_empty() {
        let (tag, value, rest) = der(fields);
        assert_eq!(tag, 0x02, "an INTEGER of RSAPrivateKey");
        integers.push(value);
        fields = rest;
    }
    // version, n, e, d, p, q, dP, dQ, qInv
    let p = integers[4];
    p.strip_prefix(&[0]).unwrap_or(p).to_vec()
}

/// The two least significant limbs of `p`, as ring stores them in memory.
fn low_limbs(p_be: &[u8]) -> Vec<u8> {
    let limb = std::mem::size_of::<usize>();
    let mut out = Vec::new();
    for i in 0..2 {
        let end = p_be.len() - i * limb;
        let mut bytes = p_be[end - limb..end].to_vec();
        if cfg!(target_endian = "little") {
            bytes.reverse();
        }
        out.extend_from_slice(&bytes);
    }
    out
}

const PKCS8: &[u8] = include_bytes!("rsa_test_private_key_2048.p8");

#[test]
fn rsa_key_pair_private_limbs_are_erased_when_dropped() {
    let _serial = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    *NEEDLE.lock().unwrap() = low_limbs(&prime_p(PKCS8));
    LEFT_BEHIND.store(0, Ordering::SeqCst);
    CHECKING.store(true, Ordering::SeqCst);
    {
        let key_pair = rsa::KeyPair::from_pkcs8(PKCS8).expect("the test key");
        let mut signature = vec![0; key_pair.public().modulus_len()];
        key_pair
            .sign(
                &signature::RSA_PKCS1_SHA256,
                &rand::SystemRandom::new(),
                b"message",
                &mut signature,
            )
            .expect("signed");
        drop(key_pair);
    }
    CHECKING.store(false, Ordering::SeqCst);
    NEEDLE.lock().unwrap().clear();
    assert_eq!(
        LEFT_BEHIND.load(Ordering::SeqCst),
        0,
        "blocks freed with the low limbs of the RSA prime p in them"
    );
}

/// The check itself: the needle is what ring stores (a key pair alive holds it: checked by
/// freeing a copy of the needle, which must be seen).
#[test]
fn the_allocator_sees_a_prime_left_behind() {
    let _serial = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    let needle = low_limbs(&prime_p(PKCS8));
    *NEEDLE.lock().unwrap() = needle.clone();
    LEFT_BEHIND.store(0, Ordering::SeqCst);
    CHECKING.store(true, Ordering::SeqCst);
    drop(needle);
    CHECKING.store(false, Ordering::SeqCst);
    NEEDLE.lock().unwrap().clear();
    assert_eq!(LEFT_BEHIND.load(Ordering::SeqCst), 1);
}
