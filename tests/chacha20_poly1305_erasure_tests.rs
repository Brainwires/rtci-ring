// rtci fork: ChaCha20-Poly1305 `seal` and `open` leave no copy of the key in the dead stack
// frames below the call. The stack just below the test's frame is filled with a marker, the AEAD
// call is made from a frame at the same depth (so every frame it and ring use lies in the filled
// area), and the area is then read back, without another call, and searched for the key.
//
// What ring 0.17.14 as published leaves there, on every record: the integrated assembly path
// (x86-64 with SSE4.1, AArch64 with NEON) copies the key words into a local it hands to the
// assembly (`seal_data_in` / `open_data_in` in `src/aead/chacha20_poly1305/integrated.rs`), of
// which the returned tag overwrites only the first 16 bytes; on x86-64 the assembly also stores
// both key rows in its own stack frame (`movdqa %xmm4,0+48(%rbp)`, `movdqa %xmm8,0+64(%rbp)`) and
// returns without clearing them. The fallback path (no SSE4.1 / NEON) keeps the key in the
// ChaCha20 code's frames. Fails on the unmodified first commit; passes with the fork's erasure.
//
// The forms searched for: the key and each 16-byte half of it (the rows the code keeps; on a
// little-endian target ring's key words have the key's own byte order).

use ring::aead::{Aad, LessSafeKey, Nonce, UnboundKey, CHACHA20_POLY1305};

/// A key whose halves occur nowhere else (no zero bytes, no runs).
const KEY: [u8; 32] = [
    0x3c, 0x91, 0x5e, 0xa7, 0x12, 0xd8, 0x6b, 0xf4, 0x29, 0x83, 0xce, 0x47, 0xb5, 0x1d, 0x70, 0xe9,
    0x58, 0xa2, 0x0f, 0xc6, 0x7b, 0x34, 0xed, 0x96, 0x41, 0xbf, 0x2a, 0x85, 0xd3, 0x6e, 0x17, 0xfa,
];

const PROBE_BYTES: usize = 64 * 1024;
const MARK: u8 = 0xa5;

/// Fills `PROBE_BYTES` of stack just below the caller's frame with `MARK`, byte by byte with
/// volatile writes, and returns where that area lies.
#[inline(never)]
fn fill_below() -> (usize, usize) {
    let mut area = [0u8; PROBE_BYTES];
    for byte in area.iter_mut() {
        // SAFETY: `byte` is a valid, aligned, exclusive reference into `area`.
        unsafe { core::ptr::write_volatile(byte, MARK) };
    }
    let start = area.as_ptr() as usize;
    core::hint::black_box(&mut area);
    (start, start + PROBE_BYTES)
}

#[inline(never)]
fn call(work: &mut dyn FnMut()) {
    work();
}

/// The key forms found in the dead frames below one call of `work`.
#[inline(never)]
fn left_by(snapshot: &mut [u8], mut work: impl FnMut()) -> Vec<&'static str> {
    let (start, end) = fill_below();
    call(&mut work);
    // Copied out without a call, so that no frame overwrites the area before it is read.
    for (i, slot) in snapshot.iter_mut().enumerate().take(end - start) {
        // SAFETY: `start..end` is stack this thread owns below the current frame (the area
        // `fill_below` filled, beyond every live frame now); read, never written.
        *slot = unsafe { core::ptr::read_volatile((start + i) as *const u8) };
    }
    let forms: [(&'static str, &[u8]); 3] = [
        ("the key", &KEY[..]),
        ("key bytes 0 to 15", &KEY[..16]),
        ("key bytes 16 to 31", &KEY[16..]),
    ];
    forms
        .iter()
        .filter(|(_, needle)| snapshot.windows(needle.len()).any(|w| w == *needle))
        .map(|(name, _)| *name)
        .collect()
}

/// A call that leaves the key in its frame: the search must find it there.
#[inline(never)]
fn leaves_the_key(key: &[u8; 32]) {
    let mut frame = [0u8; 96];
    frame[32..64].copy_from_slice(key);
    core::hint::black_box(&mut frame);
}

#[test]
fn the_search_finds_a_key_left_in_a_dead_frame() {
    let mut snapshot = vec![0u8; PROBE_BYTES];
    let key = core::hint::black_box(KEY);
    let found = left_by(&mut snapshot, || leaves_the_key(&key));
    assert!(found.contains(&"the key"), "the control found {found:?}");
}

#[test]
fn chacha20_poly1305_seal_and_open_leave_no_key_in_dead_stack_frames() {
    let key = LessSafeKey::new(UnboundKey::new(&CHACHA20_POLY1305, &KEY).unwrap());
    let mut snapshot = vec![0u8; PROBE_BYTES];
    let mut failures = Vec::new();
    // 16 and 100 bytes take the assembly's short paths (up to 128 bytes), 1200 the main loop;
    // the fallback ChaCha20 takes its vector code from 129 bytes on.
    for len in [16usize, 100, 1200] {
        let mut sealed = vec![0x42u8; len];
        // Warm up once, so that lazy one-time work (CPU feature detection) is not measured.
        let _warm_up = key
            .seal_in_place_separate_tag(
                Nonce::assume_unique_for_key([1; 12]),
                Aad::empty(),
                &mut sealed,
            )
            .unwrap();
        let mut sealed = vec![0x42u8; len];
        let mut tag = None;
        let found = left_by(&mut snapshot, || {
            tag = Some(
                key.seal_in_place_separate_tag(
                    Nonce::assume_unique_for_key([7; 12]),
                    Aad::from(b"header"),
                    &mut sealed,
                )
                .unwrap(),
            );
        });
        println!("CHACHA20-POLY1305 seal {len} bytes: {found:?}");
        if !found.is_empty() {
            failures.push(format!("seal {len} bytes: {found:?}"));
        }
        let tag = tag.unwrap();
        let mut opened = None;
        let found = left_by(&mut snapshot, || {
            let mut copy = sealed.clone();
            copy.extend_from_slice(tag.as_ref());
            opened = Some(
                key.open_in_place(
                    Nonce::assume_unique_for_key([7; 12]),
                    Aad::from(b"header"),
                    &mut copy,
                )
                .map(|plain| plain.to_vec()),
            );
        });
        println!("CHACHA20-POLY1305 open {len} bytes: {found:?}");
        assert_eq!(
            opened.unwrap().unwrap(),
            vec![0x42u8; len],
            "open {len} bytes"
        );
        if !found.is_empty() {
            failures.push(format!("open {len} bytes: {found:?}"));
        }
    }
    assert!(
        failures.is_empty(),
        "ChaCha20-Poly1305 left the key in dead stack frames: {failures:#?}"
    );
}
