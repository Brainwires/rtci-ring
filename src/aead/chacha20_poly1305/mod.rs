// Copyright 2015-2025 Brian Smith.
//
// Permission to use, copy, modify, and/or distribute this software for any
// purpose with or without fee is hereby granted, provided that the above
// copyright notice and this permission notice appear in all copies.
//
// THE SOFTWARE IS PROVIDED "AS IS" AND THE AUTHOR DISCLAIMS ALL WARRANTIES
// WITH REGARD TO THIS SOFTWARE INCLUDING ALL IMPLIED WARRANTIES OF
// MERCHANTABILITY AND FITNESS. IN NO EVENT SHALL THE AUTHOR BE LIABLE FOR ANY
// SPECIAL, DIRECT, INDIRECT, OR CONSEQUENTIAL DAMAGES OR ANY DAMAGES
// WHATSOEVER RESULTING FROM LOSS OF USE, DATA OR PROFITS, WHETHER IN AN ACTION
// OF CONTRACT, NEGLIGENCE OR OTHER TORTIOUS ACTION, ARISING OUT OF OR IN
// CONNECTION WITH THE USE OR PERFORMANCE OF THIS SOFTWARE.

use super::{
    chacha::{self, Counter, Overlapping},
    poly1305, Aad, Nonce, Tag,
};
use crate::{
    cpu,
    error::InputTooLongError,
    polyfill::{slice, sliceutil, u64_from_usize, usize_from_u64_saturated},
};
use cfg_if::cfg_if;

cfg_if! {
    if #[cfg(any(
            all(target_arch = "aarch64", target_endian = "little"),
            target_arch = "x86_64"))] {
        use cpu::GetFeature as _;
        mod integrated;
    }
}

pub(super) const KEY_LEN: usize = chacha::KEY_LEN;

const MAX_IN_OUT_LEN: usize = super::max_input_len(64, 1);
// https://tools.ietf.org/html/rfc8439#section-2.8
const _MAX_IN_OUT_LEN_BOUNDED_BY_RFC: () =
    assert!(MAX_IN_OUT_LEN == usize_from_u64_saturated(274_877_906_880u64));

#[derive(Clone)]
pub(super) struct Key(chacha::Key);

impl Key {
    pub(super) fn new(value: [u8; KEY_LEN]) -> Self {
        Self(chacha::Key::new(value))
    }
}

pub(super) fn seal(
    key: &Key,
    nonce: Nonce,
    aad: Aad<&[u8]>,
    in_out: &mut [u8],
    cpu: cpu::Features,
) -> Result<Tag, InputTooLongError> {
    #[cfg(any(
        all(target_arch = "aarch64", target_endian = "little"),
        target_arch = "x86_64"
    ))]
    if let Some(required) = cpu.get_feature() {
        return integrated::seal(key, nonce, aad, in_out, required, cpu.get_feature());
    }

    // rtci fork: the fallback runs in a frame of its own and the stack it used is overwritten
    // afterwards (`erase_stack_below`).
    #[inline(never)]
    fn own_frame(
        key: &Key,
        nonce: Nonce,
        aad: Aad<&[u8]>,
        in_out: &mut [u8],
        cpu: cpu::Features,
    ) -> Result<Tag, InputTooLongError> {
        seal_fallback(key, nonce, aad, in_out, cpu)
    }
    let tag = own_frame(key, nonce, aad, in_out, cpu);
    erase_stack_below::<FALLBACK_STACK_BYTES>();
    tag
}

pub(super) fn seal_fallback(
    Key(chacha20_key): &Key,
    nonce: Nonce,
    aad: Aad<&[u8]>,
    in_out: &mut [u8],
    cpu: cpu::Features,
) -> Result<Tag, InputTooLongError> {
    let (counter, poly1305_key) = begin(chacha20_key, nonce, aad, in_out, cpu)?;
    let mut auth = poly1305::Context::from_key(poly1305_key, cpu);

    poly1305_update_padded_16(&mut auth, aad.as_ref());
    chacha20_key.encrypt(counter, in_out.into(), cpu);
    poly1305_update_padded_16(&mut auth, in_out);
    Ok(finish(auth, aad.as_ref().len(), in_out.len()))
}

pub(super) fn open(
    key: &Key,
    nonce: Nonce,
    aad: Aad<&[u8]>,
    in_out: Overlapping<'_>,
    cpu: cpu::Features,
) -> Result<Tag, InputTooLongError> {
    #[cfg(any(
        all(target_arch = "aarch64", target_endian = "little"),
        target_arch = "x86_64"
    ))]
    if let Some(required) = cpu.get_feature() {
        return integrated::open(key, nonce, aad, in_out, required, cpu.get_feature());
    }

    // rtci fork: as in `seal`.
    #[inline(never)]
    fn own_frame(
        key: &Key,
        nonce: Nonce,
        aad: Aad<&[u8]>,
        in_out: Overlapping<'_>,
        cpu: cpu::Features,
    ) -> Result<Tag, InputTooLongError> {
        open_fallback(key, nonce, aad, in_out, cpu)
    }
    let tag = own_frame(key, nonce, aad, in_out, cpu);
    erase_stack_below::<FALLBACK_STACK_BYTES>();
    tag
}

pub(super) fn open_fallback(
    Key(chacha20_key): &Key,
    nonce: Nonce,
    aad: Aad<&[u8]>,
    in_out: Overlapping<'_>,
    cpu: cpu::Features,
) -> Result<Tag, InputTooLongError> {
    let (counter, poly1305_key) = begin(chacha20_key, nonce, aad, in_out.input(), cpu)?;
    let mut auth = poly1305::Context::from_key(poly1305_key, cpu);

    poly1305_update_padded_16(&mut auth, aad.as_ref());
    poly1305_update_padded_16(&mut auth, in_out.input());
    let in_out_len = in_out.len();
    chacha20_key.encrypt(counter, in_out, cpu);
    Ok(finish(auth, aad.as_ref().len(), in_out_len))
}

// rtci fork: erasure of the key copies `seal` and `open` make on the stack, so that no copy of
// the key is left in a dead stack frame after a record.
//
// * The integrated assembly path (`integrated.rs`) copies the key words into the local it hands
//   to the assembly, of which the returned tag overwrites only the first 16 bytes: the local is
//   overwritten with `erase_value`. On x86-64 the assembly also stores both key rows in its own
//   frame (`movdqa %xmm4,0+48(%rbp)`, `movdqa %xmm8,0+64(%rbp)`; 7 pushed registers and 320 bytes
//   of locals, all within `ASM_STACK_BYTES` below its caller) and returns without clearing them: that frame
//   is overwritten right after the call (`erase_stack_below`). The AArch64 assembly keeps the key
//   in vector registers; its 80-byte frame holds the caller's `d8`-`d15` only.
// * The fallback path (no SSE4.1 / NEON, and the targets without the integrated assembly) keeps
//   the key in the ChaCha20 code's frames (`ChaCha20_ctr32_*`, `chacha/fallback.rs`'s state)
//   and the one-time Poly1305 key in `begin`'s and Poly1305's: it runs in a frame of its own,
//   and `FALLBACK_STACK_BYTES` below it are overwritten afterwards.
//
// Registers are not erased. Test: `tests/chacha20_poly1305_erasure_tests.rs`.

/// How much stack below its caller the x86-64 integrated assembly uses: the return address, 7
/// pushed registers (56 bytes) and 320 bytes of locals (`subq $288 + 0 + 32,%rsp`, the 32-byte
/// aligned area inside it), 384 bytes; 768 covers it with the frame of `erase_stack_below` itself.
#[cfg(target_arch = "x86_64")]
pub(super) const ASM_STACK_BYTES: usize = 768;

/// How much stack below its frame the fallback is overwritten: its ChaCha20 (assembly or Rust)
/// and Poly1305 frames, with room; the fallback is the rare path, on CPUs without SSE4.1 / NEON.
const FALLBACK_STACK_BYTES: usize = 4096;

/// Overwrites `N` bytes of the stack below the caller's frame: one bulk zero fill of a buffer in
/// a frame of its own, never inlined, made observable to the optimiser (`black_box`, then a
/// compiler fence) so that it is not removed as a dead store. A bulk fill rather than volatile
/// writes byte by byte: it runs once per record, where volatile stores would cost several times
/// as much.
#[inline(never)]
pub(super) fn erase_stack_below<const N: usize>() {
    let mut area = core::mem::MaybeUninit::<[u8; N]>::uninit();
    // SAFETY: the pointer is to a local buffer of exactly `N` bytes, written as bytes (any value
    // is valid for `u8`) and never read as anything else.
    unsafe { core::ptr::write_bytes(area.as_mut_ptr().cast::<u8>(), 0, N) };
    let _: &mut core::mem::MaybeUninit<[u8; N]> = core::hint::black_box(&mut area);
    core::sync::atomic::compiler_fence(core::sync::atomic::Ordering::SeqCst);
}

/// Overwrites `value` with zeros, with volatile writes and a compiler fence (as the fork's
/// `erase_limbs` does).
///
/// # Safety
///
/// `T` is plain data with no drop glue (the assembly's in/out union), and the caller never
/// reads `*value` as a `T` again: its all-zero bytes need not be a valid `T`.
pub(super) unsafe fn erase_value<T>(value: &mut T) {
    let size = core::mem::size_of::<T>();
    // Whole 64-bit words where the value's alignment allows them (the assembly's in/out struct:
    // 16-byte aligned, 64 bytes), bytes for the rest.
    let words = if core::mem::align_of::<T>() >= 8 {
        size / 8
    } else {
        0
    };
    let word_ptr = (value as *mut T).cast::<u64>();
    for i in 0..words {
        // SAFETY: word `i` is inside `*value` (`i * 8 + 8 <= size`), aligned (`T`'s alignment is
        // at least 8), and lent exclusively; the caller guarantees `T` is plain data never read
        // again, and a `u64` has no validity requirement.
        unsafe { core::ptr::write_volatile(word_ptr.add(i), 0) };
    }
    let byte_ptr = (value as *mut T).cast::<u8>();
    for offset in words * 8..size {
        // SAFETY: as above, byte by byte.
        unsafe { core::ptr::write_volatile(byte_ptr.add(offset), 0) };
    }
    core::sync::atomic::compiler_fence(core::sync::atomic::Ordering::SeqCst);
}

fn check_input_lengths(aad: Aad<&[u8]>, input: &[u8]) -> Result<(), InputTooLongError> {
    if input.len() > MAX_IN_OUT_LEN {
        return Err(InputTooLongError::new(input.len()));
    }

    // RFC 8439 Section 2.8 says the maximum AAD length is 2**64 - 1, which is
    // never larger than usize::MAX, so we don't need an explicit length
    // check.
    const _USIZE_BOUNDED_BY_U64: u64 = u64_from_usize(usize::MAX);
    let _ = aad;

    Ok(())
}

// Also used by chacha20_poly1305_openssh.
pub(super) fn begin(
    key: &chacha::Key,
    nonce: Nonce,
    aad: Aad<&[u8]>,
    input: &[u8],
    cpu: cpu::Features,
) -> Result<(Counter, poly1305::Key), InputTooLongError> {
    check_input_lengths(aad, input)?;

    let mut key_bytes = [0u8; poly1305::KEY_LEN];
    let counter = key.encrypt_single_block_with_ctr_0(nonce, &mut key_bytes, cpu);
    let poly1305_key = poly1305::Key::new(key_bytes);
    Ok((counter, poly1305_key))
}

fn finish(auth: poly1305::Context, aad_len: usize, in_out_len: usize) -> Tag {
    let mut block = [0u8; poly1305::BLOCK_LEN];
    let (alen, clen) = block.split_at_mut(poly1305::BLOCK_LEN / 2);
    alen.copy_from_slice(&u64::to_le_bytes(u64_from_usize(aad_len)));
    clen.copy_from_slice(&u64::to_le_bytes(u64_from_usize(in_out_len)));
    auth.finish(&block)
}

#[inline]
fn poly1305_update_padded_16(ctx: &mut poly1305::Context, input: &[u8]) {
    let (whole, remainder) = slice::as_chunks(input);
    ctx.update(whole);
    if !remainder.is_empty() {
        let mut block = [0u8; poly1305::BLOCK_LEN];
        sliceutil::overwrite_at_start(&mut block, remainder);
        ctx.update_block(block);
    }
}
