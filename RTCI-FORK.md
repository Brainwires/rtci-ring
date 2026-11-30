# rtci-ring: rtci's fork of ring 0.17.14

Upstream: https://github.com/briansmith/ring, version 0.17.14 as published on crates.io (the
first commit of this repository is the registry tarball, unmodified).

What the fork changes (and nothing else):

1. `src/arithmetic/bigint/boxed_limbs.rs`, `src/arithmetic/bigint/private_exponent.rs`:
   `BoxedLimbs` and `PrivateExponent` implement `Drop`, overwriting their limbs with volatile
   writes and a compiler fence before the allocation is freed (`BoxedLimbs::into_limbs` hands its
   allocation over with `mem::take`). They hold an RSA key pair's primes, CRT exponents and
   `qInv`, and the intermediates of a private-key operation; ring 0.17.14 frees them as they are.
   Test: `tests/rsa_erasure_tests.rs` (fails on the unmodified first commit).
2. `src/aead/chacha20_poly1305/mod.rs`, `integrated.rs` (since 0.17.1401): ChaCha20-Poly1305
   `seal` and `open` leave no copy of the key in a dead stack frame. ring 0.17.14 copies the key
   words into the in/out struct it hands to the integrated assembly (x86-64 with SSE4.1, AArch64
   with NEON), of which the returned tag overwrites only the first 16 bytes, and the x86-64
   assembly stores both key rows in its own frame without clearing them: on every record. Now the
   key is copied into that struct in place and the struct is overwritten after the call
   (volatile writes and a compiler fence, as in 1.), and on x86-64 the assembly's frame (384
   bytes) is overwritten right after it (`erase_stack_below`, 768 bytes: a bulk fill made
   observable to the optimiser, once per record). The fallback path (no SSE4.1 / NEON, other
   targets) runs in a frame of its own with 4 KiB below it overwritten afterwards. CPU registers
   are not erased. Test: `tests/chacha20_poly1305_erasure_tests.rs` (fails on the unmodified
   first commit: the key's second half is found after every seal and open).
3. Packaging, so the crate links beside upstream ring: package name `rtci-ring` (the library is
   still `ring`), `links` and C symbol prefix `rtci_ring_core_0_17_<patch>_` from the version
   (`build.rs`, `src/prefixed.rs`; `rtci_ring_core_0_17_1401_` for 0.17.1401); `pregenerated/`
   regenerated with `RING_PREGENERATE_ASM=1` (perl, NASM 3.02; the build looks for NASM at
   `target/tools/windows/nasm/nasm`) so the prebuilt Windows objects carry that prefix.

Versions: `0.17.<upstream patch><two-digit fork revision>`. 0.17.14 was the first (revision 00 of
ring 0.17.14); 0.17.1401 is revision 01. The number is higher than every earlier rtci-ring
release, as crates.io requires, Cargo's `^0.17.14` requirement takes it, and it can never equal
an upstream ring version: a fork of a future ring 0.17.15 would be 0.17.1500. (A pre-release
such as `0.17.14-rtci.2` sorts below 0.17.14, and build metadata does not make a new version on
crates.io.) Git tags: `v0.17.14-rtci.1` (0.17.14), `v0.17.14-rtci.2` (0.17.1401).

Licences: ring's `LICENSE` (ISC for ring's own code, text in `LICENSE-other-bits`; Apache-2.0
for code from BoringSSL, `LICENSE-BoringSSL`; MIT / Apache-2.0 for `src/polyfill/once_cell`) is
kept unchanged, with every file header; the changed files keep their headers, and this file
states the change (Apache-2.0 section 4(b) for the BoringSSL-derived parts; the two changed
files are ring's own ISC code).
