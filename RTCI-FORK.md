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
2. Packaging, so the crate links beside upstream ring: package name `rtci-ring` (the library is
   still `ring`), `links = "rtci_ring_core_0_17_14_"`, C symbol prefix `rtci_ring_core_0_17_14_`
   (`build.rs`, `src/prefixed.rs`); `pregenerated/` regenerated with `RING_PREGENERATE_ASM=1`
   (perl, NASM 3.02) so the prebuilt Windows objects carry that prefix.

Licences: ring's `LICENSE` (ISC for ring's own code, text in `LICENSE-other-bits`; Apache-2.0
for code from BoringSSL, `LICENSE-BoringSSL`; MIT / Apache-2.0 for `src/polyfill/once_cell`) is
kept unchanged, with every file header; the changed files keep their headers, and this file
states the change (Apache-2.0 section 4(b) for the BoringSSL-derived parts; the two changed
files are ring's own ISC code).
