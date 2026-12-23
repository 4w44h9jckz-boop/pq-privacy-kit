//! ML-KEM-512, ML-KEM-768, ML-KEM-1024 (FIPS 203) and X-Wing (draft-connolly-cfrg-xwing-kem-06),
//! printed as Rust from the constant-time programs in `spec/kem` (`lake exe emit-rust`, files in
//! `gen/`).
//!
//! What is proved and what is not:
//! - In Lean, each program passes the constant-time checker, so its trace (branches, memory
//!   indices, loop bounds, operands of division) depends only on its public inputs; the
//!   receiver-key theorems (`KemImpl/RecipientKey.lean`) show the same for encapsulation with the
//!   receiver's key secret, up to a bit set with probability below 2^-257.
//! - The printer (`CT/EmitRust.lean`) and the Rust compiler are not verified. The printed code
//!   is tested: against the Lean interpreter (`src/tests.rs`), against the standards' vectors
//!   and other implementations (`tests/`), and under valgrind's memcheck with the secret inputs
//!   marked undefined.
//! - In Lean, the programs return what FIPS 203's and X-Wing's specifications (`KemSpec`) return,
//!   on every input where each matrix entry samples within 1,029 SHAKE128 blocks (`mlkem_refines`
//!   and `xwing_refines`, `KemImpl/Correct/Main.lean`), and preparing a key then decapsulating
//!   returns the same (`mlkem_prepared_refines`, `xwing_prepared_refines`,
//!   `KemImpl/Correct/Prepared.lean`). That this Rust returns the same rests on the printer and
//!   the compiler, so it is tested.
//!
//! The functions take their randomness as arguments (`*_derand`); the caller draws it from a
//! cryptographic generator. Key and shared-secret outputs are plain arrays: the caller owns them
//! and should overwrite them when done. Internal buffers are overwritten before return.
//!
//! A receiver that decapsulates many ciphertexts with one key can call `prepare` once and then
//! `decaps_prepared`, which does not sample the matrix Â from ρ on each call, nor, for X-Wing,
//! expand the seed. Lean proves that the programs give the shared secrets of the specification
//! (`mlkem_prepared_refines`, `xwing_prepared_refines`); the Rust is tested against `decaps`. A
//! `PreparedKey` has no encoding; its buffers are overwritten when it is dropped.

mod ct;
mod gen;
#[cfg(feature = "plain")]
mod plain_gen;

#[cfg(feature = "memcheck")]
pub use ct::memcheck;

#[cfg(test)]
mod tests;

/// Why an input was refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Error {
    /// An input has the wrong length.
    Length,
    /// The encapsulation key fails FIPS 203's modulus check (§7.2).
    EncapsulationKey,
    /// The decapsulation key fails FIPS 203's hash check (§7.3).
    DecapsulationKey,
}

impl core::fmt::Display for Error {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(match self {
            Error::Length => "input of the wrong length",
            Error::EncapsulationKey => "encapsulation key fails the modulus check",
            Error::DecapsulationKey => "decapsulation key fails the hash check",
        })
    }
}

impl std::error::Error for Error {}

/// One word per byte, as the programs take their inputs.
fn words(b: &[u8]) -> Vec<u64> {
    b.iter().map(|&x| x as u64).collect()
}

/// The programs' outputs are bytes, one per word.
fn to_bytes<const N: usize>(w: &[u64]) -> [u8; N] {
    let mut out = [0u8; N];
    for (o, &x) in out.iter_mut().zip(w) {
        debug_assert!(x < 256);
        *o = x as u8;
    }
    out
}

/// A buffer of words holding secret bytes, overwritten when dropped.
struct Secret(Vec<u64>);

impl Secret {
    fn from_bytes(b: &[u8]) -> Self {
        Secret(words(b))
    }
    fn zeros(n: usize) -> Self {
        Secret(vec![0u64; n])
    }
    /// A copy, for a printed function that takes the buffer mutably but does not write it.
    fn copy(&self) -> Self {
        Secret(self.0.clone())
    }
    /// For memcheck: mark the words undefined.
    #[cfg(feature = "memcheck")]
    fn make_undefined(&self) {
        ct::memcheck::make_undefined(self.0.as_ptr() as *const u8, 8 * self.0.len());
    }
}

impl Drop for Secret {
    fn drop(&mut self) {
        ct::wipe(&mut self.0);
    }
}

/// The API on one set of programs: `gen` (with value barriers) or `plain_gen` (without).
macro_rules! mlkem {
    ($name:ident, $root:ident, $doc:literal, $k:literal, $du:literal, $dv:literal) => {
        #[doc = $doc]
        pub mod $name {
            use crate::{ct, $root::$name as g, to_bytes, words, Error, Secret};

            /// Length of an encapsulation key, `384k + 32`.
            pub const EK_LEN: usize = 384 * $k + 32;
            /// Length of a decapsulation key, `768k + 96`.
            pub const DK_LEN: usize = 768 * $k + 96;
            /// Length of a ciphertext, `32 (d_u k + d_v)`.
            pub const CT_LEN: usize = 32 * ($du * $k + $dv);
            /// Length of a shared secret.
            pub const SS_LEN: usize = 32;

            /// `ML-KEM.KeyGen_internal(d, z)` (Algorithm 16): `(ek, dk)`.
            pub fn keygen_derand(d: &[u8; 32], z: &[u8; 32]) -> ([u8; EK_LEN], [u8; DK_LEN]) {
                let mut d = Secret::from_bytes(d);
                let mut z = Secret::from_bytes(z);
                let mut ek = vec![0u64; EK_LEN];
                let mut dk = Secret::zeros(DK_LEN);
                g::keygen(&mut d.0, &mut z.0, &mut ek, &mut dk.0);
                (to_bytes(&ek), to_bytes(&dk.0))
            }

            /// FIPS 203's input checks on an encapsulation key (§7.2): the length, and that
            /// every coefficient is below `q`. Only the result depends on the key; it is
            /// published on purpose (marked so for memcheck), so the check can run on a key
            /// that is not public, such as a stealth-address receiver's.
            pub fn check_encapsulation_key(ek: &[u8]) -> Result<(), Error> {
                if ek.len() != EK_LEN {
                    return Err(Error::Length);
                }
                let mut w = words(ek);
                let ok = g::ek_check(&mut w);
                ct::declassified(&ok);
                if ok == 1 {
                    Ok(())
                } else {
                    Err(Error::EncapsulationKey)
                }
            }

            /// FIPS 203's input checks on a decapsulation key (§7.3): the length, and that it
            /// holds the hash of its encapsulation key. The result depends on the secret key;
            /// it is published on purpose, as a key that fails the check is not used.
            pub fn check_decapsulation_key(dk: &[u8]) -> Result<(), Error> {
                if dk.len() != DK_LEN {
                    return Err(Error::Length);
                }
                let mut w = Secret::from_bytes(dk);
                let ok = g::dk_check(&mut w.0);
                ct::declassified(&ok);
                if ok == 1 {
                    Ok(())
                } else {
                    Err(Error::DecapsulationKey)
                }
            }

            /// `ML-KEM.Encaps_internal(ek, m)` (Algorithm 17) after the input checks:
            /// `(ct, K)`.
            pub fn encaps_derand(
                ek: &[u8],
                m: &[u8; 32],
            ) -> Result<([u8; CT_LEN], [u8; SS_LEN]), Error> {
                check_encapsulation_key(ek)?;
                let mut ekw = words(ek);
                let mut m = Secret::from_bytes(m);
                let mut ct = vec![0u64; CT_LEN];
                let mut ss = Secret::zeros(SS_LEN);
                g::encaps(&mut ekw, &mut m.0, &mut ct, &mut ss.0);
                Ok((to_bytes(&ct), to_bytes(&ss.0)))
            }

            /// `ML-KEM.Decaps_internal(dk, c)` (Algorithm 18) after the input checks. A
            /// ciphertext of the right length that does not decrypt to itself gives the
            /// implicit-rejection key.
            pub fn decaps(dk: &[u8], ct: &[u8]) -> Result<[u8; SS_LEN], Error> {
                if ct.len() != CT_LEN {
                    return Err(Error::Length);
                }
                check_decapsulation_key(dk)?;
                let mut dkw = Secret::from_bytes(dk);
                // the program reads the encapsulation key held in dk as a separate input
                let mut ekw = Secret::from_bytes(&dk[384 * $k..768 * $k + 32]);
                let mut ctw = words(ct);
                let mut ss = Secret::zeros(SS_LEN);
                g::decaps(&mut dkw.0, &mut ekw.0, &mut ctw, &mut ss.0);
                Ok(to_bytes(&ss.0))
            }

            /// A decapsulation key prepared by `prepare` for `decaps_prepared`: the key, the
            /// encapsulation key it holds, and the matrix Â in NTT form, which `decaps` samples
            /// from ρ on every call. It has no encoding and is not `Clone`; its buffers are
            /// overwritten when it is dropped.
            pub struct PreparedKey {
                dk: Secret,
                ek: Secret,
                a: Secret,
            }

            impl PreparedKey {
                /// For memcheck: mark every byte of the prepared key undefined.
                #[cfg(feature = "memcheck")]
                pub fn make_undefined(&self) {
                    self.dk.make_undefined();
                    self.ek.make_undefined();
                    self.a.make_undefined();
                }
            }

            /// Checks `dk` as `check_decapsulation_key` does (the length, and FIPS 203's hash
            /// check, §7.3), then samples Â from the ρ of the encapsulation key that `dk` holds.
            /// The hash check runs here, once per key; `decaps_prepared` skips it. FIPS 203
            /// §7.3 says "checking of the decapsulation key need not be performed by the
            /// decapsulating party, nor with every execution of ML-KEM.Decaps", while
            /// "Ciphertext checking shall be performed with every execution of ML-KEM.Decaps".
            pub fn prepare(dk: &[u8]) -> Result<PreparedKey, Error> {
                check_decapsulation_key(dk)?;
                let dkw = Secret::from_bytes(dk);
                let mut ekw = Secret::from_bytes(&dk[384 * $k..768 * $k + 32]);
                let mut a = Secret::zeros(256 * $k * $k);
                g::prepare(&mut ekw.0, &mut a.0);
                Ok(PreparedKey { dk: dkw, ek: ekw, a })
            }

            /// `decaps` on a prepared key: the same shared secret for every ciphertext, with Â
            /// read from the key. It checks the ciphertext's length on every call; the key was
            /// checked by `prepare`.
            pub fn decaps_prepared(key: &PreparedKey, ct: &[u8]) -> Result<[u8; SS_LEN], Error> {
                if ct.len() != CT_LEN {
                    return Err(Error::Length);
                }
                // the printed function takes every array mutably; it writes only ss
                let mut dkw = key.dk.copy();
                let mut ekw = key.ek.copy();
                let mut a = key.a.copy();
                let mut ctw = words(ct);
                let mut ss = Secret::zeros(SS_LEN);
                g::decaps_prepared(&mut dkw.0, &mut ekw.0, &mut a.0, &mut ctw, &mut ss.0);
                Ok(to_bytes(&ss.0))
            }
        }
    };
}

macro_rules! xwing {
    ($root:ident) => {
        /// X-Wing (draft-connolly-cfrg-xwing-kem-06): ML-KEM-768 and X25519 with a SHA3-256
        /// combiner.
        pub mod xwing {
            use super::mlkem768;
            use crate::{$root::xwing as g, to_bytes, words, Error, Secret};

            /// Length of a decapsulation key: the 32-byte seed.
            pub const SK_LEN: usize = 32;
            /// Length of an encapsulation key: the ML-KEM-768 key and the X25519 key.
            pub const PK_LEN: usize = 1216;
            /// Length of a ciphertext.
            pub const CT_LEN: usize = 1120;
            /// Length of a shared secret.
            pub const SS_LEN: usize = 32;

            /// The encapsulation key of the decapsulation key `sk` (`GenerateKeyPairDerand`).
            pub fn public_key(sk: &[u8; SK_LEN]) -> [u8; PK_LEN] {
                let mut skw = Secret::from_bytes(sk);
                let mut pk = vec![0u64; PK_LEN];
                g::keygen(&mut skw.0, &mut pk);
                to_bytes(&pk)
            }

            /// FIPS 203's modulus check on the ML-KEM-768 part, and the length. Draft-06 §4 requires
            /// the check in ML-KEM-768's encapsulation; it states nothing about the X25519 part.
            pub fn check_encapsulation_key(pk: &[u8]) -> Result<(), Error> {
                if pk.len() != PK_LEN {
                    return Err(Error::Length);
                }
                mlkem768::check_encapsulation_key(&pk[..mlkem768::EK_LEN])
            }

            /// `EncapsulateDerand(pk, eseed)` after `check_encapsulation_key`: `(ct, ss)`. `eseed` is
            /// the ML-KEM randomness followed by the X25519 ephemeral key.
            pub fn encaps_derand(
                pk: &[u8],
                eseed: &[u8; 64],
            ) -> Result<([u8; CT_LEN], [u8; SS_LEN]), Error> {
                check_encapsulation_key(pk)?;
                let mut pkw = words(pk);
                let mut e = Secret::from_bytes(eseed);
                let mut ct = vec![0u64; CT_LEN];
                let mut ss = Secret::zeros(SS_LEN);
                g::encaps(&mut pkw, &mut e.0, &mut ct, &mut ss.0);
                Ok((to_bytes(&ct), to_bytes(&ss.0)))
            }

            /// `Decapsulate(sk, ct)`. It re-derives the encapsulation key from the seed, so it needs
            /// no key check.
            pub fn decaps(sk: &[u8; SK_LEN], ct: &[u8]) -> Result<[u8; SS_LEN], Error> {
                if ct.len() != CT_LEN {
                    return Err(Error::Length);
                }
                let mut skw = Secret::from_bytes(sk);
                let mut ctw = words(ct);
                let mut ss = Secret::zeros(SS_LEN);
                g::decaps(&mut skw.0, &mut ctw, &mut ss.0);
                Ok(to_bytes(&ss.0))
            }

            /// A decapsulation key prepared by `prepare` for `decaps_prepared`: what `decaps`
            /// derives from the seed on every call (the ML-KEM-768 encapsulation and
            /// decapsulation keys, the X25519 secret and public keys) and ML-KEM-768's matrix Â
            /// in NTT form. It has no encoding and is not `Clone`; its buffers are overwritten
            /// when it is dropped.
            pub struct PreparedKey {
                ek_m: Secret,
                dk_m: Secret,
                sk_x: Secret,
                pk_x: Secret,
                a: Secret,
            }

            impl PreparedKey {
                /// For memcheck: mark every byte of the prepared key undefined.
                #[cfg(feature = "memcheck")]
                pub fn make_undefined(&self) {
                    for s in [&self.ek_m, &self.dk_m, &self.sk_x, &self.pk_x, &self.a] {
                        s.make_undefined();
                    }
                }
            }

            /// Expands the seed `sk` as `decaps` does, and samples ML-KEM-768's Â.
            pub fn prepare(sk: &[u8; SK_LEN]) -> PreparedKey {
                let mut skw = Secret::from_bytes(sk);
                let mut k = PreparedKey {
                    ek_m: Secret::zeros(mlkem768::EK_LEN),
                    dk_m: Secret::zeros(mlkem768::DK_LEN),
                    sk_x: Secret::zeros(32),
                    pk_x: Secret::zeros(32),
                    a: Secret::zeros(256 * 9),
                };
                g::prepare(&mut skw.0, &mut k.ek_m.0, &mut k.dk_m.0, &mut k.sk_x.0, &mut k.pk_x.0, &mut k.a.0);
                k
            }

            /// `decaps` on a prepared key: the same shared secret for every ciphertext.
            pub fn decaps_prepared(key: &PreparedKey, ct: &[u8]) -> Result<[u8; SS_LEN], Error> {
                if ct.len() != CT_LEN {
                    return Err(Error::Length);
                }
                // the printed function takes every array mutably; it writes only ss
                let (mut ek_m, mut dk_m, mut sk_x) = (key.ek_m.copy(), key.dk_m.copy(), key.sk_x.copy());
                let (mut pk_x, mut a) = (key.pk_x.copy(), key.a.copy());
                let mut ctw = words(ct);
                let mut ss = Secret::zeros(SS_LEN);
                g::decaps_prepared(&mut ek_m.0, &mut dk_m.0, &mut sk_x.0, &mut pk_x.0, &mut a.0, &mut ctw, &mut ss.0);
                Ok(to_bytes(&ss.0))
            }
        }
    };
}

mlkem!(mlkem512, gen, "ML-KEM-512 (FIPS 203, k = 2).", 2, 10, 4);
mlkem!(mlkem768, gen, "ML-KEM-768 (FIPS 203, k = 3).", 3, 10, 4);
mlkem!(mlkem1024, gen, "ML-KEM-1024 (FIPS 203, k = 4).", 4, 11, 5);
xwing!(gen);

/// The same API on the same programs compiled without value barriers (feature `plain`), to
/// measure what the barriers cost and to see what the compiler does without them. Not for keys:
/// without the barriers the compiler may turn a mask into a branch or a secret-dependent load,
/// as clang does in the plain C printing (`spec/kem/README.md`, "C and memcheck").
/// `rust/record.py` lists what memcheck reports on it.
/// The six printed programs that `emit-c` also prints as C (ML-KEM-768 and X-Wing), called on
/// words with no input checks, for `ctc/time.py` (PLAN 16.8), which times them beside the C.
/// Not an API: `plain` picks the build without value barriers, which needs the feature `plain`.
#[cfg(feature = "printed")]
#[doc(hidden)]
pub fn printed(plain: bool, prog: &str) -> Option<fn(&mut [Vec<u64>])> {
    macro_rules! table {
        ($root:ident) => {{
            use crate::$root::{mlkem768 as m, xwing as x};
            let f: fn(&mut [Vec<u64>]) = match prog {
                "mlkem768_keygen" => |a| { let [d, z, ek, dk] = a else { panic!("arity") }; m::keygen(d, z, ek, dk) },
                "mlkem768_encaps" => |a| { let [ek, mm, ct, ss] = a else { panic!("arity") }; m::encaps(ek, mm, ct, ss) },
                "mlkem768_decaps" => |a| { let [dk, ek, ct, ss] = a else { panic!("arity") }; m::decaps(dk, ek, ct, ss) },
                "xwing_keygen" => |a| { let [sk, pk] = a else { panic!("arity") }; x::keygen(sk, pk) },
                "xwing_encaps" => |a| { let [pk, e, ct, ss] = a else { panic!("arity") }; x::encaps(pk, e, ct, ss) },
                "xwing_decaps" => |a| { let [sk, ct, ss] = a else { panic!("arity") }; x::decaps(sk, ct, ss) },
                _ => return None,
            };
            Some(f)
        }};
    }
    if plain {
        #[cfg(feature = "plain")]
        return table!(plain_gen);
        #[cfg(not(feature = "plain"))]
        return None;
    }
    table!(gen)
}

#[cfg(feature = "plain")]
pub mod plain {
    mlkem!(mlkem512, plain_gen, "ML-KEM-512 without value barriers.", 2, 10, 4);
    mlkem!(mlkem768, plain_gen, "ML-KEM-768 without value barriers.", 3, 10, 4);
    mlkem!(mlkem1024, plain_gen, "ML-KEM-1024 without value barriers.", 4, 11, 5);
    xwing!(plain_gen);
}
