//! `MULFIELD`'s field: `K = GF(2)[Y] / (Y^64 + Y^4 + Y^3 + Y + 1)` and `E = K[X] / (X^3 + X + 1)`, as the
//! leanPCS companion draft (`eip-draft-mulfield.md`) specifies them. An element of `E` is the word
//! `a | b << 64 | c << 128` for `a + bX + cX^2`; the top 64 bits are ignored.

/// The carry-less product of two 64-bit polynomials.
fn clmul(a: u64, b: u64) -> u128 {
    let mut out = 0u128;
    for i in 0..64 {
        if (b >> i) & 1 == 1 {
            out ^= u128::from(a) << i;
        }
    }
    out
}

/// A 128-bit polynomial modulo `Y^64 + Y^4 + Y^3 + Y + 1`.
fn reduce(x: u128) -> u64 {
    // Y^64 = Y^4 + Y^3 + Y + 1, so the high half h folds to h·(Y^4 + Y^3 + Y + 1), at most 68 bits.
    let fold = |h: u128| h ^ (h << 1) ^ (h << 3) ^ (h << 4);
    let once = (x & u128::from(u64::MAX)) ^ fold(x >> 64);
    ((once & u128::from(u64::MAX)) ^ fold(once >> 64)) as u64
}

fn mul_k(a: u64, b: u64) -> u64 {
    reduce(clmul(a, b))
}

/// The product of two elements of `E`, as three limbs, lowest first.
#[must_use]
pub fn mul(a: [u64; 3], b: [u64; 3]) -> [u64; 3] {
    let c0 = mul_k(a[0], b[0]);
    let c1 = mul_k(a[0], b[1]) ^ mul_k(a[1], b[0]);
    let c2 = mul_k(a[0], b[2]) ^ mul_k(a[1], b[1]) ^ mul_k(a[2], b[0]);
    let c3 = mul_k(a[1], b[2]) ^ mul_k(a[2], b[1]);
    let c4 = mul_k(a[2], b[2]);
    // X^3 = X + 1 and X^4 = X^2 + X.
    [c0 ^ c3, c1 ^ c3 ^ c4, c2 ^ c4]
}

/// `MULFIELD` on two 32-byte big-endian words.
#[must_use]
pub fn mul_words(a: &[u8; 32], b: &[u8; 32]) -> [u8; 32] {
    let limbs = |w: &[u8; 32]| {
        let l = |i: usize| u64::from_be_bytes(w[24 - 8 * i..32 - 8 * i].try_into().expect("8 bytes"));
        [l(0), l(1), l(2)]
    };
    let p = mul(limbs(a), limbs(b));
    let mut out = [0; 32];
    for (i, limb) in p.iter().enumerate() {
        out[24 - 8 * i..32 - 8 * i].copy_from_slice(&limb.to_be_bytes());
    }
    out
}

#[cfg(test)]
mod tests {
    use super::mul_words;

    fn w(s: &str) -> [u8; 32] {
        hex::decode(s).unwrap().try_into().unwrap()
    }

    /// The draft's test cases.
    #[test]
    fn the_drafts_cases() {
        let cases = [
            (
                "0000000000000000000000000000000000000000000000000000000000000000",
                "00000000000000000000000000000000ffffffffffffffffffffffffffffffff",
                "0000000000000000000000000000000000000000000000000000000000000000",
            ),
            (
                "0000000000000000000000000000000000000000000000000000000000000001",
                "000000000000000089abcdef012345670123456789abcdef1122334455667788",
                "000000000000000089abcdef012345670123456789abcdef1122334455667788",
            ),
            (
                "0000000000000000000000000000000000000000000000008000000000000000",
                "0000000000000000000000000000000000000000000000000000000000000002",
                "000000000000000000000000000000000000000000000000000000000000001b",
            ),
            (
                "0000000000000000000000000000000000000000000000010000000000000000",
                "0000000000000000000000000000000000000000000000010000000000000000",
                "0000000000000000000000000000000100000000000000000000000000000000",
            ),
            (
                "0000000000000000000000000000000100000000000000000000000000000000",
                "0000000000000000000000000000000000000000000000010000000000000000",
                "0000000000000000000000000000000000000000000000010000000000000001",
            ),
            (
                "0000000000000000000000000000000100000000000000000000000000000000",
                "0000000000000000000000000000000100000000000000000000000000000000",
                "0000000000000000000000000000000100000000000000010000000000000000",
            ),
            (
                "deadbeefcafebabe000000000000000000000000000000000000000000000003",
                "ffffffffffffffff000000000000000000000000000000000000000000000005",
                "000000000000000000000000000000000000000000000000000000000000000f",
            ),
            (
                "000000000000000089abcdef012345670123456789abcdef1122334455667788",
                "000000000000000076543210fedcba98fedcba98765432108877665544332211",
                "00000000000000009b5b56e683333f9a34fe0837b98372ec0582f07534f387ac",
            ),
            (
                "000000000000000089abcdef012345670123456789abcdef1122334455667788",
                "000000000000000077a03c15498943f1e174884492d38e2a9140e3533b154f69",
                "0000000000000000000000000000000000000000000000000000000000000001",
            ),
        ];
        for (a, b, p) in cases {
            assert_eq!(mul_words(&w(a), &w(b)), w(p), "{a} {b}");
            assert_eq!(mul_words(&w(b), &w(a)), w(p), "{b} {a}");
        }
    }
}
