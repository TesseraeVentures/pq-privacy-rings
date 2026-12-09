//! Goldilocks prime field `Fp` (`p = 2^64 - 2^32 + 1`) and quadratic extension `Fp2 = Fp[X]/(X^2 - 7)`
//! for pure hash-based FRI-STARK verification in `no_std` Solana sBPF.

/// Goldilocks prime: `P = 2^64 - 2^32 + 1 = 0xFFFF_FFFF_0000_0001`.
pub const GOLDILOCKS_P: u64 = 0xFFFF_FFFF_0000_0001;

/// `EPSILON = 2^32 - 1 = 2^64 mod P`.
const EPSILON: u64 = 0xFFFF_FFFF;

/// Multiplicative generator of `Fp*`: `7`.
pub const GENERATOR: u64 = 7;

/// Primitive `2^32`-th root of unity in `Fp`: `7^((P - 1) / 2^32) mod P = 1753635133440165772`.
pub const TWO_ADIC_ROOT_32: u64 = 1_753_635_133_440_165_772;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct Fp(pub u64);

impl Fp {
    pub const ZERO: Self = Self(0);
    pub const ONE: Self = Self(1);

    #[inline]
    pub const fn new(x: u64) -> Self {
        if x >= GOLDILOCKS_P {
            Self(x - GOLDILOCKS_P)
        } else {
            Self(x)
        }
    }

    #[inline]
    pub const fn from_u128(x: u128) -> Self {
        Self((x % (GOLDILOCKS_P as u128)) as u64)
    }

    #[inline]
    pub const fn canonical(self) -> u64 {
        if self.0 >= GOLDILOCKS_P {
            self.0 - GOLDILOCKS_P
        } else {
            self.0
        }
    }

    #[inline]
    pub const fn add(self, rhs: Self) -> Self {
        let a = self.canonical();
        let b = rhs.canonical();
        let (sum, carry) = a.overflowing_add(b);
        if carry {
            Self::new(sum.wrapping_add(EPSILON))
        } else {
            Self::new(sum)
        }
    }

    #[inline]
    pub const fn sub(self, rhs: Self) -> Self {
        let a = self.canonical();
        let b = rhs.canonical();
        if a >= b {
            Self(a - b)
        } else {
            Self(GOLDILOCKS_P - (b - a))
        }
    }

    #[inline]
    pub const fn neg(self) -> Self {
        let a = self.canonical();
        if a == 0 {
            Self::ZERO
        } else {
            Self(GOLDILOCKS_P - a)
        }
    }

    /// Fast 64x64 -> 128-bit multiply using only native 64-bit ops (avoids slow sBPF `__multi3`),
    /// followed by Goldilocks shift-reduction (`2^64 == EPSILON mod P`).
    #[inline(always)]
    pub const fn mul(self, rhs: Self) -> Self {
        let a = self.canonical();
        let b = rhs.canonical();
        let a_lo = a & EPSILON;
        let a_hi = a >> 32;
        let b_lo = b & EPSILON;
        let b_hi = b >> 32;

        let p0 = a_lo * b_lo;
        let p1 = a_lo * b_hi;
        let p2 = a_hi * b_lo;
        let p3 = a_hi * b_hi;

        let mid = (p0 >> 32) + (p1 & EPSILON) + (p2 & EPSILON);
        let lo = (p0 & EPSILON) | (mid << 32);
        let hi = p3 + (p1 >> 32) + (p2 >> 32) + (mid >> 32);

        let hi_hi = hi >> 32;
        let hi_lo = hi & EPSILON;

        let (t0, borrow) = lo.overflowing_sub(hi_hi);
        let t0 = if borrow { t0.wrapping_sub(EPSILON) } else { t0 };
        let t1 = hi_lo * EPSILON;
        let (res, carry) = t0.overflowing_add(t1);
        let res = if carry { res.wrapping_add(EPSILON) } else { res };
        Self::new(res)
    }

    /// Multiply by `2^k` (`1 <= k <= 6`) in 6 native 64-bit instructions (`2^64 == EPSILON mod P`).
    #[inline(always)]
    pub const fn mul_pow2(self, k: u32) -> Self {
        let a = self.canonical();
        let lo = a << k;
        let hi = a >> (64 - k);
        let (res, carry) = lo.overflowing_add(hi * EPSILON);
        let res = if carry { res.wrapping_add(EPSILON) } else { res };
        Self::new(res)
    }

    #[inline]
    pub const fn square(self) -> Self {
        self.mul(self)
    }

    #[inline]
    pub const fn pow7(self) -> Self {
        let x2 = self.square();
        let x3 = x2.mul(self);
        let x4 = x2.square();
        x4.mul(x3)
    }

    pub const fn pow(self, mut exp: u64) -> Self {
        let mut base = self;
        let mut acc = Self::ONE;
        while exp > 0 {
            if (exp & 1) == 1 {
                acc = acc.mul(base);
            }
            base = base.square();
            exp >>= 1;
        }
        acc
    }

    /// Multiplicative inverse via Fermat's Little Theorem (`a^(P-2) mod P`).
    pub const fn inv(self) -> Option<Self> {
        if self.canonical() == 0 {
            None
        } else {
            Some(self.pow(GOLDILOCKS_P - 2))
        }
    }

    /// Primitive `2^log_n`-th root of unity (`0 <= log_n <= 32`).
    pub const fn two_adic_root(log_n: u32) -> Self {
        debug_assert!(log_n <= 32);
        let mut r = Self(TWO_ADIC_ROOT_32);
        let mut k = 32 - log_n;
        while k > 0 {
            r = r.square();
            k -= 1;
        }
        r
    }

    #[inline]
    pub const fn to_le_bytes(self) -> [u8; 8] {
        self.canonical().to_le_bytes()
    }

    #[inline]
    pub const fn from_le_bytes_mod(bytes: [u8; 8]) -> Self {
        Self::new(u64::from_le_bytes(bytes))
    }
}

/// Quadratic extension `Fp2 = Fp[X] / (X^2 - 7)` providing ~128-bit FRI soundness.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Fp2 {
    pub c0: Fp,
    pub c1: Fp,
}

impl Fp2 {
    pub const ZERO: Self = Self {
        c0: Fp::ZERO,
        c1: Fp::ZERO,
    };
    pub const ONE: Self = Self {
        c0: Fp::ONE,
        c1: Fp::ZERO,
    };

    #[inline]
    pub const fn from_base(x: Fp) -> Self {
        Self { c0: x, c1: Fp::ZERO }
    }

    #[inline]
    pub const fn new(c0: Fp, c1: Fp) -> Self {
        Self { c0, c1 }
    }

    #[inline]
    pub const fn add(self, rhs: Self) -> Self {
        Self {
            c0: self.c0.add(rhs.c0),
            c1: self.c1.add(rhs.c1),
        }
    }

    #[inline]
    pub const fn sub(self, rhs: Self) -> Self {
        Self {
            c0: self.c0.sub(rhs.c0),
            c1: self.c1.sub(rhs.c1),
        }
    }

    #[inline]
    pub const fn mul(self, rhs: Self) -> Self {
        // (a0 + a1*w)(b0 + b1*w) = (a0*b0 + 7*a1*b1) + (a0*b1 + a1*b0)*w
        let a0b0 = self.c0.mul(rhs.c0);
        let a1b1 = self.c1.mul(rhs.c1);
        let c0 = a0b0.add(a1b1.mul(Fp(GENERATOR)));
        let c1 = self.c0.mul(rhs.c1).add(self.c1.mul(rhs.c0));
        Self { c0, c1 }
    }

    #[inline]
    pub const fn mul_base(self, s: Fp) -> Self {
        Self {
            c0: self.c0.mul(s),
            c1: self.c1.mul(s),
        }
    }

    #[inline]
    pub const fn inv(self) -> Option<Self> {
        // (a0 + a1*w)^-1 = (a0 - a1*w) / (a0^2 - 7*a1^2)
        let norm = self.c0.square().sub(self.c1.square().mul(Fp(GENERATOR)));
        match norm.inv() {
            Some(inv_norm) => Some(Self {
                c0: self.c0.mul(inv_norm),
                c1: self.c1.neg().mul(inv_norm),
            }),
            None => None,
        }
    }

    #[inline]
    pub const fn to_le_bytes(self) -> [u8; 16] {
        let mut out = [0u8; 16];
        let a = self.c0.to_le_bytes();
        let b = self.c1.to_le_bytes();
        let mut i = 0;
        while i < 8 {
            out[i] = a[i];
            out[i + 8] = b[i];
            i += 1;
        }
        out
    }

    #[inline]
    pub const fn from_le_bytes_mod(bytes: [u8; 16]) -> Self {
        let mut a = [0u8; 8];
        let mut b = [0u8; 8];
        let mut i = 0;
        while i < 8 {
            a[i] = bytes[i];
            b[i] = bytes[i + 8];
            i += 1;
        }
        Self {
            c0: Fp::from_le_bytes_mod(a),
            c1: Fp::from_le_bytes_mod(b),
        }
    }
}

/// Convert 32 bytes into 4 canonical Goldilocks field elements (`[Fp; 4]`).
#[inline]
pub fn bytes32_to_fp4(bytes: &[u8; 32]) -> [Fp; 4] {
    let mut out = [Fp::ZERO; 4];
    let mut i = 0;
    while i < 4 {
        let mut limb = [0u8; 8];
        limb.copy_from_slice(&bytes[i * 8..(i + 1) * 8]);
        out[i] = Fp::from_le_bytes_mod(limb);
        i += 1;
    }
    out
}

/// Convert 4 Goldilocks field elements (`[Fp; 4]`) into 32 canonical little-endian bytes.
#[inline]
pub fn fp4_to_bytes32(fp4: &[Fp; 4]) -> [u8; 32] {
    let mut out = [0u8; 32];
    let mut i = 0;
    while i < 4 {
        out[i * 8..(i + 1) * 8].copy_from_slice(&fp4[i].to_le_bytes());
        i += 1;
    }
    out
}

/// Prover-only in-place radix-2 NTT over `Fp` (not compiled into the `no_std` Solana verifier).
#[cfg(feature = "std")]
pub fn ntt_in_place(values: &mut [Fp]) {
    let n = values.len();
    assert!(n.is_power_of_two());
    let log_n = n.trailing_zeros();

    // Bit-reversal permutation
    for i in 0..n {
        let j = i.reverse_bits() >> (usize::BITS - log_n);
        if i < j {
            values.swap(i, j);
        }
    }

    let mut len = 2;
    let mut stage = 1u32;
    while len <= n {
        let w_len = Fp::two_adic_root(stage);
        let half = len / 2;
        for chunk in values.chunks_exact_mut(len) {
            let mut w = Fp::ONE;
            for j in 0..half {
                let u = chunk[j];
                let v = chunk[j + half].mul(w);
                chunk[j] = u.add(v);
                chunk[j + half] = u.sub(v);
                w = w.mul(w_len);
            }
        }
        len <<= 1;
        stage += 1;
    }
}

/// Prover-only inverse radix-2 NTT over `Fp`.
#[cfg(feature = "std")]
pub fn intt_in_place(values: &mut [Fp]) {
    let n = values.len();
    assert!(n.is_power_of_two());
    ntt_in_place(values);
    values[1..].reverse();
    let inv_n = Fp::new(n as u64).inv().expect("power of two is invertible");
    for v in values.iter_mut() {
        *v = v.mul(inv_n);
    }
}

/// Prover-only coset LDE evaluation: evaluate polynomial `coeffs` on `shift * <omega_lde>`.
#[cfg(feature = "std")]
pub fn evaluate_coset_lde(coeffs: &[Fp], blowup: usize, shift: Fp) -> Vec<Fp> {
    let n = coeffs.len() * blowup;
    assert!(n.is_power_of_two());
    let mut buf = vec![Fp::ZERO; n];
    let mut s = Fp::ONE;
    for (i, &c) in coeffs.iter().enumerate() {
        buf[i] = c.mul(s);
        s = s.mul(shift);
    }
    ntt_in_place(&mut buf);
    buf
}
