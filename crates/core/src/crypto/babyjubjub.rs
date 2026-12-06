use crate::crypto::test_bit;
use ark_bn254::Fr;
use ark_ff::{AdditiveGroup, Field};
use num_bigint::BigInt;

pub const A_COEFF: u64 = 168_700;
pub const D_COEFF: u64 = 168_696;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AffinePoint {
    pub x: Fr,
    pub y: Fr,
}

#[derive(Clone, Copy, Debug)]
pub struct ProjectivePoint {
    pub x: Fr,
    pub y: Fr,
    pub z: Fr,
}

impl AffinePoint {
    pub fn identity() -> Self {
        Self {
            x: Fr::ZERO,
            y: Fr::ONE,
        }
    }

    pub fn to_projective(self) -> ProjectivePoint {
        ProjectivePoint {
            x: self.x,
            y: self.y,
            z: Fr::ONE,
        }
    }

    pub fn mul_scalar(&self, scalar: &BigInt) -> AffinePoint {
        let mut acc = ProjectivePoint {
            x: Fr::ZERO,
            y: Fr::ONE,
            z: Fr::ONE,
        };
        let mut base = self.to_projective();
        let (_, le_bytes) = scalar.to_bytes_le();
        let bit_len = scalar.bits() as usize;

        for bit_idx in 0..bit_len {
            if test_bit(&le_bytes, bit_idx) {
                acc = acc.add(&base);
            }
            base = base.add(&base);
        }
        acc.to_affine()
    }
}

impl ProjectivePoint {
    pub fn to_affine(self) -> AffinePoint {
        if self.z == Fr::ZERO {
            return AffinePoint {
                x: Fr::ZERO,
                y: Fr::ZERO,
            };
        }
        let z_inv = self.z.inverse().expect("non-zero z has inverse");
        AffinePoint {
            x: self.x * z_inv,
            y: self.y * z_inv,
        }
    }

    #[allow(clippy::many_single_char_names)]
    pub fn add(&self, other: &ProjectivePoint) -> ProjectivePoint {
        let d = Fr::from(D_COEFF);
        let a_param = Fr::from(A_COEFF);

        let a = self.z * other.z;
        let b = a.square();
        let c = self.x * other.x;
        let dxy = self.y * other.y;
        let e = d * c * dxy;
        let f = b - e;
        let g = b + e;

        let aux = (self.x + self.y) * (other.x + other.y) - c - dxy;
        let x3 = a * f * aux;
        let ac = a_param * c;
        let y3 = a * g * (dxy - ac);
        let z3 = f * g;

        ProjectivePoint {
            x: x3,
            y: y3,
            z: z3,
        }
    }
}
