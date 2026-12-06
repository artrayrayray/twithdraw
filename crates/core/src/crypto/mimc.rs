use alloy_primitives::keccak256;
use ark_bn254::Fr;
use ark_ff::{Field, PrimeField};
use std::sync::LazyLock;

const ROUNDS: usize = 220;

static ROUND_CONSTANTS: LazyLock<[Fr; ROUNDS]> = LazyLock::new(|| {
    let mut constants = [Fr::from(0u64); ROUNDS];
    let mut cur = keccak256(b"mimcsponge");
    for slot in constants.iter_mut().take(ROUNDS - 1).skip(1) {
        cur = keccak256(cur.as_slice());
        *slot = Fr::from_be_bytes_mod_order(cur.as_slice());
    }
    constants
});

#[inline]
fn pow5(x: Fr) -> Fr {
    let x2 = x.square();
    x2.square() * x
}

fn feistel(mut xl: Fr, mut xr: Fr, k: Fr) -> (Fr, Fr) {
    let constants = &*ROUND_CONSTANTS;
    let last = ROUNDS - 1;

    xr += pow5(xl + k);
    std::mem::swap(&mut xl, &mut xr);

    for c in &constants[1..last] {
        xr += pow5(xl + k + *c);
        std::mem::swap(&mut xl, &mut xr);
    }

    xr += pow5(xl + k + constants[last]);
    (xl, xr)
}

pub fn mimc_sponge_two(left: Fr, right: Fr) -> Fr {
    let mut r = Fr::from(0u64);
    let mut c = Fr::from(0u64);
    r += left;
    (r, c) = feistel(r, c, Fr::from(0u64));
    r += right;
    (r, _) = feistel(r, c, Fr::from(0u64));
    r
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::str::FromStr;

    #[test]
    fn round_constants_match_circomlib() {
        let c = &*ROUND_CONSTANTS;
        assert_eq!(c[0], Fr::from(0u64));
        assert_eq!(
            c[1],
            Fr::from_str(
                "7120861356467848435263064379192047478074060781135320967663101236819528304084"
            )
            .unwrap()
        );
        assert_eq!(
            c[2],
            Fr::from_str(
                "5024705281721889198577876690145313457398658950011302225525409148828000436681"
            )
            .unwrap()
        );
        assert_eq!(
            c[218],
            Fr::from_str(
                "2119542016932434047340813757208803962484943912710204325088879681995922344971"
            )
            .unwrap()
        );
        assert_eq!(c[219], Fr::from(0u64));
    }

    #[test]
    fn matches_contract_hash_left_right() {
        let h1 = mimc_sponge_two(Fr::from(100u64), Fr::from(200u64));
        assert_eq!(
            h1,
            Fr::from_str(
                "19959340151377300313091727919972631675102727336775656950865944133482941692341"
            )
            .unwrap()
        );

        let h2 = mimc_sponge_two(Fr::from(1u64), Fr::from(2u64));
        assert_eq!(
            h2,
            Fr::from_str(
                "19814528709687996974327303300007262407299502847885145507292406548098437687919"
            )
            .unwrap()
        );
    }
}
