use crate::error::CoreError;
use alloy_primitives::U256;
use ark_bn254::{Bn254, Fq, Fq12, Fq2, Fr, G1Affine, G1Projective, G2Affine};
use ark_ec::pairing::Pairing;
use ark_ec::{AffineRepr, CurveGroup};
use ark_ff::{BigInteger, Field, PrimeField};
use std::str::FromStr;
use std::sync::LazyLock;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Groth16Proof {
    pub a: G1Affine,
    pub b: G2Affine,
    pub c: G1Affine,
}

pub struct EmbeddedVerifyingKey {
    pub alpha_g1: G1Affine,
    pub beta_g2: G2Affine,
    pub gamma_g2: G2Affine,
    pub delta_g2: G2Affine,
    pub ic: [G1Affine; 7],
}

fn fq_dec(s: &str) -> Fq {
    Fq::from_str(s).expect("valid Fq constant")
}

fn g1_dec(x: &str, y: &str) -> G1Affine {
    let pt = G1Affine::new_unchecked(fq_dec(x), fq_dec(y));
    assert!(pt.is_on_curve());
    assert!(pt.is_in_correct_subgroup_assuming_on_curve());
    pt
}

fn g2_solidity_dec(x_c1: &str, x_c0: &str, y_c1: &str, y_c0: &str) -> G2Affine {
    let x = Fq2::new(fq_dec(x_c0), fq_dec(x_c1));
    let y = Fq2::new(fq_dec(y_c0), fq_dec(y_c1));
    let pt = G2Affine::new_unchecked(x, y);
    assert!(pt.is_on_curve());
    assert!(pt.is_in_correct_subgroup_assuming_on_curve());
    pt
}

pub static TORNADO_VERIFYING_KEY: LazyLock<EmbeddedVerifyingKey> =
    LazyLock::new(|| EmbeddedVerifyingKey {
        alpha_g1: g1_dec(
            "20692898189092739278193869274495556617788530808486270118371701516666252877969",
            "11713062878292653967971378194351968039596396853904572879488166084231740557279",
        ),
        beta_g2: g2_solidity_dec(
            "12168528810181263706895252315640534818222943348193302139358377162645029937006",
            "281120578337195720357474965979947690431622127986816839208576358024608803542",
            "16129176515713072042442734839012966563817890688785805090011011570989315559913",
            "9011703453772030375124466642203641636825223906145908770308724549646909480510",
        ),
        gamma_g2: g2_solidity_dec(
            "11559732032986387107991004021392285783925812861821192530917403151452391805634",
            "10857046999023057135944570762232829481370756359578518086990519993285655852781",
            "4082367875863433681332203403145435568316851327593401208105741076214120093531",
            "8495653923123431417604973247489272438418190587263600148770280649306958101930",
        ),
        delta_g2: g2_solidity_dec(
            "21280594949518992153305586783242820682644996932183186320680800072133486887432",
            "150879136433974552800030963899771162647715069685890547489132178314736470662",
            "1081836006956609894549771334721413187913047383331561601606260283167615953295",
            "11434086686358152335540554643130007307617078324975981257823476472104616196090",
        ),
        ic: [
            g1_dec(
                "16225148364316337376768119297456868908427925829817748684139175309620217098814",
                "5167268689450204162046084442581051565997733233062478317813755636162413164690",
            ),
            g1_dec(
                "12882377842072682264979317445365303375159828272423495088911985689463022094260",
                "19488215856665173565526758360510125932214252767275816329232454875804474844786",
            ),
            g1_dec(
                "13083492661683431044045992285476184182144099829507350352128615182516530014777",
                "602051281796153692392523702676782023472744522032670801091617246498551238913",
            ),
            g1_dec(
                "9732465972180335629969421513785602934706096902316483580882842789662669212890",
                "2776526698606888434074200384264824461688198384989521091253289776235602495678",
            ),
            g1_dec(
                "8586364274534577154894611080234048648883781955345622578531233113180532234842",
                "21276134929883121123323359450658320820075698490666870487450985603988214349407",
            ),
            g1_dec(
                "4910628533171597675018724709631788948355422829499855033965018665300386637884",
                "20532468890024084510431799098097081600480376127870299142189696620752500664302",
            ),
            g1_dec(
                "15335858102289947642505450692012116222827233918185150176888641903531542034017",
                "5311597067667671581646709998171703828965875677637292315055030353779531404812",
            ),
        ],
    });

pub fn verify_groth16_proof(
    proof: &Groth16Proof,
    public_inputs: &[Fr; 6],
) -> Result<(), CoreError> {
    if !proof.a.is_on_curve()
        || !proof.a.is_in_correct_subgroup_assuming_on_curve()
        || !proof.b.is_on_curve()
        || !proof.b.is_in_correct_subgroup_assuming_on_curve()
        || !proof.c.is_on_curve()
        || !proof.c.is_in_correct_subgroup_assuming_on_curve()
    {
        return Err(CoreError::ProofVerificationFailed);
    }

    let vk = &*TORNADO_VERIFYING_KEY;
    let mut vk_x: G1Projective = vk.ic[0].into();
    for (idx, pub_in) in public_inputs.iter().enumerate() {
        vk_x += vk.ic[idx + 1] * *pub_in;
    }

    let neg_a = -proof.a;
    let p_g1 = [neg_a, vk.alpha_g1, vk_x.into_affine(), proof.c];
    let p_g2 = [proof.b, vk.beta_g2, vk.gamma_g2, vk.delta_g2];

    let paired = Bn254::multi_pairing(p_g1, p_g2);
    if paired.0 == Fq12::ONE {
        Ok(())
    } else {
        Err(CoreError::ProofVerificationFailed)
    }
}

fn fq_to_be32(val: Fq) -> [u8; 32] {
    let be = val.into_bigint().to_bytes_be();
    let mut out = [0u8; 32];
    let start = 32usize.saturating_sub(be.len());
    out[start..].copy_from_slice(&be);
    out
}

pub fn encode_solidity_proof(proof: &Groth16Proof) -> [u8; 256] {
    let mut out = [0u8; 256];
    if let Some((ax, ay)) = proof.a.xy() {
        out[0..32].copy_from_slice(&fq_to_be32(ax));
        out[32..64].copy_from_slice(&fq_to_be32(ay));
    }
    if let Some((bx, by)) = proof.b.xy() {
        out[64..96].copy_from_slice(&fq_to_be32(bx.c1));
        out[96..128].copy_from_slice(&fq_to_be32(bx.c0));
        out[128..160].copy_from_slice(&fq_to_be32(by.c1));
        out[160..192].copy_from_slice(&fq_to_be32(by.c0));
    }
    if let Some((cx, cy)) = proof.c.xy() {
        out[192..224].copy_from_slice(&fq_to_be32(cx));
        out[224..256].copy_from_slice(&fq_to_be32(cy));
    }
    out
}

pub fn decode_solidity_proof_words(proof_bytes: &[u8; 256]) -> [U256; 8] {
    let mut words = [U256::ZERO; 8];
    for (i, w) in words.iter_mut().enumerate() {
        let mut slice = [0u8; 32];
        slice.copy_from_slice(&proof_bytes[i * 32..(i + 1) * 32]);
        *w = U256::from_be_bytes(slice);
    }
    words
}
