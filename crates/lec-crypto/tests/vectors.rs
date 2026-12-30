//! Pinned LEC-v1 conformance vectors (crypto core).
//!
//! Any change to the Poseidon parameters, four domain tags, note formulas, key hierarchy or
//! Kemeleon encoding breaks these vectors and therefore requires a hard fork / circuit version
//! bump (Blueprint §1.3, §3.1.1).

use lec_crypto::field::{fp_to_repr, fq_to_repr, point_to_bytes};
use lec_crypto::kem::mlkem_keypair_from_seed_deterministic;
use lec_crypto::keys::derive_account_keys;
use lec_crypto::note::{compute_cm, compute_nf, NotePlaintext};
use lec_crypto::poseidon::{hash, hash_cm, hash_nf, permute, DomainTag};
use lec_primitives::constants::Network;
use pasta_curves::Fp;

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn hx32(s: &str) -> [u8; 32] {
    let v = hex::decode(s).unwrap();
    v.try_into().unwrap()
}

#[test]
fn poseidon_domain_tags_and_permutation_vectors() {
    assert_eq!(
        hex(&fp_to_repr(DomainTag::Cm.value())),
        "72b0b3aa1189a3fc52eb7905b3e61b96788e7b1a3971a1615c10f6f5f5ee370d"
    );
    assert_eq!(
        hex(&fp_to_repr(DomainTag::Ivk.value())),
        "66bb35713a1ae8cfee44c52129360f760ffd004498edfcebef9e82b473d5b535"
    );
    assert_eq!(
        hex(&fp_to_repr(DomainTag::Nct.value())),
        "bf9aa8eab65bd796e659aab9e089c2121c933c1697e9d0679e1670477c39503c"
    );
    assert_eq!(
        hex(&fp_to_repr(DomainTag::Imt.value())),
        "3ed4c69dac5591ccab7ea9462d251e0d73720e0416bd6d0736a58a5eaf1d3327"
    );
    // CKT-1 fifth tag: LEC_POSEIDON_NF (v3 hard fork).
    assert_eq!(
        hex(&fp_to_repr(DomainTag::Nf.value())),
        "985878e27c86d1166b94fc5d06e2bacac8f60f5c64ea7cccbf224fd27048ce00"
    );
    let p = permute([Fp::from(1u64), Fp::from(2u64), Fp::from(3u64)]);
    assert_eq!(
        hex(&fp_to_repr(p[0])),
        "0c2e563719225ddc65742c6dd1c27ad33459292b6cef8c13228a72459378913f"
    );
    assert_eq!(
        hex(&fp_to_repr(p[1])),
        "3bad3cfd51e19dd9aa8b5fc9101cd193216ad5c67c462686067f1b2b0164e53e"
    );
    assert_eq!(
        hex(&fp_to_repr(p[2])),
        "c8b558d9c870ab1ac8fa855bd20c7f689112724e98e1f153c89bd4e2537e5010"
    );
    let h = hash(DomainTag::Nct, &[Fp::from(11u64), Fp::from(22u64)]);
    assert_eq!(
        hex(&fp_to_repr(h)),
        "0d78ea9198d705aad7af72834cbd6232fe0e31a9428b2f951c9cb3756fb9d01a"
    );
}

#[test]
fn note_cm_nf_vectors() {
    let nk = Fp::from(0xDEADBEEFu64);
    let cm = hash_cm(
        Fp::from(1001u64),
        Fp::from(1002u64),
        Fp::from(1003u64),
        Fp::from(1004u64),
        7_000_000,
        Fp::from(1005u64),
    );
    assert_eq!(
        hex(&fp_to_repr(cm)),
        "05067a3da9dbbdaf3edc83ca31b5136cffb5266b4bac7090fad7c6548435a30d"
    );
    let nf = hash_nf(nk, Fp::from(1005u64), cm);
    // CKT-1 v3: nf = Poseidon(LEC_POSEIDON_NF, [PREFIX_NF, nk, rho, cm]).
    assert_eq!(
        hex(&fp_to_repr(nf)),
        "7ed337ab035e8506cabe2b546b0cade92719b09e6c82f2abb25966b21d194e1f"
    );
}

#[test]
fn key_hierarchy_address_and_kemeleon_vectors() {
    let keys = derive_account_keys(&[0x11u8; 32]).unwrap();
    assert_eq!(
        hex(&point_to_bytes(&keys.spending.ak)),
        "8e1b85dc52a3f84dd24f2c5ac700e42611f1daf1725882f6a7ce907a8bbc0c9c"
    );
    assert_eq!(
        hex(&fp_to_repr(keys.spending.nk)),
        "88bf8fa8a3e4daec20ba808e43b8eac7de61c63ad583ccc0fe8fd70337674429"
    );
    assert_eq!(
        hex(&keys.spending.qsk),
        "06358e50e4e72f656fa4c0fe5e331bcad1fd12d6a39195c97c1473845542f741"
    );
    assert_eq!(
        hex(&keys.viewing.qk),
        "51d4dca1dbe718a25fad88683a644aa49ebe0db160b4e256210a8f887d08eeac"
    );
    assert_eq!(
        hex(&fq_to_repr(keys.viewing.ivk)),
        // CKT-1 v3: ivk = direct Poseidon(Ivk, ak, nk) output scalar (no XOF step).
        "dcedd24366c3fa545383d929316e4e1fb2941dee0fad8581ac6faecf2c3c0219"
    );
    assert_eq!(
        hex(&keys.viewing.x25519_pk),
        "262ed1cf900be455d272e210e89f7c8bf8bd87772c40d4d14cfdc11af9956779"
    );
    assert_eq!(
        hex(blake3::hash(&keys.viewing.mlkem_ek_kemeleon).as_bytes()),
        "65ed73d3d3984ac204e2356d2b4a3c1196cf748d3fc98ec65d824642f24b9632"
    );

    let zu = keys.unified_address(Network::Mainnet, 0).unwrap();
    let zu_str = zu.encode(Network::Mainnet).unwrap();
    assert_eq!(zu_str.len(), 2710);
    assert!(zu_str.starts_with("zu1q9xqz2cqd3jazrld6v07g4hn88gtnjeq3hx"));
    assert_eq!(
        keys.transparent_address(Network::Mainnet)
            .encode(Network::Mainnet)
            .unwrap(),
        "tu1q9x067a4lfsn8r3txc0pd5f0v024pgt2u6kskgjarz"
    );
    assert_eq!(
        hex(&keys.account_id),
        "fd7bb5fa61338e2b361e16d12f63d550a16ae6ad"
    );

    let (ek_kem, ek_raw) = mlkem_keypair_from_seed_deterministic(&[0x42u8; 64]).unwrap();
    assert_eq!(
        hex(blake3::hash(&ek_kem).as_bytes()),
        "eb7f994f861e65428aaca4d24acc7159978b3c73ab7be2e21c2814e5873b84ee"
    );
    assert_eq!(
        hex(blake3::hash(&ek_raw).as_bytes()),
        "9a9f86fbccb759a0286b6ee6b07f965c96263e8b31ead1737c1044d240426451"
    );

    // Fixed note with explicit rseed → cm/nf vectors.
    let addr = keys.unified_address(Network::Mainnet, 0).unwrap();
    let note = NotePlaintext::new_with_rseed(
        42_000_000,
        [0x55u8; 32],
        fp_to_repr(Fp::from(1005u64)),
        addr.orchard.d,
        addr.orchard.pk_d,
    )
    .unwrap();
    let cm = compute_cm(&note).unwrap();
    assert_eq!(
        hex(&fp_to_repr(cm)),
        "af598e0b61bb27fc2ac303bb7f3a452ada467179009384fb3ddb33c90858a239"
    );
    let nf = compute_nf(keys.spending.nk, &note, cm).unwrap();
    assert_eq!(
        hex(&fp_to_repr(nf)),
        "aa2dbb9a4352032bef7ff5ca9942eb563b2f1b8c58f22d8e8393cd74c74f6609"
    );
    let _ = hx32("05067a3da9dbbdaf3edc83ca31b5136cffb5266b4bac7090fad7c6548435a30d");
}
