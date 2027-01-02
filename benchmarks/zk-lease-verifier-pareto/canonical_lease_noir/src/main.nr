mod mimc;

use mimc::mimc_hash_2;

// ERC-ZKCCP Canonical 7-Public-Input Lease Circuit v2.2 (110-Round BN254 MiMC-5)
//
// Strict 1-to-1 mathematical mirror of `canonical_lease.circom` over BN254 Fr:
// enables an apples-to-apples identical-circuit EVM verification comparison across
// Groth16, Universal BN254 PLONK (EF PSE Round 80), and Canonical Noir UltraHonk
// alongside the richer 97K-gate P-256+DSP and 1.47M-gate Recursive UltraHonk tiers.

fn main(
    // Public inputs (exact 7 BN254 Fr elements matching canonical_lease.circom)
    policy_vk_hash: pub Field,
    signer_root: pub Field,
    beacon_round: pub Field,
    seq: pub Field,
    prev_chain: pub Field,
    new_chain: pub Field,
    gate_passed: pub Field,
    // Private witnesses
    prev_seq: u64,
    signer_key_secret: Field,
    observed_metric: u16,
    max_allowed_metric: u16,
    drift_detected: Field,
) {
    // 1. Strict 64-bit bounded monotonic sequence & beacon round range checks
    let beacon_round_u64: u64 = beacon_round as u64;
    assert(beacon_round_u64 as Field == beacon_round);
    assert(seq == (prev_seq as Field) + 1);

    // 2. Cryptographic hardware signer + policy ceiling commitment (110-round MiMC-5)
    let key_bind = mimc_hash_2(signer_key_secret, policy_vk_hash);
    let expected_signer_root = mimc_hash_2(key_bind, max_allowed_metric as Field);
    assert(signer_root == expected_signer_root);

    // 3. Deterministic 16-bit bounded threshold policy evaluation (exact parity with Circom LessEqBits(16))
    let cmp_out: Field = if observed_metric <= max_allowed_metric { 1 } else { 0 };
    assert((drift_detected == 0) | (drift_detected == 1));
    let drift_is_zero: Field = 1 - drift_detected;
    let computed_gate = cmp_out * drift_is_zero;
    assert(gate_passed == computed_gate);

    // 4. Injective 147-bit metadata packing & secret-blinded MiMC-5 chain transition
    let packed_meta: Field = beacon_round
        + seq * 18446744073709551616
        + (observed_metric as Field) * 680564733841876926926749214863536422912
        + drift_detected * 44601490397061246283071436545296723011960832
        + gate_passed * 89202980794122492566142873090593446023921664;

    let chain_mid = mimc_hash_2(prev_chain, packed_meta);
    let expected_new_chain = mimc_hash_2(chain_mid, key_bind);
    assert(new_chain == expected_new_chain);
}

#[test]
fn test_canonical_lease_valid() {
    let policy_vk_hash: Field = 1234567890123456789;
    let signer_key_secret: Field = 9876543210987654321;
    let beacon_round: Field = 35343304;
    let prev_seq: u64 = 0;
    let seq: Field = 1;
    let prev_chain: Field = 0;
    let observed_metric: u16 = 4200;
    let max_allowed_metric: u16 = 7500;
    let drift_detected: Field = 0;
    let gate_passed: Field = 1;

    let key_bind = mimc_hash_2(signer_key_secret, policy_vk_hash);
    let signer_root = mimc_hash_2(key_bind, max_allowed_metric as Field);
    let packed_meta: Field = beacon_round
        + seq * 18446744073709551616
        + (observed_metric as Field) * 680564733841876926926749214863536422912
        + drift_detected * 44601490397061246283071436545296723011960832
        + gate_passed * 89202980794122492566142873090593446023921664;
    let chain_mid = mimc_hash_2(prev_chain, packed_meta);
    let new_chain = mimc_hash_2(chain_mid, key_bind);

    main(
        policy_vk_hash,
        signer_root,
        beacon_round,
        seq,
        prev_chain,
        new_chain,
        gate_passed,
        prev_seq,
        signer_key_secret,
        observed_metric,
        max_allowed_metric,
        drift_detected,
    );
}

#[test(should_fail)]
fn test_canonical_lease_rejects_policy_tamper() {
    let policy_vk_hash: Field = 1234567890123456789;
    let signer_key_secret: Field = 9876543210987654321;
    let beacon_round: Field = 35343304;
    let prev_seq: u64 = 0;
    let seq: Field = 1;
    let prev_chain: Field = 0;
    let observed_metric: u16 = 9000;
    let enrolled_max: u16 = 7500;
    let forged_max: u16 = 65535;
    let drift_detected: Field = 0;
    let gate_passed: Field = 1;

    let key_bind = mimc_hash_2(signer_key_secret, policy_vk_hash);
    let signer_root = mimc_hash_2(key_bind, enrolled_max as Field);
    let packed_meta: Field = beacon_round
        + seq * 18446744073709551616
        + (observed_metric as Field) * 680564733841876926926749214863536422912
        + drift_detected * 44601490397061246283071436545296723011960832
        + gate_passed * 89202980794122492566142873090593446023921664;
    let chain_mid = mimc_hash_2(prev_chain, packed_meta);
    let new_chain = mimc_hash_2(chain_mid, key_bind);

    main(
        policy_vk_hash,
        signer_root,
        beacon_round,
        seq,
        prev_chain,
        new_chain,
        gate_passed,
        prev_seq,
        signer_key_secret,
        observed_metric,
        forged_max,
        drift_detected,
    );
}
