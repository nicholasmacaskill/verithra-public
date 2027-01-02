// ERC-ZKCCP Canonical 7-Public-Input Lease Circuit (Noir 1.0 Apples-to-Apples Reference)
//
// 1-to-1 mathematical mirror of `canonical_lease.circom` over BN254 Fr:
// enables a strict identical-circuit EVM verification comparison across
// Groth16, Universal BN254 PLONK (EF PSE Round 80), and Minimal Noir UltraHonk
// alongside the richer 97K-gate P-256+DSP and 1.47M-gate Recursive UltraHonk tiers.

fn cubic_sponge_step(acc_in: Field, val: Field, round_const: Field) -> Field {
    let t = acc_in + val + round_const;
    let t2 = t * t;
    t2 * t + t
}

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
    prev_seq: Field,
    signer_key_secret: Field,
    observed_metric: u16,
    max_allowed_metric: u16,
    drift_detected: Field,
) {
    // 1. Strict monotonic anti-deletion sequence transition
    assert(seq == prev_seq + 1);

    // 2. Bind hardware signer commitment without revealing private hardware preimage
    let s1 = cubic_sponge_step(20270101, signer_key_secret, 1013904223);
    let expected_signer_root = cubic_sponge_step(s1, policy_vk_hash, 1664525);
    assert(signer_root == expected_signer_root);

    // 3. Deterministic 16-bit bounded threshold policy evaluation
    let cmp_out: Field = if observed_metric <= max_allowed_metric { 1 } else { 0 };
    let drift_is_zero: Field = if drift_detected == 0 { 1 } else { 0 };
    let computed_gate = cmp_out * drift_is_zero;
    assert(gate_passed == computed_gate);

    // 4. Bind full monotonic chain transition (prevChain, seq, beaconRound, gatePassed, signerRoot) -> newChain
    let c1 = cubic_sponge_step(prev_chain, seq, 1337);
    let c2 = cubic_sponge_step(c1, beacon_round, 2674);
    let c3 = cubic_sponge_step(c2, gate_passed, 4011);
    let expected_new_chain = cubic_sponge_step(c3, signer_root, 5348);
    assert(new_chain == expected_new_chain);
}

#[test]
fn test_canonical_lease_valid() {
    let policy_vk_hash: Field = 1234567890123456789;
    let signer_key_secret: Field = 9876543210987654321;
    let beacon_round: Field = 35343304;
    let prev_seq: Field = 0;
    let seq: Field = 1;
    let prev_chain: Field = 0;
    let observed_metric: u16 = 4200;
    let max_allowed_metric: u16 = 7500;
    let drift_detected: Field = 0;
    let gate_passed: Field = 1;

    let s1 = cubic_sponge_step(20270101, signer_key_secret, 1013904223);
    let signer_root = cubic_sponge_step(s1, policy_vk_hash, 1664525);
    let c1 = cubic_sponge_step(prev_chain, seq, 1337);
    let c2 = cubic_sponge_step(c1, beacon_round, 2674);
    let c3 = cubic_sponge_step(c2, gate_passed, 4011);
    let new_chain = cubic_sponge_step(c3, signer_root, 5348);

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
