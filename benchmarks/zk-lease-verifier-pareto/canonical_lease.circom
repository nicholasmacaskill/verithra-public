pragma circom 2.1.6;

/*
 * ERC-ZKCCP Canonical 7-Public-Input Lease Circuit (Domain-Agnostic Benchmark Core)
 *
 * Used for apples-to-apples EVM Solidity verifier Pareto benchmarking across:
 *   1. Groth16 (BN254, circuit-specific Phase-2 gas floor reference)
 *   2. Universal BN254 PLONK (EF PSE Perpetual Powers of Tau Round 80, zero local toxic waste)
 *   3. Compared side-by-side against Direct Noir UltraHonk & Recursive UltraHonk-in-UltraHonk
 *
 * Public Signals (7 BN254 Fr elements matching ICausalLeaseGuard.LeaseEnvelope):
 *   [0] policyVkHash   (domain policy identifier)
 *   [1] signerRoot     (enrolled hardware signer commitment)
 *   [2] beaconRound    (external randomness beacon round)
 *   [3] seq            (monotonic sequence counter)
 *   [4] prevChain      (previous lease chain head)
 *   [5] newChain       (updated lease chain head)
 *   [6] gatePassed     (1 = unlock session lease, 0 = trigger cooldown lock)
 */

template CubicSpongeStep(roundConst) {
    signal input accIn;
    signal input val;
    signal output accOut;

    signal t;
    signal t2;
    t <== accIn + val + roundConst;
    t2 <== t * t;
    accOut <== t2 * t + t;
}

template LessEqBits(N) {
    signal input a;
    signal input b;
    signal output out;

    // Enforce 0 <= b - a < 2^N when out == 1, or 0 <= a - b - 1 < 2^N when out == 0
    signal diffPos;
    signal diffNeg;
    signal diff;

    // Witness boolean out is provided via deterministic unconstrained hint, then strictly constrained
    out <-- (a <= b) ? 1 : 0;
    out * (out - 1) === 0;

    diffPos <== b - a;
    diffNeg <== a - b - 1;
    diff <== diffNeg + out * (diffPos - diffNeg);

    signal bits[N];
    var lc = 0;
    var pow2 = 1;
    for (var i = 0; i < N; i++) {
        bits[i] <-- (diff >> i) & 1;
        bits[i] * (bits[i] - 1) === 0;
        lc += bits[i] * pow2;
        pow2 *= 2;
    }
    lc === diff;
}

template CanonicalLeaseCircuit() {
    // Public inputs (canonical 7-field ERC-ZKCCP LeaseEnvelope)
    signal input policyVkHash;
    signal input signerRoot;
    signal input beaconRound;
    signal input seq;
    signal input prevChain;
    signal input newChain;
    signal input gatePassed;

    // Private witnesses (veiled operator/agent telemetry & hardware key preimage)
    signal input prevSeq;
    signal input signerKeySecret;
    signal input observedMetric;
    signal input maxAllowedMetric;
    signal input driftDetected; // must be 0 to pass

    // 1. Strict monotonic anti-deletion sequence transition
    seq === prevSeq + 1;

    // 2. Bind hardware signer commitment without revealing private hardware preimage
    component signStep1 = CubicSpongeStep(1013904223);
    signStep1.accIn <== 20270101;
    signStep1.val <== signerKeySecret;
    component signStep2 = CubicSpongeStep(1664525);
    signStep2.accIn <== signStep1.accOut;
    signStep2.val <== policyVkHash;
    signerRoot === signStep2.accOut;

    // 3. Deterministic threshold policy evaluation (16-bit bounded fixed-point)
    component cmp = LessEqBits(16);
    cmp.a <== observedMetric;
    cmp.b <== maxAllowedMetric;

    signal driftIsZero;
    driftIsZero <-- (driftDetected == 0) ? 1 : 0;
    driftIsZero * (driftIsZero - 1) === 0;
    driftIsZero * driftDetected === 0;
    // Ensure driftIsZero == 1 whenever driftDetected == 0 via inverse witness
    signal driftInv;
    driftInv <-- (driftDetected != 0) ? (1 / driftDetected) : 0;
    (1 - driftIsZero) === driftDetected * driftInv;

    signal computedGate;
    computedGate <== cmp.out * driftIsZero;
    gatePassed === computedGate;

    // 4. Bind full monotonic chain transition (prevChain, seq, beaconRound, gatePassed, signerRoot) -> newChain
    component c1 = CubicSpongeStep(1337);
    c1.accIn <== prevChain;
    c1.val <== seq;

    component c2 = CubicSpongeStep(2674);
    c2.accIn <== c1.accOut;
    c2.val <== beaconRound;

    component c3 = CubicSpongeStep(4011);
    c3.accIn <== c2.accOut;
    c3.val <== gatePassed;

    component c4 = CubicSpongeStep(5348);
    c4.accIn <== c3.accOut;
    c4.val <== signerRoot;

    newChain === c4.accOut;
}

component main { public [policyVkHash, signerRoot, beaconRound, seq, prevChain, newChain, gatePassed] } = CanonicalLeaseCircuit();
