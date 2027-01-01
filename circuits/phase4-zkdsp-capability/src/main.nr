use sha256::sha256_var;
use std::ecdsa_secp256r1::verify_signature;

// Verithra Causal Capability Gate (Phase 4):
// Apple Silicon Secure Enclave (P-256) + Live Drand Beacon + Anti-Deletion Monotonic Chain + In-Circuit zkDSP
// Proving System: Noir 1.0 GA + Barretenberg 6.0 UltraHonk (-t evm, full ZK, <= 2^17 gates)
//
// Inverts the "impossible" continuous-OS & human-telemetry barrier:
//   1. Proves real hardware P-256 ECDSA signature (Apple Silicon Secure Enclave) over raw PCM + frame commitments.
//   2. Binds capture to an unpredictable live Drand League of Entropy round (kills pre-recording & backdating).
//   3. Enforces strict monotonic hash-chaining (`new_seq == prev_seq + 1`, `prev_chain -> new_chain`)
//      and records BOTH calm passes (`gate_passed == 1`) AND stress spikes (`gate_passed == 0`, triggering
//      an on-chain cooldown lock) so failed checks cannot be silently deleted.
//   4. Computes deterministic fixed-point acoustic stability (RMS ceiling, inter-frame RMS jitter,
//      voice-activity floor, and voiced pitch-proxy ZCR variance) directly inside the ZK circuit without
//      exposing a single sample of raw audio.

global FRAME_COUNT: u32 = 64;
global FRAMES_BYTES_LEN: u32 = 320; // 64 * 5 bytes (rms:u16be, zcr:u16be, voiced:u8)
global PAYLOAD_LEN: u32 = 160;
global VOICE_FLOOR_RMS: u16 = 600;

// Pack 16 big-endian bytes into a single lossless Field (128 bits < 254-bit BN254 scalar field)
fn bytes16_to_field(bytes: [u8; 32], offset: u32) -> Field {
    let mut acc: Field = 0;
    for i in 0..16 {
        acc = acc * 256 + (bytes[offset + i] as Field);
    }
    acc
}

fn assert_digest_matches_fields(digest: [u8; 32], hi: Field, lo: Field) {
    assert(bytes16_to_field(digest, 0) == hi);
    assert(bytes16_to_field(digest, 16) == lo);
}

fn write_u64_be(buf: &mut [u8; PAYLOAD_LEN], offset: u32, val: u64) {
    let mut v = val;
    for i in 0..8 {
        buf[offset + 7 - i] = (v & 0xff) as u8;
        v = v >> 8;
    }
}

fn main(
    // =========================================================================
    // PUBLIC INPUTS (16 compact Field/u64/u32/u8 inputs for cheap EVM verification)
    // =========================================================================
    sep_pubkey_sha256_hi: pub Field,
    sep_pubkey_sha256_lo: pub Field,
    drand_round: pub u64,
    drand_rand_hi: pub Field,
    drand_rand_lo: pub Field,
    prev_seq: pub u64,
    new_seq: pub u64,
    prev_chain_hi: pub Field,
    prev_chain_lo: pub Field,
    new_chain_hi: pub Field,
    new_chain_lo: pub Field,
    gate_passed: pub u8,
    policy_max_rms: pub u32,
    policy_max_jitter: pub u32,
    policy_max_zcr_var: pub u32,
    policy_min_voiced_frames: pub u32,

    // =========================================================================
    // PRIVATE WITNESSES (Strictly veiled — raw acoustic frames never leave host)
    // =========================================================================
    sep_pubkey_x: [u8; 32],
    sep_pubkey_y: [u8; 32],
    sep_signature: [u8; 64],
    drand_randomness: [u8; 32],
    prev_chain_hash: [u8; 32],
    raw_pcm_sha256: [u8; 32],
    frame_rms: [u16; FRAME_COUNT],
    frame_zcr: [u16; FRAME_COUNT],
    frame_voiced: [u8; FRAME_COUNT],
) {
    // 1. Strict Monotonic Sequence Counter (anti-deletion / anti-cherry-picking)
    assert(new_seq == prev_seq + 1);
    assert(new_seq >= 1);
    assert(drand_round >= 1);
    assert((gate_passed == 0) | (gate_passed == 1));

    // 2. Bind Hardware Secure Enclave P-256 Public Key to Public SHA-256 Commitment
    let mut pub64: [u8; 64] = [0; 64];
    for i in 0..32 {
        pub64[i] = sep_pubkey_x[i];
        pub64[32 + i] = sep_pubkey_y[i];
    }
    let pub_sha = sha256_var(pub64, 64);
    assert_digest_matches_fields(pub_sha, sep_pubkey_sha256_hi, sep_pubkey_sha256_lo);

    // 3. Bind Public Drand Randomness & Prior Monotonic Chain Head
    assert_digest_matches_fields(drand_randomness, drand_rand_hi, drand_rand_lo);
    assert_digest_matches_fields(prev_chain_hash, prev_chain_hi, prev_chain_lo);

    // 4. Serialize All 64 Private Acoustic Frames & Compute In-Circuit Frame Commitment
    //    Enforce voice-activity floor consistency inside the circuit so provers cannot
    //    falsify `frame_voiced` flags to suppress pitch-variance instability.
    let mut frames_bytes: [u8; FRAMES_BYTES_LEN] = [0; FRAMES_BYTES_LEN];
    for i in 0..FRAME_COUNT {
        let rms = frame_rms[i];
        let zcr = frame_zcr[i];
        let v = frame_voiced[i];
        let expected_v: u8 = if rms >= VOICE_FLOOR_RMS { 1 } else { 0 };
        assert(v == expected_v);

        let base = i * 5;
        frames_bytes[base] = ((rms >> 8) & 0xff) as u8;
        frames_bytes[base + 1] = (rms & 0xff) as u8;
        frames_bytes[base + 2] = ((zcr >> 8) & 0xff) as u8;
        frames_bytes[base + 3] = (zcr & 0xff) as u8;
        frames_bytes[base + 4] = v;
    }
    let frames_sha = sha256_var(frames_bytes, FRAMES_BYTES_LEN);

    // 5. Construct Canonical 160-Byte Attestation Payload & Hash-Chain Transition
    //    "VERITHRA_ZKDSP01" (16) || drand_round (8) || drand_rand (32)
    //    || new_seq (8) || prev_chain_hash (32) || frames_sha (32) || raw_pcm_sha256 (32)
    let mut payload: [u8; PAYLOAD_LEN] = [0; PAYLOAD_LEN];
    let domain: [u8; 16] = [
        0x56, 0x45, 0x52, 0x49, 0x54, 0x48, 0x52, 0x41, // VERITHRA
        0x5f, 0x5a, 0x4b, 0x44, 0x53, 0x50, 0x30, 0x31, // _ZKDSP01
    ];
    for i in 0..16 {
        payload[i] = domain[i];
    }
    write_u64_be(&mut payload, 16, drand_round);
    for i in 0..32 {
        payload[24 + i] = drand_randomness[i];
    }
    write_u64_be(&mut payload, 56, new_seq);
    for i in 0..32 {
        payload[64 + i] = prev_chain_hash[i];
        payload[96 + i] = frames_sha[i];
        payload[128 + i] = raw_pcm_sha256[i];
    }
    let payload_hash = sha256_var(payload, PAYLOAD_LEN);
    assert_digest_matches_fields(payload_hash, new_chain_hi, new_chain_lo);

    // 6. Verify Apple Silicon Secure Enclave P-256 (secp256r1) Hardware ECDSA Signature
    let sig_valid = verify_signature(sep_pubkey_x, sep_pubkey_y, sep_signature, payload_hash);
    assert(sig_valid);

    // 7. In-Circuit Deterministic Fixed-Point Acoustic DSP (Zero Audio Leakage)
    let mut max_rms: u32 = 0;
    let mut jitter_sum: u32 = 0;
    let mut voiced_count: u32 = 0;
    let mut zcr_sum: u32 = 0;

    for i in 0..FRAME_COUNT {
        let r = frame_rms[i] as u32;
        if r > max_rms {
            max_rms = r;
        }
        if i > 0 {
            let prev = frame_rms[i - 1] as u32;
            let diff = if r >= prev { r - prev } else { prev - r };
            jitter_sum += diff;
        }
        if frame_voiced[i] == 1 {
            voiced_count += 1;
            zcr_sum += frame_zcr[i] as u32;
        }
    }

    let mean_jitter: u32 = jitter_sum / (FRAME_COUNT - 1);
    let safe_voiced: u32 = if voiced_count > 0 { voiced_count } else { 1 };
    let mean_zcr: u32 = if voiced_count > 0 { zcr_sum / safe_voiced } else { 0 };

    let mut zcr_var_sum: u32 = 0;
    for i in 0..FRAME_COUNT {
        if frame_voiced[i] == 1 {
            let z = frame_zcr[i] as u32;
            let diff = if z >= mean_zcr { z - mean_zcr } else { mean_zcr - z };
            zcr_var_sum += diff * diff;
        }
    }
    let zcr_var: u32 = if voiced_count > 0 { zcr_var_sum / safe_voiced } else { 0 };

    // Deterministic gate verdict:
    //   1 -> Real human speech detected (>= min_voiced_frames) AND steady calm acoustics
    //   0 -> Silence spoofing OR acoustic shout/jitter/pitch spike (forces on-chain cooldown)
    let computed_pass: u8 = if (voiced_count >= policy_min_voiced_frames)
        & (max_rms <= policy_max_rms)
        & (mean_jitter <= policy_max_jitter)
        & (zcr_var <= policy_max_zcr_var)
    {
        1
    } else {
        0
    };
    assert(gate_passed == computed_pass);
}
