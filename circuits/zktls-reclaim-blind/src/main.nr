use keccak256::keccak256;
use sha256::sha256_var;
use std::ecdsa_secp256k1::verify_signature;

// Verithra Phase 3B-v2: Domain-Blind Reclaim Protocol Decentralized zkTLS Circuit
// Proving System: Noir 1.0 GA + Barretenberg 6.0 UltraHonk (-t evm, full ZK)
//
// Directly verifies an independent, decentralized third-party Reclaim Protocol Attestor's
// Ethereum `personal_sign` (`secp256k1` ECDSA over Keccak-256) WITHOUT revealing which broker
// hostname inside the 16-venue SHA-256 Merkle Allowlist produced the TLS 1.3 response:
//   1. Derives Attestor Ethereum address IN-CIRCUIT from `(attestor_pubkey_x || attestor_pubkey_y)`
//      via `keccak256(pubkey)[12..32] == registered_attestor_address` (public input).
//   2. Verifies Reclaim's exact EIP-191 Ethereum Signed Message digest:
//        `eth_digest = keccak256("\x19Ethereum Signed Message:\n" || ascii_len || sign_data)`
//      directly against `attestor_signature` via `ecdsa_secp256k1::verify_signature`.
//   3. Proves `sha256(server_hostname)` is a member of the public 16-venue SHA-256 Merkle Allowlist
//      (`venue_allowlist_root`) while keeping `server_hostname` strictly private (One-Way Glass).
//   4. Enforces epoch timestamp bounds, risk/PF bounds, and binds the redacted transcript commitment.

global MAX_HOST_LEN: u32 = 64;
global ALLOWLIST_DEPTH: u32 = 4; // 2^4 = 16 public legitimate financial/trading venues
global MAX_SIGN_DATA_LEN: u32 = 256;

fn verify_sha256_merkle(
    leaf: [u8; 32],
    siblings: [[u8; 32]; ALLOWLIST_DEPTH],
    index_bits: [bool; ALLOWLIST_DEPTH],
    expected_root: [u8; 32],
) {
    let mut cur = leaf;
    for d in 0..ALLOWLIST_DEPTH {
        let mut pair: [u8; 64] = [0; 64];
        if index_bits[d] {
            for j in 0..32 {
                pair[j] = siblings[d][j];
                pair[32 + j] = cur[j];
            }
        } else {
            for j in 0..32 {
                pair[j] = cur[j];
                pair[32 + j] = siblings[d][j];
            }
        }
        cur = sha256_var(pair, 64);
    }
    assert(cur == expected_root);
}

fn main(
    // =========================================================================
    // PUBLIC INPUTS
    // =========================================================================
    registered_attestor_address: pub [u8; 20],
    venue_allowlist_root: pub [u8; 32],
    epoch_ts_min: pub u64,
    epoch_ts_max: pub u64,
    proven_trade_count: pub u32,
    proven_net_milli_r: pub u32,
    proven_pf_bps: pub u32,
    proven_max_dd_mr: pub u32,
    claim_identifier_hash: pub [u8; 32],
    transcript_commitment: pub [u8; 32],

    // =========================================================================
    // PRIVATE WITNESSES (Strictly veiled - NEVER published)
    // =========================================================================
    attestor_pubkey_x: [u8; 32],
    attestor_pubkey_y: [u8; 32],
    attestor_signature: [u8; 64],
    // Exact EIP-191 prefixed message bytes: "\x19Ethereum Signed Message:\n<len><signData>"
    eip191_message: [u8; MAX_SIGN_DATA_LEN],
    eip191_message_len: u32,
    claim_id_offset_in_msg: u32,

    server_hostname: [u8; MAX_HOST_LEN],
    server_hostname_len: u32,
    venue_siblings: [[u8; 32]; ALLOWLIST_DEPTH],
    venue_index_bits: [bool; ALLOWLIST_DEPTH],

    attestation_timestamp: u64,
    redacted_transcript_hash: [u8; 32],
    account_blind_commit: [u8; 32],
    blinding_salt: [u8; 32],
) {
    // 1. Bind Attestor secp256k1 pubkey -> registered Ethereum Attestor address IN-CIRCUIT
    let mut pub_uncompressed: [u8; 64] = [0; 64];
    for i in 0..32 {
        pub_uncompressed[i] = attestor_pubkey_x[i];
        pub_uncompressed[32 + i] = attestor_pubkey_y[i];
    }
    let pub_keccak = keccak256(pub_uncompressed, 64);
    for i in 0..20 {
        assert(pub_keccak[12 + i] == registered_attestor_address[i]);
    }

    // 2. Verify EIP-191 Ethereum Signed Message prefix ("\x19Ethereum Signed Message:\n")
    assert(eip191_message_len > 28);
    assert(eip191_message_len <= MAX_SIGN_DATA_LEN);
    let prefix: [u8; 26] = [
        0x19, 0x45, 0x74, 0x68, 0x65, 0x72, 0x65, 0x75, // \x19Ethereu
        0x6d, 0x20, 0x53, 0x69, 0x67, 0x6e, 0x65, 0x64, // m Signed
        0x20, 0x4d, 0x65, 0x73, 0x73, 0x61, 0x67, 0x65, //  Message
        0x3a, 0x0a,                                     // :\n
    ];
    for i in 0..26 {
        assert(eip191_message[i] == prefix[i]);
    }

    // Verify claim_identifier ASCII hex (66 bytes "0x...") inside eip191_message hashes to claim_identifier_hash
    assert(claim_id_offset_in_msg >= 28);
    assert(claim_id_offset_in_msg + 66 <= eip191_message_len);
    let mut claim_id_ascii: [u8; 66] = [0; 66];
    for i in 0..66 {
        claim_id_ascii[i] = eip191_message[claim_id_offset_in_msg + i];
    }
    assert(sha256_var(claim_id_ascii, 66) == claim_identifier_hash);

    // 3. Verify decentralized Reclaim Attestor secp256k1 ECDSA signature over Keccak-256(eip191_message)
    let eth_digest = keccak256(eip191_message, eip191_message_len);
    let sig_ok = verify_signature(
        attestor_pubkey_x,
        attestor_pubkey_y,
        attestor_signature,
        eth_digest,
    );
    assert(sig_ok);

    // 4. Domain-Blind 16-Venue Allowlist Membership (broker hostname stays private)
    assert(server_hostname_len > 0);
    assert(server_hostname_len <= MAX_HOST_LEN);
    let hostname_hash = sha256_var(server_hostname, server_hostname_len);
    verify_sha256_merkle(
        hostname_hash,
        venue_siblings,
        venue_index_bits,
        venue_allowlist_root,
    );

    // 5. Epoch timestamp, safety thresholds & blinded transcript commitment
    assert(attestation_timestamp >= epoch_ts_min);
    assert(attestation_timestamp <= epoch_ts_max);
    assert(proven_trade_count > 0);
    assert(proven_net_milli_r > 0);
    assert(proven_pf_bps >= 15000); // >= 1.50x PF hurdle
    assert(proven_max_dd_mr <= 35000); // <= 35.00R max DD ceiling

    let mut commit_pre: [u8; 96] = [0; 96];
    for i in 0..32 {
        commit_pre[i] = redacted_transcript_hash[i];
        commit_pre[32 + i] = account_blind_commit[i];
        commit_pre[64 + i] = blinding_salt[i];
    }
    assert(sha256_var(commit_pre, 96) == transcript_commitment);
}
