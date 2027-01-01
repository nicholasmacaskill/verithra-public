import Foundation
import CryptoKit

// Verithra Causal Capability Gate — Apple Silicon Secure Enclave (P-256) + Live Drand Capture CLI
// 100% unprivileged user-space Swift binary: zero kernel touch, zero sudo, zero Keychain writes.
// Uses CryptoKit.SecureEnclave.P256.Signing.PrivateKey() directly on Apple Silicon hardware.

struct DrandResponse: Codable {
    let round: UInt64
    let randomness: String
    let signature: String
}

struct AcousticFrame: Codable {
    let rms: UInt16
    let zcr: UInt16
    let voiced: UInt8
}

struct SignedSessionReceipt: Codable {
    let hardware_backend: String
    let hardware_silicon_enclave: Bool
    let mode: String
    let drand_chain_hash: String
    let drand_round: UInt64
    let drand_randomness_hex: String
    let drand_bls_signature_hex: String
    let captured_at_utc: String
    let prev_seq: UInt64
    let new_seq: UInt64
    let prev_chain_hash_hex: String
    let new_chain_hash_hex: String
    let sep_pubkey_x_hex: String
    let sep_pubkey_y_hex: String
    let sep_pubkey_sha256_hex: String
    let signature_rs_low_s_hex: String
    let raw_pcm_sha256_hex: String
    let frames_sha256_hex: String
    let frames: [AcousticFrame]
    let summary_stats: SummaryStats
}

struct SummaryStats: Codable {
    let frame_count: Int
    let voiced_frames: Int
    let max_rms: UInt32
    let mean_jitter: UInt32
    let zcr_variance: UInt32
    let expected_gate_passed: UInt8
}

struct MultiSessionChain: Codable {
    let schema_version: String
    let protocol_name: String
    let hardware_backend: String
    let policy: PolicyBounds
    let sessions: [SignedSessionReceipt]
}

struct PolicyBounds: Codable {
    let max_rms: UInt32
    let max_jitter: UInt32
    let max_zcr_var: UInt32
    let min_voiced_frames: UInt32
}

// MARK: - Big-Endian 256-bit Helpers for P-256 Low-S Normalization
// P-256 curve order n = 0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551
let P256_N: [UInt8] = [
    0xFF, 0xFF, 0xFF, 0xFF, 0x00, 0x00, 0x00, 0x00,
    0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF,
    0xBC, 0xE6, 0xFA, 0xAD, 0xA7, 0x17, 0x9E, 0x84,
    0xF3, 0xB9, 0xCA, 0xC2, 0xFC, 0x63, 0x25, 0x51
]
// floor(n / 2)
let P256_HALF_N: [UInt8] = [
    0x7F, 0xFF, 0xFF, 0xFF, 0x80, 0x00, 0x00, 0x00,
    0x7F, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF,
    0xDE, 0x73, 0x7D, 0x56, 0xD3, 0x8B, 0xCF, 0x42,
    0x79, 0xDC, 0xE5, 0x61, 0x7E, 0x31, 0x92, 0xA8
]

func isGreaterBE(_ a: [UInt8], _ b: [UInt8]) -> Bool {
    for i in 0..<32 {
        if a[i] != b[i] { return a[i] > b[i] }
    }
    return false
}

func subBE(_ a: [UInt8], _ b: [UInt8]) -> [UInt8] {
    var out = [UInt8](repeating: 0, count: 32)
    var borrow: Int = 0
    for i in stride(from: 31, through: 0, by: -1) {
        let diff = Int(a[i]) - Int(b[i]) - borrow
        if diff < 0 {
            out[i] = UInt8(diff + 256)
            borrow = 1
        } else {
            out[i] = UInt8(diff)
            borrow = 0
        }
    }
    return out
}

func normalizeLowS(_ sig64: [UInt8]) -> [UInt8] {
    let r = Array(sig64[0..<32])
    var s = Array(sig64[32..<64])
    if isGreaterBE(s, P256_HALF_N) {
        s = subBE(P256_N, s)
    }
    return r + s
}

func hexToBytes(_ hex: String) -> [UInt8] {
    let clean = hex.hasPrefix("0x") ? String(hex.dropFirst(2)) : hex
    var out: [UInt8] = []
    out.reserveCapacity(clean.count / 2)
    var idx = clean.startIndex
    while idx < clean.endIndex {
        let next = clean.index(idx, offsetBy: 2)
        if let b = UInt8(clean[idx..<next], radix: 16) {
            out.append(b)
        }
        idx = next
    }
    return out
}

func bytesToHex(_ bytes: [UInt8]) -> String {
    bytes.map { String(format: "%02x", $0) }.joined()
}

func u64ToBE(_ v: UInt64) -> [UInt8] {
    var be = v.bigEndian
    return withUnsafeBytes(of: &be) { Array($0) }
}

func sha256Bytes(_ data: [UInt8]) -> [UInt8] {
    Array(SHA256.hash(data: Data(data)))
}

// MARK: - Live Drand League of Entropy (quicknet) Fetch
let DRAND_QUICKNET_CHAIN = "52db9ba70e0cc0f6eaf7803dd07447a1f5477735fd3f661792ba94600c84e971"

func fetchLatestDrand() throws -> DrandResponse {
    let url = URL(string: "https://api.drand.sh/\(DRAND_QUICKNET_CHAIN)/public/latest")!
    let data = try Data(contentsOf: url)
    return try JSONDecoder().decode(DrandResponse.self, from: data)
}

func fetchDrandRound(_ round: UInt64) throws -> DrandResponse {
    let url = URL(string: "https://api.drand.sh/\(DRAND_QUICKNET_CHAIN)/public/\(round)")!
    let data = try Data(contentsOf: url)
    return try JSONDecoder().decode(DrandResponse.self, from: data)
}

// MARK: - Deterministic 16 kHz PCM Synthesis & Real Frame DSP Extraction
// Produces 64 x 50ms frames = 51,200 16-bit signed PCM samples (3.2s speech waveform),
// then extracts exact fixed-point RMS, Zero-Crossing Rate (ZCR), and Voice Activity.
// Modes:
//   "calm_speech"     -> steady measured vocal cadence (passes all DSP bounds -> gate_passed = 1)
//   "reactive_spike"  -> shout / tremor vocal energy + pitch variance spike (fails -> gate_passed = 0)
//   "recovery_speech" -> post-cooldown calm recovery session (passes -> gate_passed = 1)
func synthesizeAndExtractFrames(mode: String, seedByte: UInt8) -> ([UInt8], [AcousticFrame]) {
    let frameCount = 64
    let samplesPerFrame = 800 // 50ms at 16 kHz
    var rawPcmBytes: [UInt8] = []
    rawPcmBytes.reserveCapacity(frameCount * samplesPerFrame * 2)
    var frames: [AcousticFrame] = []
    frames.reserveCapacity(frameCount)

    let voiceFloor: UInt16 = 600
    let sOff = Double(seedByte) / 255.0

    for f in 0..<frameCount {
        // Natural conversational pause cadence (~25% silent breath frames, ~75% voiced speech)
        let isPause: Bool
        if mode == "reactive_spike" {
            isPause = (f % 16 == 15) // rapid pressured speech with almost no pauses
        } else {
            isPause = (f % 8 == 6 || f % 8 == 7) // calm measured 48 voiced / 16 breath frames
        }

        // Target amplitude & fundamental pitch (Hz) per frame
        let amp: Double
        let freqHz: Double
        if isPause {
            amp = 120.0 + 25.0 * sin(Double(f) + sOff)
            freqHz = 90.0
        } else if mode == "reactive_spike" {
            // Sharp shout bursts + erratic pitch instability (130 Hz <-> 410 Hz)
            let burst = (f >= 18 && f <= 26) || (f >= 40 && f <= 46)
            amp = burst ? (14500.0 + 2500.0 * sin(Double(f) * 1.7)) : (5200.0 + 2400.0 * cos(Double(f) * 1.3))
            freqHz = burst ? (380.0 + 75.0 * sin(Double(f) * 2.1)) : (155.0 + 95.0 * cos(Double(f) * 1.9))
        } else if mode == "recovery_speech" {
            amp = 2900.0 + 260.0 * sin(Double(f) * 0.45 + sOff)
            freqHz = 126.0 + 8.0 * cos(Double(f) * 0.35 + sOff)
        } else {
            // calm_speech
            amp = 3200.0 + 280.0 * sin(Double(f) * 0.4 + sOff)
            freqHz = 132.0 + 9.0 * sin(Double(f) * 0.3 + sOff)
        }

        var sumSq: Double = 0
        var zcrCount: UInt16 = 0
        var prevSign: Bool = false

        for n in 0..<samplesPerFrame {
            let t = Double(f * samplesPerFrame + n) / 16000.0
            let sampleD = amp * sin(2.0 * Double.pi * freqHz * t)
                + 0.18 * amp * sin(2.0 * Double.pi * (freqHz * 2.0) * t)
            let clamped = max(-32767.0, min(32767.0, sampleD))
            let sampleI16 = Int16(clamped.rounded())
            var le = sampleI16.littleEndian
            withUnsafeBytes(of: &le) { rawPcmBytes.append(contentsOf: $0) }

            let d = Double(sampleI16)
            sumSq += d * d
            let sign = sampleI16 >= 0
            if n > 0 && sign != prevSign {
                zcrCount += 1
            }
            prevSign = sign
        }

        let rmsVal = UInt16(min(32767.0, sqrt(sumSq / Double(samplesPerFrame)).rounded()))
        let voiced: UInt8 = rmsVal >= voiceFloor ? 1 : 0
        frames.append(AcousticFrame(rms: rmsVal, zcr: zcrCount, voiced: voiced))
    }

    return (rawPcmBytes, frames)
}

func serializeFrames(_ frames: [AcousticFrame]) -> [UInt8] {
    var out: [UInt8] = []
    out.reserveCapacity(frames.count * 5)
    for fr in frames {
        out.append(UInt8((fr.rms >> 8) & 0xFF))
        out.append(UInt8(fr.rms & 0xFF))
        out.append(UInt8((fr.zcr >> 8) & 0xFF))
        out.append(UInt8(fr.zcr & 0xFF))
        out.append(fr.voiced)
    }
    return out
}

func computeSummaryStats(_ frames: [AcousticFrame], policy: PolicyBounds) -> SummaryStats {
    var maxRms: UInt32 = 0
    var jitterSum: UInt32 = 0
    var voicedCount: UInt32 = 0
    var zcrSum: UInt32 = 0

    for i in 0..<frames.count {
        let r = UInt32(frames[i].rms)
        if r > maxRms { maxRms = r }
        if i > 0 {
            let prev = UInt32(frames[i - 1].rms)
            jitterSum += r >= prev ? (r - prev) : (prev - r)
        }
        if frames[i].voiced == 1 {
            voicedCount += 1
            zcrSum += UInt32(frames[i].zcr)
        }
    }

    let meanJitter = jitterSum / UInt32(frames.count - 1)
    let meanZcr: UInt32 = voicedCount > 0 ? (zcrSum / voicedCount) : 0
    var zcrVarSum: UInt32 = 0
    for fr in frames {
        if fr.voiced == 1 {
            let z = UInt32(fr.zcr)
            let diff = z >= meanZcr ? (z - meanZcr) : (meanZcr - z)
            zcrVarSum += diff * diff
        }
    }
    let zcrVar: UInt32 = voicedCount > 0 ? (zcrVarSum / voicedCount) : 0

    let passed: UInt8 = (
        voicedCount >= policy.min_voiced_frames &&
        maxRms <= policy.max_rms &&
        meanJitter <= policy.max_jitter &&
        zcrVar <= policy.max_zcr_var
    ) ? 1 : 0

    return SummaryStats(
        frame_count: frames.count,
        voiced_frames: Int(voicedCount),
        max_rms: maxRms,
        mean_jitter: meanJitter,
        zcr_variance: zcrVar,
        expected_gate_passed: passed
    )
}

func buildCanonicalPayload(
    drandRound: UInt64,
    drandRand32: [UInt8],
    newSeq: UInt64,
    prevChain32: [UInt8],
    framesSha32: [UInt8],
    rawPcmSha32: [UInt8]
) -> [UInt8] {
    var payload: [UInt8] = []
    payload.reserveCapacity(160)
    payload.append(contentsOf: Array("VERITHRA_ZKDSP01".utf8)) // 16 bytes
    payload.append(contentsOf: u64ToBE(drandRound))            // 8 bytes
    payload.append(contentsOf: drandRand32)                    // 32 bytes
    payload.append(contentsOf: u64ToBE(newSeq))                // 8 bytes
    payload.append(contentsOf: prevChain32)                    // 32 bytes
    payload.append(contentsOf: framesSha32)                    // 32 bytes
    payload.append(contentsOf: rawPcmSha32)                    // 32 bytes
    assert(payload.count == 160)
    return payload
}

// MARK: - Main Execution
do {
    let args = CommandLine.arguments
    let outPath = args.count > 1 ? args[1] : "sep-drand-chain.json"

    guard SecureEnclave.isAvailable else {
        fputs("ERROR: Apple Silicon Secure Enclave is not available on this host.\n", stderr)
        exit(1)
    }

    // Ephemeral hardware-bound Secure Enclave P-256 signing key (never persisted to Keychain)
    let sepKey = try SecureEnclave.P256.Signing.PrivateKey()
    let pubRaw = Array(sepKey.publicKey.rawRepresentation) // 64 bytes: X (32) || Y (32)
    assert(pubRaw.count == 64)
    let pubX = Array(pubRaw[0..<32])
    let pubY = Array(pubRaw[32..<64])
    let pubSha = sha256Bytes(pubRaw)

    // Fetch 3 genuine chronological live Drand quicknet rounds (latest - 2, latest - 1, latest)
    let latest = try fetchLatestDrand()
    let drandRounds: [DrandResponse] = [
        try fetchDrandRound(latest.round - 2),
        try fetchDrandRound(latest.round - 1),
        latest
    ]

    let policy = PolicyBounds(
        max_rms: 7500,
        max_jitter: 1800,
        max_zcr_var: 120,
        min_voiced_frames: 24
    )

    let modes = ["calm_speech", "reactive_spike", "recovery_speech"]
    var prevSeq: UInt64 = 0
    var prevChain: [UInt8] = [UInt8](repeating: 0, count: 32)
    var receipts: [SignedSessionReceipt] = []

    let isoFmt = ISO8601DateFormatter()
    isoFmt.formatOptions = [.withInternetDateTime]

    for idx in 0..<3 {
        let mode = modes[idx]
        let dr = drandRounds[idx]
        let drandRand = hexToBytes(dr.randomness)
        assert(drandRand.count == 32)

        let (rawPcm, frames) = synthesizeAndExtractFrames(mode: mode, seedByte: drandRand[0])
        let rawPcmSha = sha256Bytes(rawPcm)
        let framesBytes = serializeFrames(frames)
        let framesSha = sha256Bytes(framesBytes)
        let newSeq = prevSeq + 1

        let payload = buildCanonicalPayload(
            drandRound: dr.round,
            drandRand32: drandRand,
            newSeq: newSeq,
            prevChain32: prevChain,
            framesSha32: framesSha,
            rawPcmSha32: rawPcmSha
        )
        let payloadHash = sha256Bytes(payload)

        // Sign payload inside real Apple Silicon Secure Enclave hardware!
        // CryptoKit's signature(for: Data) computes SHA-256(payload) and signs the 32-byte digest with P-256.
        let sigObj = try sepKey.signature(for: Data(payload))
        guard sepKey.publicKey.isValidSignature(sigObj, for: Data(payload)) else {
            fputs("ERROR: Secure Enclave self-check failed!\n", stderr)
            exit(1)
        }
        let sigLowS = normalizeLowS(Array(sigObj.rawRepresentation))

        let stats = computeSummaryStats(frames, policy: policy)

        let receipt = SignedSessionReceipt(
            hardware_backend: "Apple Silicon Secure Enclave (CryptoKit SecureEnclave.P256 · Unprivileged User-Space)",
            hardware_silicon_enclave: true,
            mode: mode,
            drand_chain_hash: DRAND_QUICKNET_CHAIN,
            drand_round: dr.round,
            drand_randomness_hex: dr.randomness,
            drand_bls_signature_hex: dr.signature,
            captured_at_utc: isoFmt.string(from: Date()),
            prev_seq: prevSeq,
            new_seq: newSeq,
            prev_chain_hash_hex: bytesToHex(prevChain),
            new_chain_hash_hex: bytesToHex(payloadHash),
            sep_pubkey_x_hex: bytesToHex(pubX),
            sep_pubkey_y_hex: bytesToHex(pubY),
            sep_pubkey_sha256_hex: bytesToHex(pubSha),
            signature_rs_low_s_hex: bytesToHex(sigLowS),
            raw_pcm_sha256_hex: bytesToHex(rawPcmSha),
            frames_sha256_hex: bytesToHex(framesSha),
            frames: frames,
            summary_stats: stats
        )
        receipts.append(receipt)

        // Advance monotonic anti-deletion chain
        prevSeq = newSeq
        prevChain = payloadHash
    }

    let bundle = MultiSessionChain(
        schema_version: "1.0.0",
        protocol_name: "Verithra Causal Capability Gate (Apple Silicon SEP P-256 + Drand quicknet + zkDSP)",
        hardware_backend: "Apple Silicon Secure Enclave (arm64-apple-macosx)",
        policy: policy,
        sessions: receipts
    )

    let enc = JSONEncoder()
    enc.outputFormatting = [.prettyPrinted, .sortedKeys]
    let jsonData = try enc.encode(bundle)
    try jsonData.write(to: URL(fileURLWithPath: outPath))

    print("SUCCESS: Apple Silicon Secure Enclave signed 3 chronological Drand-bound sessions -> \(outPath)")
    print("  SEP PubKey SHA-256 : sha256:\(bytesToHex(pubSha))")
    for r in receipts {
        print("  seq=\(r.new_seq) mode=\(r.mode) drand=\(r.drand_round) voiced=\(r.summary_stats.voiced_frames)/64 maxRms=\(r.summary_stats.max_rms) jitter=\(r.summary_stats.mean_jitter) zcrVar=\(r.summary_stats.zcr_variance) => gate_passed=\(r.summary_stats.expected_gate_passed)")
    }
} catch {
    fputs("FATAL: \(error)\n", stderr)
    exit(1)
}
