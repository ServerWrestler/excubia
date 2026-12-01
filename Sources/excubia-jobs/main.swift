import CryptoKit
import Foundation
import ExcubiaAgent

// excubia-jobs: the operator side of Excubia Agent. Creates signing keys,
// writes job payloads, signs them, and bundles signed jobs into a feed.
// Run it on a trusted (ideally offline) Mac, never on the feed server.

let usage = """
    usage: excubia-jobs <command>

      keygen --out <key> [--secure-enclave]
          Create a signing key. Prints the public key for enrollment files.
          --secure-enclave keeps the private key in this Mac's Secure
          Enclave; the key file is then useless on any other Mac.

      pubkey --key <key>
          Print a key's public key and key ID.

      new --org <org> (--device <id>... | --all-devices)
          --bundle-id <id> (--team-id <TEAMID> | --allow-unsigned)
          --reason <text> [--hours <n>] [--no-quit] --out <payload.json>
          Write a removeApp job payload. Review it, then sign it.

      sign --key <key> <payload.json | envelope.json> [--out <envelope.json>]
          Sign a payload (creates an envelope; --out required) or add a
          second signature to an existing envelope (in place by default).
          The exact payload file bytes are what gets signed.

      feed --out <feed.json> <envelope.json>...
          Bundle signed envelopes into a feed to publish.

      inspect <envelope.json | feed.json>
          Show each job's payload and who signed it.
    """

func fail(_ message: String) -> Never {
    FileHandle.standardError.write(Data("excubia-jobs: \(message)\n".utf8))
    exit(1)
}

/// Minimal flag parsing: `--name value`, repeatable, plus bare flags.
struct Arguments {
    var values: [String: [String]] = [:]
    var flags: Set<String> = []
    var positional: [String] = []

    init(_ raw: [String], bareFlags: Set<String>) {
        var index = 0
        while index < raw.count {
            let item = raw[index]
            if item.hasPrefix("--") {
                let name = String(item.dropFirst(2))
                if bareFlags.contains(name) {
                    flags.insert(name)
                } else {
                    guard index + 1 < raw.count else { fail("--\(name) needs a value") }
                    values[name, default: []].append(raw[index + 1])
                    index += 1
                }
            } else {
                positional.append(item)
            }
            index += 1
        }
    }

    func one(_ name: String) -> String? { values[name]?.last }
    func required(_ name: String) -> String {
        guard let value = one(name) else { fail("--\(name) is required") }
        return value
    }
}

// MARK: - Key files

struct KeyFile: Codable {
    var type: String  // "software" or "secureEnclave"
    var key: Data
}

func loadKey(_ path: String) throws -> any JobSigningKey {
    let file = try JSONDecoder().decode(KeyFile.self, from: Data(contentsOf: URL(fileURLWithPath: path)))
    switch file.type {
    case "software":
        return SoftwareSigningKey(key: try P256.Signing.PrivateKey(rawRepresentation: file.key))
    case "secureEnclave":
        return SecureEnclaveSigningKey(
            key: try SecureEnclave.P256.Signing.PrivateKey(dataRepresentation: file.key))
    default:
        fail("unknown key type \(file.type)")
    }
}

func writeNew(_ data: Data, to path: String, mode: Int) throws {
    let fm = FileManager.default
    guard !fm.fileExists(atPath: path) else { fail("\(path) already exists; not overwriting") }
    guard fm.createFile(atPath: path, contents: data, attributes: [.posixPermissions: mode]) else {
        fail("can't write \(path)")
    }
}

func describe(_ key: P256.Signing.PublicKey) -> String {
    """
    Key ID:     \(JobSignature.keyID(for: key))
    Public key: \(key.x963Representation.base64EncodedString())
    """
}

func printPayload(_ payload: Data, signers: [String]) {
    if let job = try? Job.decoder().decode(Job.self, from: payload) {
        let targets = job.targets.allDevices == true
            ? "all devices" : (job.targets.devices ?? []).joined(separator: ", ")
        print("""
            Job \(job.id.uuidString)
              org:      \(job.org)
              action:   \(job.action.summary)
              targets:  \(targets)
              reason:   \(job.reason)
              valid:    \(job.issuedAt.formatted()) to \(job.expiresAt.formatted())
              signed:   \(signers.isEmpty ? "(unsigned)" : signers.joined(separator: ", "))
            """)
    } else {
        print("Unparseable payload (\(payload.count) bytes), signed by \(signers)")
    }
}

func envelopeEncoder() -> JSONEncoder {
    let encoder = JSONEncoder()
    encoder.outputFormatting = [.prettyPrinted, .sortedKeys]
    return encoder
}

// MARK: - Commands

var raw = Array(CommandLine.arguments.dropFirst())
guard let command = raw.first else { print(usage); exit(2) }
raw.removeFirst()
let args = Arguments(raw, bareFlags: ["secure-enclave", "all-devices", "allow-unsigned", "no-quit"])

do {
    switch command {
    case "keygen":
        let out = args.required("out")
        let file: KeyFile
        let publicKey: P256.Signing.PublicKey
        if args.flags.contains("secure-enclave") {
            guard SecureEnclave.isAvailable else { fail("this Mac has no Secure Enclave") }
            let key = try SecureEnclave.P256.Signing.PrivateKey()
            file = KeyFile(type: "secureEnclave", key: key.dataRepresentation)
            publicKey = key.publicKey
        } else {
            let key = P256.Signing.PrivateKey()
            file = KeyFile(type: "software", key: key.rawRepresentation)
            publicKey = key.publicKey
        }
        try writeNew(try JSONEncoder().encode(file), to: out, mode: 0o600)
        print("Wrote \(file.type) signing key to \(out) (mode 600).")
        print(describe(publicKey))
        print("Put the public key in each Mac's enrollment file under trustedKeys.")

    case "pubkey":
        print(describe(try loadKey(args.required("key")).publicKey))

    case "new":
        let devices = args.values["device"] ?? []
        let allDevices = args.flags.contains("all-devices")
        guard allDevices != !devices.isEmpty else { fail("use --device (repeatable) or --all-devices") }
        let teamID = args.one("team-id")
        let allowUnsigned = args.flags.contains("allow-unsigned")
        guard teamID != nil || allowUnsigned else { fail("--team-id or --allow-unsigned is required") }
        let hours = Int(args.one("hours") ?? "24") ?? 0
        guard hours >= 1 else { fail("--hours must be a positive number") }

        let issued = Date(timeIntervalSince1970: Date().timeIntervalSince1970.rounded(.down))
        let action = RemoveAppAction(
            bundleID: args.required("bundle-id"), teamID: teamID,
            allowUnsigned: allowUnsigned ? true : nil,
            quitIfRunning: args.flags.contains("no-quit") ? false : nil)
        if let problem = action.validationError { fail(problem) }
        let job = Job(
            org: args.required("org"), issuedAt: issued,
            expiresAt: issued.addingTimeInterval(TimeInterval(hours) * 3600),
            targets: allDevices ? .init(allDevices: true) : .init(devices: devices),
            reason: args.required("reason"), action: .removeApp(action))
        var data = try Job.encoder().encode(job)
        data.append(UInt8(ascii: "\n"))
        let out = args.required("out")
        try writeNew(data, to: out, mode: 0o644)
        print("Wrote \(out). Review it, then: excubia-jobs sign --key <key> \(out) --out <envelope.json>")

    case "sign":
        guard let input = args.positional.first else { fail("sign needs a payload or envelope file") }
        let key = try loadKey(args.required("key"))
        let data = try Data(contentsOf: URL(fileURLWithPath: input))
        let envelope: SignedJob
        let out: String
        if let existing = try? JSONDecoder().decode(SignedJob.self, from: data) {
            envelope = existing
            out = args.one("out") ?? input
        } else {
            // A payload file: refuse anything that isn't a valid job.
            do { _ = try Job.decoder().decode(Job.self, from: data) } catch {
                fail("\(input) is neither an envelope nor a valid job payload: \(error)")
            }
            envelope = SignedJob(payload: data)
            out = args.required("out")
        }
        let signed = try envelope.signed(with: key)
        try envelopeEncoder().encode(signed).write(to: URL(fileURLWithPath: out), options: .atomic)
        printPayload(signed.payload, signers: signed.signatures.map(\.keyID))
        print("Signed with \(JobSignature.keyID(for: key.publicKey)); wrote \(out).")

    case "feed":
        let out = args.required("out")
        guard !args.positional.isEmpty else { fail("feed needs at least one envelope") }
        let jobs = try args.positional.map {
            try JSONDecoder().decode(SignedJob.self, from: Data(contentsOf: URL(fileURLWithPath: $0)))
        }
        try JobFeed.encode(jobs).write(to: URL(fileURLWithPath: out), options: .atomic)
        print("Wrote \(jobs.count) job(s) to \(out). Publish it at the enrollment feedURL.")

    case "inspect":
        guard let input = args.positional.first else { fail("inspect needs a file") }
        let data = try Data(contentsOf: URL(fileURLWithPath: input))
        if let envelope = try? JSONDecoder().decode(SignedJob.self, from: data) {
            printPayload(envelope.payload, signers: envelope.signatures.map(\.keyID))
        } else {
            for entry in try JobFeed.decode(data).jobs {
                switch entry {
                case .success(let envelope):
                    printPayload(envelope.payload, signers: envelope.signatures.map(\.keyID))
                case .failure: print("Malformed envelope")
                }
            }
        }
        print("(Signatures are listed by key ID, not verified; the agent verifies them.)")

    default:
        print(usage)
        exit(2)
    }
} catch {
    fail(error.localizedDescription)
}
