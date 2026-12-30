import Foundation
import EncryptionCore

let fm = FileManager.default
let root = fm.temporaryDirectory.appendingPathComponent("yke-security-\(UUID())")
try fm.createDirectory(at: root, withIntermediateDirectories: false, attributes: [.posixPermissions: 0o700])
defer { try? fm.removeItem(at: root) }
let scratch = root.appendingPathComponent("scratch")
let outputs = root.appendingPathComponent("outputs")
for directory in [scratch, outputs] {
    try fm.createDirectory(at: directory, withIntermediateDirectories: false, attributes: [.posixPermissions: 0o700])
}
let fixture = root.appendingPathComponent("mock-gpg")
try fm.copyItem(at: URL(fileURLWithPath: CommandLine.arguments[1]), to: fixture)
try fm.setAttributes([.posixPermissions: 0o700], ofItemAtPath: fixture.path)
let card = root.appendingPathComponent("card")
let a = String(repeating: "A", count: 40), b = String(repeating: "B", count: 40)
try a.write(to: card, atomically: true, encoding: .utf8)
let source = root.appendingPathComponent("synthetic.tar.gpg")
try Data("synthetic fixture, not a real encrypted file".utf8).write(to: source)
let baseEnvironment = ["PATH": "/usr/bin:/bin", "YKE_FIXTURE": root.path]
let engine = EncryptionEngine(gpg: fixture, temporaryRoot: scratch, environment: baseEnvironment)
var checks = 0, failures = 0
func expect(_ assertion: @autoclosure () throws -> Bool, _ label: String) throws {
    checks += 1
    if try !assertion() {
        failures += 1
        print("FAIL: \(label)")
    }
}
func rejected(_ job: () throws -> Void) -> Bool {
    do { try job(); return false } catch { return true }
}
// The LEGACY arm represents the audited UI's precise operation-time selection sequence.
// Run the same assertions against the original core and the new production card wrappers.
func encryptCard(_ key: String, to destination: URL, progress: @Sendable (Phase) -> Void = { _ in }) throws {
#if LEGACY
    try engine.encrypt(sources: [source], recipient: engine.detectCard(), destination: destination, progress: progress)
#else
    try engine.encryptWithCard(sources: [source], selectedRecipient: key, destination: destination, progress: progress)
#endif
}
func decryptCard(_ key: String, to destination: URL) throws {
#if LEGACY
    let detected = try engine.detectCard()
    try engine.verifyCardBackedSecret(detected)
    try engine.decrypt(source: source, destination: destination, expectedRecipient: detected)
#else
    try engine.decryptWithCard(source: source, selectedRecipient: key, destination: destination)
#endif
}
let displayed = try engine.detectCard()
try expect(displayed == a, "initial card A displayed")
try b.write(to: card, atomically: true, encoding: .utf8)
let swappedCipher = outputs.appendingPathComponent("swap.tar.gpg")
let swappedPlain = outputs.appendingPathComponent("swap.tar")
final class Flag: @unchecked Sendable { var reached = false }
let copied = Flag()
try expect(rejected { try encryptCard(displayed, to: swappedCipher) { phase in
    if phase == .copying { copied.reached = true }
} }, "A to B encryption rejected")
try expect(!copied.reached, "rejected card never enters copy phase")
try expect(!fm.fileExists(atPath: swappedCipher.path), "no ciphertext on substitution")
try expect(!fm.fileExists(atPath: root.appendingPathComponent("encrypted-synthetic").path), "no encryption call on substitution")
try expect(rejected { try decryptCard(displayed, to: swappedPlain) }, "A to B decryption rejected")
try expect(!fm.fileExists(atPath: swappedPlain.path), "no plaintext on substitution")
try expect(!fm.fileExists(atPath: root.appendingPathComponent("decrypted-synthetic").path), "no decryption call on substitution")
try expect(rejected { try encryptCard("", to: outputs.appendingPathComponent("unselected.tar.gpg")) }, "empty selection rejected")
let newlyDisplayed = try engine.detectCard()
try expect(newlyDisplayed == b, "explicit re-detection selects B")
let allowedB = outputs.appendingPathComponent("selected-b.tar.gpg")
try encryptCard(newlyDisplayed, to: allowedB)
try expect(String(contentsOf: root.appendingPathComponent("encrypted-synthetic"), encoding: .utf8) == b + "!", "explicit B uses pinned recipient")
try decryptCard(newlyDisplayed, to: outputs.appendingPathComponent("selected-b.tar"))
try a.write(to: card, atomically: true, encoding: .utf8)
let allowedA = outputs.appendingPathComponent("selected-a.tar.gpg")
try encryptCard(a, to: allowedA)
try expect(String(contentsOf: root.appendingPathComponent("encrypted-synthetic"), encoding: .utf8) == a + "!", "unchanged A uses pinned recipient")
try decryptCard(a, to: outputs.appendingPathComponent("selected-a.tar"))
try "absent".write(to: card, atomically: true, encoding: .utf8)
try expect(rejected { try encryptCard(a, to: outputs.appendingPathComponent("absent.tar.gpg")) }, "card removal rejects encryption")
try a.write(to: card, atomically: true, encoding: .utf8)
try expect(try fm.contentsOfDirectory(atPath: scratch.path).isEmpty, "card operations clean scratch")

// All three engine output paths use the atomic publication primitive, not an early existence check alone.
enum Operation: String, CaseIterable { case encrypt, decrypt, backup }
final class Outcomes: @unchecked Sendable {
    private let lock = NSLock()
    private var wins: [String] = []
    private var losses: [NSError] = []
    func success(_ writer: String) { lock.lock(); defer { lock.unlock() }; wins.append(writer) }
    func fail(_ error: Error) { lock.lock(); defer { lock.unlock() }; losses.append(error as NSError) }
    func snapshot() -> ([String], [NSError]) { lock.lock(); defer { lock.unlock() }; return (wins, losses) }
}
let writers = 6
for operation in Operation.allCases {
    for round in 0..<8 {
        let ext = operation == .encrypt ? "tar.gpg" : operation == .decrypt ? "tar" : "asc"
        let destination = outputs.appendingPathComponent("\(operation.rawValue)-\(round).\(ext)")
        let barrier = root.appendingPathComponent("barrier-\(operation.rawValue)-\(round)")
        try fm.createDirectory(at: barrier, withIntermediateDirectories: false)
        let ready = DispatchGroup(), finished = DispatchGroup(), gate = DispatchSemaphore(value: 0)
        let outcomes = Outcomes()
        for index in 0..<writers {
            let writer = "writer-\(index)"
            let fresh = EncryptionEngine(gpg: fixture, temporaryRoot: scratch, environment: baseEnvironment.merging([
                "YKE_WRITER": writer, "YKE_BARRIER": barrier.path, "YKE_COUNT": String(writers)
            ]) { _, new in new })
            if operation != .backup { ready.enter() }
            finished.enter()
            DispatchQueue.global().async {
                defer { finished.leave() }
                let visit = Flag()
                let progress: @Sendable (Phase) -> Void = { phase in
                    if !visit.reached && ((operation == .encrypt && phase == .saving) || (operation == .decrypt && phase == .cleaning)) {
                        visit.reached = true
                        ready.leave()
                        gate.wait()
                    }
                }
                do {
                    switch operation {
                    case .encrypt: try fresh.encrypt(sources: [source], recipient: a, destination: destination, progress: progress)
                    case .decrypt: try fresh.decrypt(source: source, destination: destination, expectedRecipient: a, progress: progress)
                    case .backup: try fresh.exportLocalBackup(a, destination: destination)
                    }
                    outcomes.success(writer)
                } catch {
                    if operation != .backup && !visit.reached { ready.leave() }
                    outcomes.fail(error)
                }
            }
        }
        if operation != .backup {
            guard ready.wait(timeout: .now() + 30) == .success else { fatalError("publication barrier timed out") }
            for _ in 0..<writers { gate.signal() }
        }
        guard finished.wait(timeout: .now() + 45) == .success else { fatalError("publishers timed out") }
        let (wins, losses) = outcomes.snapshot()
        let bytes = try? String(contentsOf: destination, encoding: .utf8)
        try expect(wins.count == 1 && losses.count == writers - 1, "\(operation) round \(round): one successful publisher")
        try expect(wins.count == 1 && bytes == wins.first, "\(operation) round \(round): winner bytes preserved")
#if !LEGACY
        try expect(losses.allSatisfy { $0.domain == NSPOSIXErrorDomain && $0.code == Int(EEXIST) }, "\(operation) round \(round): atomic collision errors")
#endif
    }
    // An existing regular file and a dangling symlink must survive every output path.
    let ext = operation == .encrypt ? "tar.gpg" : operation == .decrypt ? "tar" : "asc"
    let regular = outputs.appendingPathComponent("existing-\(operation.rawValue).\(ext)")
    let symlink = outputs.appendingPathComponent("symlink-\(operation.rawValue).\(ext)")
    let missing = outputs.appendingPathComponent("missing-\(operation.rawValue)")
    try Data("preserve".utf8).write(to: regular)
    try fm.createSymbolicLink(at: symlink, withDestinationURL: missing)
    for destination in [regular, symlink] {
        try expect(rejected {
            switch operation {
            case .encrypt: try engine.encrypt(sources: [source], recipient: a, destination: destination)
            case .decrypt: try engine.decrypt(source: source, destination: destination, expectedRecipient: a)
            case .backup: try engine.exportLocalBackup(a, destination: destination)
            }
        }, "\(operation) existing destination rejected")
    }
    try expect(String(contentsOf: regular, encoding: .utf8) == "preserve", "\(operation) existing bytes preserved")
    try expect(fm.destinationOfSymbolicLink(atPath: symlink.path) == missing.path, "\(operation) dangling symlink preserved")
    try expect(!fm.fileExists(atPath: missing.path), "\(operation) symlink target not created")
}
try expect(fm.contentsOfDirectory(atPath: scratch.path).isEmpty, "concurrent publication cleans scratch")
try expect(!fm.contentsOfDirectory(atPath: outputs.path).contains(where: { $0.hasPrefix(".") }), "no staged output residue")
print("Security regressions: \(checks - failures)/\(checks) passed; \(failures) failed. No hardware or real keys.")
if failures > 0 { exit(1) }
