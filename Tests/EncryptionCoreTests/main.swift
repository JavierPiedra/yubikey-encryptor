import Foundation
import EncryptionCore

let fm = FileManager.default
let root = URL(fileURLWithPath: "/tmp", isDirectory: true).appendingPathComponent("yke-\(UUID().uuidString.prefix(12))", isDirectory: true)
try fm.createDirectory(at: root, withIntermediateDirectories: false, attributes: [.posixPermissions: 0o700])
defer { try? fm.removeItem(at: root) }
let scratch = root.appendingPathComponent("scratch", isDirectory: true)
let home = root.appendingPathComponent("gnupg", isDirectory: true)
let source = root.appendingPathComponent("sources", isDirectory: true)
let outputs = root.appendingPathComponent("output", isDirectory: true)
for dir in [scratch, home, source, outputs] { try fm.createDirectory(at: dir, withIntermediateDirectories: false, attributes: [.posixPermissions: 0o700]) }
let requestedGPG = ProcessInfo.processInfo.environment["YKE_TEST_GPG"].map { URL(fileURLWithPath: $0) }
guard let gpg = requestedGPG ?? EncryptionEngine.findGPG(), fm.isExecutableFile(atPath: gpg.path) else { fatalError("GnuPG is required for the isolated integration test") }
var env = ProcessInfo.processInfo.environment
env["GNUPGHOME"] = home.path
let engine = EncryptionEngine(gpg: gpg, temporaryRoot: scratch, environment: env)
var checks = 0
func expect(_ expression: @autoclosure () throws -> Bool, _ message: String) throws {
    guard try expression() else { throw EncryptionError("Assertion failed: \(message)") }
    checks += 1
}
func fails(_ name: String, _ action: () throws -> Void) throws {
    do { try action() } catch { checks += 1; return }
    throw EncryptionError("Expected failure: \(name)")
}
@discardableResult
func run(_ executable: URL, _ args: [String]) throws -> String {
    let process = Process()
    process.executableURL = executable
    process.arguments = args
    process.environment = env
    let out = Pipe()
    process.standardOutput = out
    process.standardError = FileHandle.standardError
    process.standardInput = FileHandle.nullDevice
    try process.run()
    let data = out.fileHandleForReading.readDataToEndOfFile()
    process.waitUntilExit()
    guard process.terminationStatus == 0 else { throw EncryptionError("Fixture command failed: \(executable.lastPathComponent), \(args.first ?? "")") }
    return String(decoding: data, as: UTF8.self)
}
@discardableResult
func g(_ args: [String]) throws -> String { try run(gpg, ["--no-options", "--batch", "--no-tty", "--pinentry-mode", "loopback", "--passphrase", ""] + args) }
func fprs(_ listing: String) -> [String] {
    listing.split(separator: "\n").compactMap { line in
        let fields = line.split(separator: ":", omittingEmptySubsequences: false)
        return fields.first == "fpr" && fields.count > 9 ? String(fields[9]) : nil
    }
}
func emptyScratch() throws -> Bool { try fm.contentsOfDirectory(atPath: scratch.path).isEmpty }

try g(["--quick-generate-key", "Synthetic encryption test <test@example.invalid>", "ed25519", "sign", "1d"])
let primary = fprs(try g(["--with-colons", "--list-keys"])).first!
try g(["--quick-add-key", primary, "cv25519", "encr", "1d"])
let fingerprints = fprs(try g(["--with-colons", "--with-subkey-fingerprint", "--list-keys"]))
let enc = fingerprints[1]
let absent = FriendlyError.command(arguments: ["--card-status"], diagnostic: "gpg: selecting card failed: Operation not supported by device\ngpg: OpenPGP card not available")
try expect(absent is CardUnavailableError, "disconnected card has friendly typed error")
try expect(FriendlyError.message(for: absent).contains("Connect it"), "card error actionable")
let errorCases: [([String], String, String)] = [
    (["--decrypt"], "gpg: public key decryption failed: Bad PIN", "User PIN"),
    (["--decrypt"], "gpg: card PIN blocked", "blocked"),
    (["--decrypt"], "gpg: Operation cancelled", "canceled"),
    (["--decrypt"], "gpg: No secret key", "selected key"),
    (["--decrypt"], "gpg: no valid OpenPGP data found", "damaged"),
    (["--encrypt"], "gpg: write error: No space left on device", "space"),
    (["--encrypt"], "gpg: cannot open: Permission denied", "location"),
    (["--encrypt"], "No such file or directory", "selected files"),
    (["--decrypt"], "gpg: No pinentry", "secure PIN"),
    (["--decrypt"], "arbitrary private UID and filesystem path", "Could not decrypt")
]
for (args, diagnostic, phrase) in errorCases {
    let message = FriendlyError.message(for: FriendlyError.command(arguments: args, diagnostic: diagnostic))
    try expect(message.contains(phrase), "friendly error: \(phrase)")
    try expect(!message.contains(diagnostic), "raw diagnostic hidden")
}
try expect(FriendlyError.message(for: NSError(domain: NSCocoaErrorDomain, code: CocoaError.fileWriteOutOfSpace.rawValue)).contains("space"), "Foundation disk error mapped")
try expect(FriendlyError.message(for: NSError(domain: NSCocoaErrorDomain, code: CocoaError.fileReadNoPermission.rawValue)).contains("location"), "Foundation file permission mapped")
try expect(EncryptionEngine.fingerprint(enc.lowercased()) == enc, "canonical fingerprint")
try expect(EncryptionEngine.cardEncryptionFingerprint(from: "fpr:\(primary):\(enc)::\n") == enc, "card encryption fingerprint parser")
try fails("short ID") { _ = try EncryptionEngine.fingerprint("ABCD") }
try fails("missing card encryption key") { _ = try EncryptionEngine.cardEncryptionFingerprint(from: "fpr:\(primary):::" ) }
try engine.verifyKey(enc)
try fails("signing-only key") { try engine.verifyKey(primary) }
try fails("software private key cannot act as card") { try engine.verifyCardBackedSecret(enc) }
try expect(try engine.localEncryptionKeys().map(\.fingerprint) == [enc], "existing local encryption key is listed")
try engine.verifyLocalSecret(enc)
try fails("short local passphrase rejected") { _ = try engine.generateLocalKey(userID: "Synthetic test", passphrase: "short") }
let generated = try engine.generateLocalKey(userID: "Synthetic Generated <generated@example.invalid>", passphrase: "test-only-strong-passphrase-2026")
try engine.verifyLocalSecret(generated.fingerprint)
try expect(generated.fingerprint != enc && generated.primaryFingerprint != primary, "new separate local key generated")
try expect(try engine.localEncryptionKeys().count == 2, "both local key choices listed")
let generatedPublic = root.appendingPathComponent("generated-public.gpg")
try g(["--output", generatedPublic.path, "--export", generated.primaryFingerprint])
let generatedSecret = root.appendingPathComponent("generated-secret.gpg")
try run(gpg,["--no-options", "--batch", "--no-tty", "--pinentry-mode", "loopback", "--passphrase", "test-only-strong-passphrase-2026", "--output", generatedSecret.path, "--export-secret-keys", generated.primaryFingerprint])
let generatedPackets = try g(["--list-packets", generatedSecret.path])
try expect(generatedPackets.contains("[v4 protected]") && generatedPackets.contains(String(generated.fingerprint.suffix(16))), "generated private encryption key is passphrase protected")
// A synthetic-only wrapper supplies the known test passphrase to avoid opening Pinentry on the developer's desktop.
let protectedWrapper = root.appendingPathComponent("gpg-protected-fixture")
let protectedScript = """
#!/bin/bash
args=()
while [ "$#" -gt 0 ]; do
    if [ "$1" = --pinentry-mode ] && [ "${2:-}" = ask ]; then
        args+=(--pinentry-mode loopback --passphrase test-only-strong-passphrase-2026)
        shift 2
    else
        args+=("$1")
        shift
    fi
done
exec '\(gpg.path)' "${args[@]}"
"""
try protectedScript.write(to: protectedWrapper, atomically: true, encoding: .utf8)
try fm.setAttributes([.posixPermissions: 0o700], ofItemAtPath: protectedWrapper.path)
let protectedEngine = EncryptionEngine(gpg: protectedWrapper, temporaryRoot: scratch, environment: env)
let backup = outputs.appendingPathComponent("local-key-backup.asc")
try protectedEngine.exportLocalBackup(generated.fingerprint, destination: backup)
try expect(fm.fileExists(atPath: backup.path), "protected local backup exported")
let backupPackets = try g(["--list-packets", backup.path])
try expect(backupPackets.contains("[v4 protected]") && backupPackets.contains(String(generated.fingerprint.suffix(16))), "backup holds protected matching private encryption subkey")
try fails("backup never overwrites existing file") { try protectedEngine.exportLocalBackup(generated.fingerprint, destination: backup) }
let unprotectedBackup = outputs.appendingPathComponent("unprotected-backup.asc")
try fails("unprotected secret key backup refused") { try protectedEngine.exportLocalBackup(enc, destination: unprotectedBackup) }
try expect(!fm.fileExists(atPath: unprotectedBackup.path), "unprotected backup never delivered")
try fm.removeItem(at: backup)


let publicCertificate = root.appendingPathComponent("fixture-public.gpg")
try g(["--output", publicCertificate.path, "--export", primary])
let privateCertificate = root.appendingPathComponent("fixture-private.gpg")
try g(["--output", privateCertificate.path, "--export-secret-keys", primary])
let freshHome = root.appendingPathComponent("fresh-gnupg", isDirectory: true)
try fm.createDirectory(at: freshHome, withIntermediateDirectories: false, attributes: [.posixPermissions: 0o700])
var freshEnv = env
freshEnv["GNUPGHOME"] = freshHome.path
let freshEngine = EncryptionEngine(gpg: gpg, temporaryRoot: scratch, environment: freshEnv)
try fails("fresh keyring has no recipient") { try freshEngine.verifyKey(enc) }
try fails("wrong card fingerprint rejected") { try freshEngine.importCardCertificate(publicCertificate, expected: String(repeating: "0", count: 40)) }
try fails("wrong card certificate does not import") { try freshEngine.verifyKey(enc) }
try fails("secret key material rejected before import") { try freshEngine.importCardCertificate(privateCertificate, expected: enc) }
try fails("secret certificate rejection leaves keyring empty") { try freshEngine.verifyKey(enc) }
try freshEngine.importCardCertificate(publicCertificate, expected: enc)
try freshEngine.verifyKey(enc)
try expect(true, "matching public certificate bootstraps a fresh keyring")
try fails("public-only keyring has no card private key") { try freshEngine.verifyCardBackedSecret(enc) }
try expect(try freshEngine.localEncryptionKeys().isEmpty, "public-only keyring offers no software private keys")

let folder = source.appendingPathComponent("folder", isDirectory: true)
let other = source.appendingPathComponent("other", isDirectory: true)
try fm.createDirectory(at: folder, withIntermediateDirectories: false)
try fm.createDirectory(at: other, withIntermediateDirectories: false)
let first = source.appendingPathComponent("duplicate.txt")
let second = other.appendingPathComponent("duplicate.txt")
let nested = folder.appendingPathComponent("nested with spaces.txt")
try "first".write(to: first, atomically: true, encoding: .utf8)
try "second".write(to: second, atomically: true, encoding: .utf8)
try "nested".write(to: nested, atomically: true, encoding: .utf8)
let localArchive = root.appendingPathComponent("local-generated.tar.gpg")
let localRecovered = root.appendingPathComponent("local-generated.tar")
try engine.encrypt(sources: [first], recipient: generated.fingerprint, destination: localArchive)
try protectedEngine.decrypt(source: localArchive, destination: localRecovered, expectedRecipient: generated.fingerprint)
try expect(fm.fileExists(atPath: localRecovered.path), "generated local key encrypts and decrypts authenticated content")

let result = outputs.appendingPathComponent("sample.tar.gpg")
try engine.encrypt(sources: [first, second, folder], recipient: enc, destination: result)
try expect(fm.fileExists(atPath: result.path), "encrypted output")
try expect(emptyScratch(), "no scratch plaintext or logs")
try expect(fm.contentsOfDirectory(atPath: outputs.path).sorted() == ["sample.tar.gpg"], "only encrypted file in output folder")
let decoded = root.appendingPathComponent("decoded.tar")
try engine.decrypt(source: result, destination: decoded, expectedRecipient: enc)
try expect(emptyScratch(), "decryption cleans plaintext scratch")
try expect(fm.fileExists(atPath: result.path), "encrypted source preserved on decrypt")
let mismatchedPlaintext = root.appendingPathComponent("mismatched-recipient.tar")
try fails("wrong recipient cannot save plaintext") { try engine.decrypt(source: result, destination: mismatchedPlaintext, expectedRecipient: primary) }
try expect(!fm.fileExists(atPath: mismatchedPlaintext.path), "no output for recipient mismatch")
try expect(emptyScratch(), "recipient mismatch cleans plaintext and logs")
try fails("decrypt existing destination") { try engine.decrypt(source: result, destination: decoded) }
let malformed = outputs.appendingPathComponent("bad-source.tar.gpg")
try "not an OpenPGP message".write(to: malformed, atomically: true, encoding: .utf8)
let invalidPlaintext = root.appendingPathComponent("bad-plaintext.tar")
try fails("corrupt ciphertext") { try engine.decrypt(source: malformed, destination: invalidPlaintext) }
try expect(!fm.fileExists(atPath: invalidPlaintext.path), "no output for failed decryption")
try expect(emptyScratch(), "decryption error cleanup")
let expanded = root.appendingPathComponent("expanded", isDirectory: true)
try fm.createDirectory(at: expanded, withIntermediateDirectories: false)
try run(URL(fileURLWithPath: "/usr/bin/tar"), ["-xf", decoded.path, "-C", expanded.path])
try expect(String(contentsOf: expanded.appendingPathComponent("duplicate.txt"), encoding: .utf8) == "first", "original filename preserved")
try expect(String(contentsOf: expanded.appendingPathComponent("2-duplicate.txt"), encoding: .utf8) == "second", "duplicate collision renamed")
try expect(String(contentsOf: expanded.appendingPathComponent("folder/nested with spaces.txt"), encoding: .utf8) == "nested", "folder hierarchy preserved")
try expect(String(contentsOf: second, encoding: .utf8) == "second", "original untouched")
let originalEncrypted = try Data(contentsOf: result)
try fails("existing destination") { try engine.encrypt(sources: [first], recipient: enc, destination: result) }
try expect(Data(contentsOf: result) == originalEncrypted, "existing encrypted file unchanged")
let badOutput = outputs.appendingPathComponent("bad.tar.gpg")
try fails("unknown fingerprint") { try engine.encrypt(sources: [first], recipient: String(repeating: "0", count: 40), destination: badOutput) }
try expect(!fm.fileExists(atPath: badOutput.path), "no result on invalid key")
try fails("output inside source") { try engine.encrypt(sources: [folder], recipient: enc, destination: folder.appendingPathComponent("inside.tar.gpg")) }
let symlink = folder.appendingPathComponent("alias")
try fm.createSymbolicLink(at: symlink, withDestinationURL: first)
try fails("symlink blocked") { try engine.encrypt(sources: [folder], recipient: enc, destination: badOutput) }
try expect(emptyScratch(), "no scratch after validation failure")
try expect(!fm.fileExists(atPath: badOutput.path), "no output after invalid source")

// Force a failure after staging and TAR creation. This executable only accesses the fixture keyring.
let failingGPG = root.appendingPathComponent("gpg-fail")
let wrapper = "#!/bin/sh\nfor arg in \"$@\"; do if [ \"$arg\" = --encrypt ]; then echo forced-test-failure >&2; exit 17; fi; done\nexec '\(gpg.path)' \"$@\"\n"
try wrapper.write(to: failingGPG, atomically: true, encoding: .utf8)
try fm.setAttributes([.posixPermissions: 0o700], ofItemAtPath: failingGPG.path)
let failedEngine = EncryptionEngine(gpg: failingGPG, temporaryRoot: scratch, environment: env)
try fails("GPG encrypt failure") { try failedEngine.encrypt(sources: [first], recipient: enc, destination: badOutput) }
try expect(emptyScratch(), "plaintext cleanup after actual encryption failure")
try expect(!fm.fileExists(atPath: badOutput.path), "no incomplete output")
try expect(String(contentsOf: first, encoding: .utf8) == "first", "source remains after failure")
// Kill only the isolated test keyring's agent, never the user's default agent.
if fm.isExecutableFile(atPath: gpg.deletingLastPathComponent().appendingPathComponent("gpgconf").path) {
    _ = try? run(gpg.deletingLastPathComponent().appendingPathComponent("gpgconf"), ["--kill", "gpg-agent"])
    _ = try? run(gpg.deletingLastPathComponent().appendingPathComponent("gpgconf"), ["--homedir", freshHome.path, "--kill", "all"])
}
print("PASS: \(checks) assertions, isolated OpenPGP encrypt/decrypt round-trip; no user files or keys used.")
