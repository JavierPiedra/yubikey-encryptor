import Foundation
import Darwin

public struct EncryptionError: LocalizedError, Sendable {
    public let errorDescription: String?
    public init(_ message: String) { errorDescription = message }
}

public struct CardUnavailableError: LocalizedError, Sendable {
    public let errorDescription: String? = "No OpenPGP-compatible YubiKey detected. Connect it and try again."
    public init() {}
}

public struct CardSelectionChangedError: LocalizedError, Sendable {
    public let errorDescription: String? = "The connected YubiKey does not match the selected encryption key. Detect the YubiKey again and confirm its fingerprint before continuing."
    public init() {}
}

/// Keep diagnostics actionable without presenting raw system output, personal UIDs, or paths.
public enum FriendlyError {
    public static func command(arguments: [String], diagnostic: String) -> Error {
        let lower = diagnostic.lowercased()
        func has(_ values: String...) -> Bool { values.contains { lower.contains($0) } }
        if has("pin blocked", "pin is blocked", "authentication method blocked", "pin retry counter exhausted") {
            return EncryptionError("The OpenPGP PIN is blocked. Stop trying; use the Admin PIN or recovery code without resetting the keys.")
        }
        if has("bad pin", "invalid pin", "wrong pin", "pin incorrect") {
            return EncryptionError("The OpenPGP User PIN was not accepted. Check the PIN before retrying to avoid blocking the YubiKey.")
        }
        if has("operation cancelled", "operation canceled", "canceled by user", "cancelled by user", "fully canceled") {
            return EncryptionError("Authorization was canceled or timed out. Unlock the selected key and, for a YubiKey, touch it when it flashes. Your original file is unchanged.")
        }
        if arguments.contains("--card-status") && has("card not present", "card not available", "no such device", "operation not supported by device", "no card", "no reader") {
            return CardUnavailableError()
        }
        if has("card removed", "card not present", "card not available", "no such device", "no card", "no reader") {
            return CardUnavailableError()
        }
        if has("no pinentry", "pinentry not available", "can't connect to the agent", "no agent running", "inappropriate ioctl") {
            return EncryptionError("The secure PIN or passphrase window could not open. Check GnuPG and Pinentry Mac and try again.")
        }
        if has("no secret key", "secret key not available", "unusable secret key", "wrong card", "insert the card") {
            return EncryptionError("This file cannot be decrypted with the selected key. Choose the key or YubiKey it was encrypted for.")
        }
        if has("no valid openpgp data", "invalid packet", "bad mdc", "bad message", "integrity check", "invalid armor", "unexpected end of file", "decryption failed: invalid data", "no data") {
            return EncryptionError("The encrypted file is invalid or damaged. Try an intact copy; no decrypted data was saved.")
        }
        if has("not enough space", "no space left", "disk full", "quota exceeded") {
            return EncryptionError("There is not enough disk space. Free some space and try again.")
        }
        if has("permission denied", "operation not permitted", "read-only file system", "access denied") {
            return EncryptionError("Cannot read or save in that location. Choose a folder you can access.")
        }
        if has("no such file", "file not found") {
            return EncryptionError("One of the selected files was not found. Check that it is still in its original location.")
        }
        if has("bad passphrase", "incorrect passphrase") {
            return EncryptionError("The passphrase was not accepted. Check the passphrase for your selected OpenPGP key.")
        }
        if arguments.contains("--quick-generate-key") {
            return EncryptionError("Could not generate the key. Check your name, passphrase and existing keys before trying again.")
        }
        if arguments.contains("--export-secret-keys") {
            return EncryptionError("Could not export the encrypted key backup. Check the key passphrase and destination.")
        }
        if arguments.contains("--card-status") {
            return EncryptionError("Cannot communicate with the YubiKey. Reconnect it and check that it supports OpenPGP.")
        }
        if arguments.contains("--list-keys") || arguments.contains("--list-secret-keys") || arguments.contains("--import") || arguments.contains("--list-packets") {
            return EncryptionError("Cannot verify the OpenPGP key or certificate. Check the selected key.")
        }
        if arguments.contains("--encrypt") {
            return EncryptionError("Could not encrypt with the selected key. Check that the key is valid and the files are available.")
        }
        if arguments.contains("--decrypt") {
            return EncryptionError("Could not decrypt the file. Check that it is intact and was encrypted for the selected key. The original is unchanged.")
        }
        return EncryptionError("Could not prepare the files. Check that they are available and that there is enough disk space.")
    }

    public static func message(for error: Error) -> String {
        if let custom = error as? LocalizedError, let message = custom.errorDescription,
           error is EncryptionError || error is CardUnavailableError || error is CardSelectionChangedError { return message }
        let ns = error as NSError
        if ns.domain == NSCocoaErrorDomain {
            switch ns.code {
            case CocoaError.fileReadNoPermission.rawValue, CocoaError.fileWriteNoPermission.rawValue, CocoaError.fileWriteVolumeReadOnly.rawValue:
                return "Cannot read or save in that location. Choose a folder you can access."
            case CocoaError.fileNoSuchFile.rawValue, CocoaError.fileReadNoSuchFile.rawValue:
                return "One of the selected files was not found. Check that it is still in its original location."
            case CocoaError.fileWriteFileExists.rawValue:
                return "The destination file already exists. Choose another name to keep it intact."
            case CocoaError.fileWriteOutOfSpace.rawValue:
                return "There is not enough disk space. Free some space and try again."
            case CocoaError.fileReadCorruptFile.rawValue:
                return "The file could not be read because it is damaged. Try another copy."
            default: break
            }
        }
        if ns.domain == NSPOSIXErrorDomain {
            switch ns.code {
            case Int(ENOSPC), Int(EDQUOT): return "There is not enough disk space. Free some space and try again."
            case Int(EACCES), Int(EPERM), Int(EROFS): return "Cannot read or save in that location."
            case Int(ENOENT): return "One of the selected files was not found. Check its location."
            case Int(EEXIST): return "The destination file already exists. Choose another name."
            default: break
            }
        }
        return "Could not complete the operation. Check the files, permissions, and selected key before retrying."
    }
}

public enum Phase: String, Sendable {
    case checking = "Checking key…"
    case copying = "Copying…"
    case archiving = "Creating archive…"
    case encrypting = "Encrypting…"
    case decrypting = "Decrypting… unlock the selected key when prompted."
    case cleaning = "Cleaning up…"
    case saving = "Saving…"
}

public struct LocalEncryptionKey: Identifiable, Sendable, Equatable {
    public let fingerprint: String
    public let primaryFingerprint: String
    public let userID: String
    public var id: String { fingerprint }
    public var label: String { "\(userID) · \(fingerprint.suffix(12))" }
}

public struct EncryptionEngine: Sendable {
    public let gpg: URL
    public var temporaryRoot: URL
    // Tests can isolate GnuPG completely from the user's keyring.
    public var environment: [String: String]?

    public init(gpg: URL, temporaryRoot: URL = FileManager.default.temporaryDirectory,
                environment: [String: String]? = nil) {
        self.gpg = gpg
        self.temporaryRoot = temporaryRoot
        self.environment = environment
    }

    public static func findGPG() -> URL? {
        let bundled = Bundle.main.resourceURL?.appendingPathComponent("GnuPG/bin/gpg").path
        let candidates = [bundled, "/opt/homebrew/bin/gpg", "/usr/local/bin/gpg", "/usr/local/MacGPG2/bin/gpg", "/usr/bin/gpg"].compactMap { $0 }
        return candidates.first(where: FileManager.default.isExecutableFile(atPath:)).map { URL(fileURLWithPath: $0) }
    }

    public static func fingerprint(_ input: String) throws -> String {
        let value = input.filter { !$0.isWhitespace }.uppercased()
        guard [40, 64].contains(value.count), value.allSatisfy({ "0123456789ABCDEF".contains($0) }) else {
            throw EncryptionError("Enter the full OpenPGP encryption key fingerprint (40 or 64 hexadecimal characters).")
        }
        return value
    }

    /// GnuPG card-status colon output: signing, encryption, authentication fingerprints.
    public static func cardEncryptionFingerprint(from output: String) throws -> String {
        for line in output.split(separator: "\n") {
            let fields = line.split(separator: ":", omittingEmptySubsequences: false)
            if fields.first == "fpr", fields.count > 2, !fields[2].isEmpty {
                return try fingerprint(String(fields[2]))
            }
        }
        throw EncryptionError("No OpenPGP encryption key was found on the YubiKey. Check its configuration.")
    }

    public func detectCard(expectedRecipient: String? = nil) throws -> String {
        let expected = try expectedRecipient.map(Self.fingerprint)
        let output = try run(gpg, ["--no-options", "--batch", "--no-tty", "--with-colons", "--card-status"], timeout: 20)
        let detected = try Self.cardEncryptionFingerprint(from: output)
        if let expected, detected != expected { throw CardSelectionChangedError() }
        do { try verifyKey(detected) }
        catch {
            // A card-provisioned public certificate makes a fresh local keyring usable offline.
            let cardTool = gpg.deletingLastPathComponent().appendingPathComponent("gpg-card")
            guard FileManager.default.isExecutableFile(atPath: cardTool.path) else {
                throw EncryptionError("gpg-card is unavailable. A recent GnuPG version is required to read the YubiKey certificate.")
            }
            let workspace = temporaryRoot.appendingPathComponent("yubikey-public-\(UUID().uuidString)", isDirectory: true)
            try FileManager.default.createDirectory(at: workspace, withIntermediateDirectories: false, attributes: [.posixPermissions: 0o700])
            defer { try? FileManager.default.removeItem(at: workspace) }
            let certificate = workspace.appendingPathComponent("public.pgp")
            do {
                _ = try run(cardTool, ["--no-history", "readcert --openpgp OPENPGP.3 > \(certificate.path)"], timeout: 20)
            } catch {
                throw EncryptionError("The public certificate is not available in the keyring or on the YubiKey. Provision the public OpenPGP certificate in OPENPGP.3 with GnuPG; no private key import is required.")
            }
            try importCardCertificate(certificate, expected: detected)
            // Re-read the card after import so GnuPG associates the public key with its card stub.
            let again = try run(gpg, ["--no-options", "--batch", "--no-tty", "--with-colons", "--card-status"], timeout: 20)
            guard try Self.cardEncryptionFingerprint(from: again) == detected else {
                throw CardSelectionChangedError()
            }
        }
        try verifyKey(detected)
        return detected
    }

    /// Software-key choices contain only usable encryption keys with local private material.
    /// Card stubs, missing keys, expired/revoked keys and other users' public-only keys are excluded.
    public func localEncryptionKeys() throws -> [LocalEncryptionKey] {
        let listing = try run(gpg, ["--no-options", "--batch", "--no-tty", "--with-colons", "--with-fingerprint", "--with-subkey-fingerprint", "--list-secret-keys"])
        var result: [LocalEncryptionKey] = []
        var primary = "", userID = "OpenPGP key", usablePrimary = false
        var kind = "", localUsable = false
        var pending: [String] = []
        func flush() {
            if usablePrimary, !primary.isEmpty {
                result += pending.map { LocalEncryptionKey(fingerprint: $0, primaryFingerprint: primary, userID: userID) }
            }
            pending = []
        }
        for line in listing.split(separator: "\n") {
            let f = line.split(separator: ":", omittingEmptySubsequences: false).map(String.init)
            guard let tag = f.first else { continue }
            if tag == "sec" || tag == "ssb" {
                if tag == "sec" {
                    flush(); primary = ""; userID = "OpenPGP key"
                    usablePrimary = f.count > 11 && !["r", "e", "d", "i"].contains(f[1]) && !f[11].contains("D")
                }
                kind = tag
                localUsable = f.count > 14 && f[14] == "+" && !["r", "e", "d", "i"].contains(f[1]) && f[11].contains("e") && !f[11].contains("D")
            } else if tag == "fpr", f.count > 9, let fingerprint = try? Self.fingerprint(f[9]) {
                if kind == "sec", primary.isEmpty { primary = fingerprint }
                if localUsable { pending.append(fingerprint) }
                kind = ""; localUsable = false
            } else if tag == "uid", f.count > 9, userID == "OpenPGP key", !["r", "e", "d", "i"].contains(f[1]) {
                userID = String(f[9].unicodeScalars.filter { !CharacterSet.controlCharacters.contains($0) })
            }
        }
        flush()
        return result
    }

    public func verifyLocalSecret(_ fingerprint: String) throws {
        let key = try Self.fingerprint(fingerprint)
        guard try localEncryptionKeys().contains(where: { $0.fingerprint == key }) else {
            throw EncryptionError("The selected local encryption key is unavailable. Choose an existing local key or connect your YubiKey using its own mode.")
        }
        try verifyKey(key)
    }

    /// Generate a fresh password-protected OpenPGP pair. Passphrase goes through stdin, not arguments or logs.
    public func generateLocalKey(userID: String, passphrase: String) throws -> LocalEncryptionKey {
        let uid = userID.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !uid.isEmpty, uid.utf8.count <= 240, !uid.unicodeScalars.contains(where: { CharacterSet.controlCharacters.contains($0) }) else {
            throw EncryptionError("Enter a valid name and optional email address.")
        }
        guard passphrase.count >= 12, passphrase.utf8.count <= 1024,
              !passphrase.unicodeScalars.contains(where: { $0.value == 0 || $0.value == 10 || $0.value == 13 }) else {
            throw EncryptionError("Choose a passphrase of at least 12 characters, without line breaks.")
        }
        let output = try run(gpg, ["--no-options", "--batch", "--no-tty", "--pinentry-mode", "loopback", "--passphrase-fd", "0", "--status-fd", "1", "--quick-generate-key", uid, "default", "default", "0"], input: Data((passphrase + "\n").utf8))
        let created = output.split(separator: "\n").compactMap { line -> String? in
            let f = line.split(separator: " ")
            guard f.count >= 4, f[0] == "[GNUPG:]", f[1] == "KEY_CREATED" else { return nil }
            return try? Self.fingerprint(String(f[3]))
        }
        guard created.count == 1, let key = try localEncryptionKeys().first(where: { $0.primaryFingerprint == created[0] }) else {
            throw EncryptionError("A key may have been created, but I could not verify its encryption subkey. Refresh existing keys before trying again.")
        }
        try verifyLocalSecret(key.fingerprint)
        return key
    }

    /// Save an explicitly requested encrypted OpenPGP backup without overwriting a file.
    public func exportLocalBackup(_ fingerprint: String, destination: URL) throws {
        let key = try Self.fingerprint(fingerprint)
        guard let choice = try localEncryptionKeys().first(where: { $0.fingerprint == key }), destination.isFileURL else {
            throw EncryptionError("Select a local key to back up.")
        }
        let fm = FileManager.default
        guard !fm.fileExists(atPath: destination.path) else { throw EncryptionError("The destination already exists. Choose a new filename.") }
        let workspace = temporaryRoot.appendingPathComponent("yubikey-key-backup-\(UUID().uuidString)", isDirectory: true)
        try fm.createDirectory(at: workspace, withIntermediateDirectories: false, attributes: [.posixPermissions: 0o700])
        defer { try? fm.removeItem(at: workspace) }
        let backup = workspace.appendingPathComponent("backup.asc")
        _ = try run(gpg, ["--no-options", "--batch", "--no-tty", "--pinentry-mode", "ask", "--armor", "--output", backup.path, "--export-secret-keys", choice.primaryFingerprint])
        let packets = try run(gpg, ["--no-options", "--batch", "--no-tty", "--list-packets", backup.path])
        // Every packet containing actual private material must be passphrase-protected; stubs are not private material.
        var hasProtected = false, currentSecret = false, currentProtected = false, currentStub = false
        var hasSelectedProtected = false, currentKeyID = ""
        var allProtected = true
        func finishPacket() {
            if currentSecret {
                if currentProtected {
                    hasProtected = true
                    if currentKeyID == String(key.suffix(16)) { hasSelectedProtected = true }
                }
                else if !currentStub { allProtected = false }
            }
        }
        for line in packets.split(separator: "\n") {
            if line.hasPrefix(":") {
                finishPacket()
                currentSecret = line.hasPrefix(":secret key packet:") || line.hasPrefix(":secret sub key packet:")
                currentProtected = false; currentStub = false; currentKeyID = ""
            } else if currentSecret {
                if line.contains("[v4 protected]") || line.contains("[v5 protected]") || line.contains("protect algo:") { currentProtected = true }
                if line.contains("gnu-dummy") || line.contains("divert-to-card") { currentStub = true }
                if line.contains("keyid:") { currentKeyID = line.split(separator: " ").last.map(String.init) ?? "" }
            }
        }
        finishPacket()
        guard hasProtected, hasSelectedProtected, allProtected else { throw EncryptionError("This private key backup is not passphrase-protected. Set a strong passphrase in GnuPG before exporting it.") }
        try fm.setAttributes([.posixPermissions: 0o600], ofItemAtPath: backup.path)
        let stage = destination.deletingLastPathComponent().appendingPathComponent(".openpgp-backup-\(UUID().uuidString).tmp")
        defer { try? fm.removeItem(at: stage) }
        try fm.copyItem(at: backup, to: stage)
        try publishExclusive(stage, to: destination)
    }

    /// Refuse a software private key, even if it is a copy of the card key.
    public func verifyCardBackedSecret(_ fingerprint: String) throws {
        let expected = try Self.fingerprint(fingerprint)
        let listing = try run(gpg, ["--no-options", "--batch", "--no-tty", "--with-colons", "--with-fingerprint", "--with-subkey-fingerprint", "--list-secret-keys", expected])
        var cardStub = false
        for line in listing.split(separator: "\n") {
            let fields = line.split(separator: ":", omittingEmptySubsequences: false)
            if fields.first == "sec" || fields.first == "ssb" {
                let serial = fields.count > 14 ? String(fields[14]).uppercased() : ""
                cardStub = serial.count == 32 && serial.hasPrefix("D276000124") && serial.allSatisfy { "0123456789ABCDEF".contains($0) }
            } else if fields.first == "fpr", fields.count > 9, fields[9].uppercased() == expected, cardStub {
                return
            }
        }
        throw EncryptionError("No card-backed private key reference was found for the connected YubiKey. A software key will not be used.")
    }

    /// Import only a single public certificate whose encryption subkey matches the physical card.
    public func importCardCertificate(_ certificate: URL, expected: String) throws {
        let key = try Self.fingerprint(expected)
        let attributes = try FileManager.default.attributesOfItem(atPath: certificate.path)
        guard attributes[.type] as? FileAttributeType == .typeRegular,
              let size = attributes[.size] as? NSNumber, size.intValue > 0, size.intValue <= 65536 else {
            throw EncryptionError("The YubiKey certificate is invalid.")
        }
        let packets = try run(gpg, ["--no-options", "--batch", "--no-tty", "--list-packets", certificate.path], timeout: 20)
        guard !packets.contains(":secret key packet:"), !packets.contains(":secret sub key packet:") else {
            throw EncryptionError("The certificate contains private material; nothing was imported.")
        }
        let preview = try run(gpg, ["--no-options", "--batch", "--no-tty", "--no-auto-key-retrieve", "--with-colons", "--with-fingerprint", "--with-subkey-fingerprint", "--import-options", "show-only", "--dry-run", "--import", certificate.path], timeout: 20)
        let lines = preview.split(separator: "\n")
        guard lines.filter({ $0.hasPrefix("pub:") }).count == 1,
              !lines.contains(where: { $0.hasPrefix("sec:") || $0.hasPrefix("ssb:") }),
              Self.hasUsableEncryptionKey(key, in: preview) else {
            throw EncryptionError("The certificate does not match the active encryption key on the YubiKey. Nothing was imported.")
        }
        _ = try run(gpg, ["--no-options", "--batch", "--no-tty", "--no-auto-key-retrieve", "--import", certificate.path], timeout: 20)
        try verifyKey(key)
    }

    /// Use the exact encryption key (including a subkey), not an ambiguous ID or UID.
    public func verifyKey(_ fingerprint: String) throws {
        let key = try Self.fingerprint(fingerprint)
        let result = try run(gpg, ["--no-options", "--batch", "--no-tty", "--no-auto-key-retrieve", "--with-colons", "--with-fingerprint", "--with-subkey-fingerprint", "--list-keys", key])
        guard Self.hasUsableEncryptionKey(key, in: result) else {
            throw EncryptionError("The selected fingerprint does not identify a usable local encryption key. No files were copied.")
        }
    }

    private static func hasUsableEncryptionKey(_ key: String, in result: String) -> Bool {
        var matchingKeyIsUsable = false
        var previousKeyUsable = false
        for line in result.split(separator: "\n") {
            let fields = line.split(separator: ":", omittingEmptySubsequences: false).map(String.init)
            guard let type = fields.first else { continue }
            if type == "pub" || type == "sub" {
                previousKeyUsable = fields.count > 11 && !["r", "e", "d", "i"].contains(fields[1]) && fields[11].contains("e") && !fields[11].contains("D")
            } else if type == "fpr", fields.count > 9, fields[9].uppercased() == key {
                matchingKeyIsUsable = previousKeyUsable
            }
        }
        return matchingKeyIsUsable
    }

    /// Bind hardware operations to the fingerprint displayed when the user chose the card.
    public func encryptWithCard(sources: [URL], selectedRecipient: String, destination: URL,
                                progress: @Sendable (Phase) -> Void = { _ in }) throws {
        let key = try detectCard(expectedRecipient: selectedRecipient)
        try encrypt(sources: sources, recipient: key, destination: destination, progress: progress)
    }

    public func decryptWithCard(source: URL, selectedRecipient: String, destination: URL,
                                progress: @Sendable (Phase) -> Void = { _ in }) throws {
        let key = try detectCard(expectedRecipient: selectedRecipient)
        try verifyCardBackedSecret(key)
        try decrypt(source: source, destination: destination, expectedRecipient: key, progress: progress)
    }

    /// One atomic, no-replace publication for every output path. Staging is in the destination directory.
    private func publishExclusive(_ staged: URL, to destination: URL) throws {
        let result = staged.path.withCString { source in
            destination.path.withCString { target in
                renamex_np(source, target, UInt32(RENAME_EXCL))
            }
        }
        if result != 0 {
            let code = errno
            throw NSError(domain: NSPOSIXErrorDomain, code: Int(code))
        }
    }

    /// Produce only an encrypted output; originals are never written or removed.
    public func encrypt(sources: [URL], recipient: String, destination: URL,
                        progress: @Sendable (Phase) -> Void = { _ in }) throws {
        let fm = FileManager.default
        guard !sources.isEmpty else { throw EncryptionError("Add at least one file or folder.") }
        let key = try Self.fingerprint(recipient)
        guard destination.isFileURL, destination.lastPathComponent.hasSuffix(".tar.gpg") else {
            throw EncryptionError("The destination filename must end in .tar.gpg.")
        }
        guard !fm.fileExists(atPath: destination.path) else {
            throw EncryptionError("The destination already exists. Choose a new name.")
        }
        // Never allow an output inside a selected directory: this also prevents recursive copying.
        let canonicalDestination = destination.deletingLastPathComponent().resolvingSymlinksInPath().appendingPathComponent(destination.lastPathComponent)
        for source in sources {
            let root = source.resolvingSymlinksInPath().standardizedFileURL
            guard canonicalDestination.path != root.path, !canonicalDestination.path.hasPrefix(root.path + "/") else {
                throw EncryptionError("Save the result outside the selected folders.")
            }
        }
        progress(.checking)
        try verifyKey(key)
        let workspace = temporaryRoot.appendingPathComponent("yubikey-encrypt-\(UUID().uuidString)", isDirectory: true)
        try fm.createDirectory(at: workspace, withIntermediateDirectories: false, attributes: [.posixPermissions: 0o700])
        let payload = workspace.appendingPathComponent("payload", isDirectory: true)
        let archive = workspace.appendingPathComponent("archive.tar")
        let encrypted = workspace.appendingPathComponent("archive.tar.gpg")
        let staged = destination.deletingLastPathComponent().appendingPathComponent(".yubikey-encrypted-\(UUID().uuidString).tmp")
        var operationError: Error?
        defer { try? fm.removeItem(at: staged) }
        do {
            try fm.createDirectory(at: payload, withIntermediateDirectories: false, attributes: [.posixPermissions: 0o700])
            progress(.copying)
            for source in sources {
                guard source.isFileURL else { throw EncryptionError("Only local Finder files are supported.") }
                try validateSource(source)
                let target = uniqueName(for: source, in: payload)
                try fm.copyItem(at: source, to: target)
                // A concurrent source mutation must not introduce a symlink or special file.
                try validateSource(target)
            }
            progress(.archiving)
            _ = try run(URL(fileURLWithPath: "/usr/bin/tar"), ["-cf", archive.path, "-C", payload.path, "."])
            progress(.encrypting)
            _ = try run(gpg, ["--no-options", "--batch", "--no-tty", "--no-auto-key-retrieve", "--trust-model", "always", "--no-encrypt-to", "--cipher-algo", "AES256", "--recipient", key + "!", "--output", encrypted.path, "--encrypt", archive.path])
            guard let size = try fm.attributesOfItem(atPath: encrypted.path)[.size] as? NSNumber, size.uint64Value > 0 else {
                throw EncryptionError("GnuPG did not produce a valid encrypted file.")
            }
            try fm.setAttributes([.posixPermissions: 0o600], ofItemAtPath: encrypted.path)
            progress(.cleaning)
            try fm.removeItem(at: payload)
            try fm.removeItem(at: archive)
            // The final file is staged in the destination directory and never replaces an existing file.
            progress(.saving)
            try fm.copyItem(at: encrypted, to: staged)
            try fm.removeItem(at: workspace)
            try publishExclusive(staged, to: destination)
            return
        } catch { operationError = error }
        progress(.cleaning)
        do {
            if fm.fileExists(atPath: workspace.path) { try fm.removeItem(at: workspace) }
        } catch {
            throw EncryptionError("The private temporary folder could not be removed. Inspect it manually: \(workspace.path). Original error: \(operationError?.localizedDescription ?? "unknown")")
        }
        throw operationError ?? EncryptionError("Encryption could not be completed.")
    }

    /// Restore the authenticated TAR without interpreting or extracting archive paths.
    /// GnuPG owns hardware-token access; the app never requests or stores a PIN.
    public func decrypt(source: URL, destination: URL, expectedRecipient: String? = nil,
                        progress: @Sendable (Phase) -> Void = { _ in }) throws {
        let fm = FileManager.default
        guard source.isFileURL, source.lastPathComponent.lowercased().hasSuffix(".tar.gpg"),
              destination.isFileURL, destination.lastPathComponent.hasSuffix(".tar") else {
            throw EncryptionError("Choose a .tar.gpg file and a .tar destination.")
        }
        let sourceInfo = try source.resourceValues(forKeys: [.isRegularFileKey, .isSymbolicLinkKey])
        guard sourceInfo.isRegularFile == true, sourceInfo.isSymbolicLink != true else {
            throw EncryptionError("Choose a regular encrypted file, not a symbolic link.")
        }
        guard !fm.fileExists(atPath: destination.path) else {
            throw EncryptionError("The destination already exists. Choose a new name.")
        }
        let workspace = temporaryRoot.appendingPathComponent("yubikey-decrypt-\(UUID().uuidString)", isDirectory: true)
        try fm.createDirectory(at: workspace, withIntermediateDirectories: false, attributes: [.posixPermissions: 0o700])
        let plaintext = workspace.appendingPathComponent("archive.tar")
        let staged = destination.deletingLastPathComponent().appendingPathComponent(".yubikey-decrypted-\(UUID().uuidString).tmp")
        var failure: Error?
        do {
            progress(.decrypting)
            let status = try run(gpg, ["--no-options", "--batch", "--no-tty", "--pinentry-mode", "ask", "--status-fd", "1", "--output", plaintext.path, "--decrypt", source.path])
            let statuses = status.split(separator: "\n").map(String.init)
            if let expectedRecipient {
                let expected = try Self.fingerprint(expectedRecipient)
                guard statuses.contains(where: { line in
                    let fields = line.split(separator: " ")
                    return fields.count >= 3 && fields[1] == "DECRYPTION_KEY" && fields[2].uppercased() == expected
                }) else {
                    throw EncryptionError("The file was not decrypted with the selected key. No data was saved.")
                }
            }
            let successful = statuses.contains { $0.hasPrefix("[GNUPG:] DECRYPTION_OKAY") }
            let authenticated = statuses.contains { $0.hasPrefix("[GNUPG:] GOODMDC") } || statuses.contains { line in
                // DECRYPTION_INFO format: mdc_method symmetric_algo [aead_algo].
                let tokens = line.split(separator: " ")
                return tokens.count >= 5 && tokens[0] == "[GNUPG:]" && tokens[1] == "DECRYPTION_INFO" && (Int(tokens[4]) ?? 0) > 0
            }
            guard successful && authenticated else {
                throw EncryptionError("The file failed OpenPGP integrity verification. No plaintext was saved.")
            }
            guard let size = try fm.attributesOfItem(atPath: plaintext.path)[.size] as? NSNumber, size.uint64Value > 0 else {
                throw EncryptionError("GnuPG did not produce a decrypted TAR file.")
            }
            try fm.setAttributes([.posixPermissions: 0o600], ofItemAtPath: plaintext.path)
            progress(.saving)
            try fm.copyItem(at: plaintext, to: staged)
            progress(.cleaning)
            try fm.removeItem(at: workspace)
            try publishExclusive(staged, to: destination)
            return
        } catch { failure = error }
        progress(.cleaning)
        var cleanupFailures: [String] = []
        for item in [staged, workspace] where fm.fileExists(atPath: item.path) {
            do { try fm.removeItem(at: item) } catch { cleanupFailures.append(item.path) }
        }
        if !cleanupFailures.isEmpty { throw EncryptionError("Decrypted temporary files could not be removed: \(cleanupFailures.joined(separator: ", ")). Inspect them manually.") }
        throw failure ?? EncryptionError("Could not decrypt the file.")
    }

    private func uniqueName(for source: URL, in directory: URL) -> URL {
        let fm = FileManager.default
        let name = source.lastPathComponent
        var candidate = directory.appendingPathComponent(name)
        var n = 2
        while fm.fileExists(atPath: candidate.path) {
            candidate = directory.appendingPathComponent("\(n)-\(name)")
            n += 1
        }
        return candidate
    }

    private func validateSource(_ url: URL) throws {
        let keys: Set<URLResourceKey> = [.isDirectoryKey, .isRegularFileKey, .isSymbolicLinkKey]
        func check(_ item: URL) throws -> Bool {
            let values = try item.resourceValues(forKeys: keys)
            guard values.isSymbolicLink != true, values.isDirectory == true || values.isRegularFile == true else {
                throw EncryptionError("Symbolic links and special files are not supported: \(item.lastPathComponent)")
            }
            return values.isDirectory == true
        }
        if try check(url) {
            var enumerationError: Error?
            guard let entries = FileManager.default.enumerator(at: url, includingPropertiesForKeys: Array(keys), options: [], errorHandler: { _, error in
                enumerationError = error; return false
            }) else { throw EncryptionError("Could not read the folder \(url.lastPathComponent).") }
            for case let entry as URL in entries { _ = try check(entry) }
            if let enumerationError { throw enumerationError }
        }
    }

    @discardableResult
    private func run(_ executable: URL, _ arguments: [String], timeout: TimeInterval? = nil, input: Data? = nil) throws -> String {
        // No shell interpolation. Private temporary output files avoid pipe deadlocks.
        let fm = FileManager.default
        let logs = temporaryRoot.appendingPathComponent("yubikey-command-\(UUID().uuidString)", isDirectory: true)
        try fm.createDirectory(at: logs, withIntermediateDirectories: false, attributes: [.posixPermissions: 0o700])
        defer { try? fm.removeItem(at: logs) }
        let stdout = logs.appendingPathComponent("stdout")
        let stderr = logs.appendingPathComponent("stderr")
        guard fm.createFile(atPath: stdout.path, contents: nil, attributes: [.posixPermissions: 0o600]),
              fm.createFile(atPath: stderr.path, contents: nil, attributes: [.posixPermissions: 0o600]) else {
            throw EncryptionError("Could not prepare temporary command output.")
        }
        let out = try FileHandle(forWritingTo: stdout), err = try FileHandle(forWritingTo: stderr)
        defer { try? out.close(); try? err.close() }
        let process = Process()
        process.executableURL = executable
        process.arguments = arguments
        var env = environment ?? ProcessInfo.processInfo.environment
        env["COPYFILE_DISABLE"] = "1"
        process.environment = env
        let inputPipe = input != nil ? Pipe() : nil
        process.standardInput = inputPipe ?? FileHandle.nullDevice
        process.standardOutput = out
        process.standardError = err
        try process.run()
        if let input, let inputPipe {
            do { try inputPipe.fileHandleForWriting.write(contentsOf: input) }
            catch { /* GnuPG may have rejected the request before reading input. */ }
            try? inputPipe.fileHandleForWriting.close()
        }
        if let timeout {
            let until = Date().addingTimeInterval(timeout)
            while process.isRunning && Date() < until { Thread.sleep(forTimeInterval: 0.05) }
            if process.isRunning {
                process.terminate()
                process.waitUntilExit()
                throw EncryptionError("GnuPG did not respond in time. Check the selected key and connection.")
            }
        }
        process.waitUntilExit()
        guard process.terminationStatus == 0 else {
            let message = (try? String(contentsOf: stderr, encoding: .utf8))?.trimmingCharacters(in: .whitespacesAndNewlines) ?? ""
            throw FriendlyError.command(arguments: arguments, diagnostic: message)
        }
        return (try? String(contentsOf: stdout, encoding: .utf8)) ?? ""
    }
}
