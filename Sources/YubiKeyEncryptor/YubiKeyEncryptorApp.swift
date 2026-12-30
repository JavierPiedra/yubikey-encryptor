import SwiftUI
import AppKit
import UniformTypeIdentifiers
import EncryptionCore

@main
struct YubiKeyEncryptorApp: App {
    @NSApplicationDelegateAdaptor(AppDelegate.self) private var delegate
    @StateObject private var model = FileSelection()

    var body: some Scene {
        Window("YubiKey Encryptor", id: "encryptor") {
            ContentView(model: model)
                .frame(minWidth: 580, minHeight: 615)
                .onChange(of: model.busy) { _, value in delegate.busy = value }
        }
        .defaultSize(width: 650, height: 700)
        .windowResizability(.contentMinSize)
        .commands { CommandGroup(replacing: .newItem) { } }
    }
}

final class AppDelegate: NSObject, NSApplicationDelegate {
    var busy = false
    func applicationDidFinishLaunching(_ notification: Notification) {
        // Refresh the running Dock tile even if Launch Services cached an old icon.
        if let icon = Bundle.main.url(forResource: "AppIcon", withExtension: "png"),
           let image = NSImage(contentsOf: icon) {
            NSApp.applicationIconImage = image
        }
    }
    func applicationShouldTerminateAfterLastWindowClosed(_ sender: NSApplication) -> Bool { !busy }
    func applicationShouldTerminate(_ sender: NSApplication) -> NSApplication.TerminateReply {
        // Prevent an ordinary Quit from abandoning plaintext scratch files mid-job.
        if busy {
            let alert = NSAlert()
            alert.messageText = "Operation in progress"
            alert.informativeText = "Wait for the operation and temporary-file cleanup to finish."
            alert.runModal()
            return .terminateCancel
        }
        return .terminateNow
    }
}

enum KeyMode: String, CaseIterable, Identifiable {
    case yubikey = "YubiKey"
    case existing = "Existing key"
    case generate = "Generate key"
    var id: String { rawValue }
}

struct SelectedFile: Identifiable, Hashable {
    let url: URL
    var id: URL { url }
}

@MainActor
final class FileSelection: ObservableObject {
    @Published var items: [SelectedFile] = []
    @Published var busy = false
    @Published var dropTargeted = false
    @Published var status = "Add files or folders to get started."
    @Published var error: String?
    @Published var recipient = ""
    @Published var showingGenerator = false
    @Published var mode = KeyMode(rawValue: UserDefaults.standard.string(forKey: "KeyMode") ?? "")
    @Published var localKeys: [LocalEncryptionKey] = []
    @Published var selectedLocal = UserDefaults.standard.string(forKey: "SelectedLocalKey") ?? ""

    var ready: Bool {
        if mode == .yubikey { return !recipient.isEmpty }
        if mode == .existing { return localKeys.contains(where: { $0.fingerprint == selectedLocal }) }
        return false
    }

    func modeChanged() {
        guard !busy else { return }
        if let mode { UserDefaults.standard.set(mode.rawValue, forKey: "KeyMode") }
        else { UserDefaults.standard.removeObject(forKey: "KeyMode") }
        recipient = ""
        if mode == .existing { refreshLocalKeys() }
        else if mode == .yubikey { detectCard() }
        else if mode == .generate { status = "Create a new local key to get started." }
        else { status = "Choose how to encrypt your files." }
    }

    func selectLocalKey() {
        if localKeys.contains(where: { $0.fingerprint == selectedLocal }) {
            UserDefaults.standard.set(selectedLocal, forKey: "SelectedLocalKey")
            recipient = selectedLocal
            status = "Local encryption key selected."
        } else {
            UserDefaults.standard.removeObject(forKey: "SelectedLocalKey")
            recipient = ""
        }
    }

    func refreshLocalKeys() {
        guard !busy, let gpg = EncryptionEngine.findGPG() else { return }
        busy = true
        status = "Looking for local OpenPGP keys…"
        Task {
            do {
                localKeys = try await Task.detached(priority: .userInitiated) { try EncryptionEngine(gpg: gpg).localEncryptionKeys() }.value
                if !localKeys.contains(where: { $0.fingerprint == selectedLocal }) { selectedLocal = "" }
                status = localKeys.isEmpty ? "No usable local keys found. You can generate a key or use a YubiKey." : "Choose your local key."
                if !selectedLocal.isEmpty { selectLocalKey() }
            } catch { self.error = FriendlyError.message(for: error); status = "Could not load local keys." }
            busy = false
        }
    }

    func generateKey(name: String, email: String, passphrase: String) {
        guard !busy, mode == .generate, let gpg = EncryptionEngine.findGPG() else { return }
        let trimmedName = name.trimmingCharacters(in: .whitespacesAndNewlines)
        let trimmedEmail = email.trimmingCharacters(in: .whitespacesAndNewlines)
        let uid = trimmedEmail.isEmpty ? trimmedName : "\(trimmedName) <\(trimmedEmail)>"
        busy = true
        status = "Generating a password-protected OpenPGP key…"
        Task {
            do {
                let key = try await Task.detached(priority: .userInitiated) { try EncryptionEngine(gpg: gpg).generateLocalKey(userID: uid, passphrase: passphrase) }.value
                if !localKeys.contains(where: { $0.fingerprint == key.fingerprint }) { localKeys.append(key) }
                selectedLocal = key.fingerprint
                UserDefaults.standard.set(key.fingerprint, forKey: "SelectedLocalKey")
                busy = false
                mode = .existing
                status = "Key generated. Export a backup and keep it somewhere safe."
            } catch { self.error = FriendlyError.message(for: error); status = "Could not generate the key."; busy = false }
        }
    }

    func backupSelectedKey() {
        guard !busy, mode == .existing, ready, let gpg = EncryptionEngine.findGPG() else { return }
        let key = selectedLocal
        let panel = NSSavePanel()
        panel.nameFieldStringValue = "OpenPGP-backup-\(key.suffix(12)).asc"
        panel.prompt = "Save backup"
        panel.message = "This file contains your encrypted private key. Store it offline and do not share it with anyone."
        guard panel.runModal() == .OK, let destination = panel.url else { return }
        busy = true
        status = "Exporting encrypted key backup…"
        Task {
            do {
                try await Task.detached(priority: .userInitiated) { try EncryptionEngine(gpg: gpg).exportLocalBackup(key, destination: destination) }.value
                status = "Encrypted private-key backup saved. Keep it and your passphrase safe."
            } catch { self.error = FriendlyError.message(for: error); status = "No backup was saved." }
            busy = false
        }
    }

    func add(_ urls: [URL]) {
        guard !busy else { return }
        var values = Set(items.map(\.url))
        for url in urls where url.isFileURL {
            let standardized = url.standardizedFileURL
            if values.insert(standardized).inserted { items.append(SelectedFile(url: standardized)) }
        }
        status = items.isEmpty ? "Add files or folders to get started." : "\(items.count) item(s) selected."
    }

    func remove(_ item: SelectedFile) {
        guard !busy else { return }
        items.removeAll { $0 == item }
        status = items.isEmpty ? "Add files or folders to get started." : "\(items.count) item(s) selected."
    }

    func chooseFiles() {
        let panel = NSOpenPanel()
        panel.canChooseFiles = true
        panel.canChooseDirectories = true
        panel.allowsMultipleSelection = true
        panel.resolvesAliases = false
        panel.prompt = "Add"
        if panel.runModal() == .OK { add(panel.urls) }
    }

    func detectCard() {
        guard !busy else { return }
        guard let gpg = EncryptionEngine.findGPG() else { error = "GnuPG is unavailable. Install or repair the application before continuing."; return }
        busy = true
        status = "Detecting OpenPGP key…"
        Task {
            do {
                let fingerprint = try await Task.detached(priority: .userInitiated) {
                    try EncryptionEngine(gpg: gpg).detectCard()
                }.value
                recipient = fingerprint
                status = "YubiKey encryption key detected and verified."
            } catch {
                recipient = ""
                if error is CardUnavailableError {
                    status = FriendlyError.message(for: error)
                } else {
                    self.error = FriendlyError.message(for: error)
                    status = "Could not detect the YubiKey."
                }
            }
            busy = false
        }
    }

    func decrypt() {
        guard !busy, ready, let chosenMode = mode else { return }
        let chosenLocal = selectedLocal
        let chosenCard = recipient
        guard let gpg = EncryptionEngine.findGPG() else { error = "GnuPG is unavailable. Install or repair the application before continuing."; return }
        let open = NSOpenPanel()
        open.canChooseFiles = true
        open.canChooseDirectories = false
        open.allowsMultipleSelection = false
        open.allowedContentTypes = [UTType(filenameExtension: "gpg") ?? .data]
        open.prompt = "Decrypt"
        open.message = "Choose the .tar.gpg file you want to recover."
        guard open.runModal() == .OK, let source = open.url else { status = "Canceled. No file was decrypted."; return }
        guard source.lastPathComponent.lowercased().hasSuffix(".tar.gpg") else { error = "Choose a .tar.gpg file."; return }
        let save = NSSavePanel()
        save.nameFieldStringValue = source.deletingPathExtension().lastPathComponent
        save.directoryURL = source.deletingLastPathComponent()
        save.prompt = "Save TAR"
        save.canCreateDirectories = true
        save.message = "The recovered TAR file will be unencrypted. The original .tar.gpg file will be kept."
        guard save.runModal() == .OK, let destination = save.url else { status = "Canceled. No file was decrypted."; return }
        let notice = NSAlert()
        notice.messageText = chosenMode == .yubikey ? "Authorize decryption with your YubiKey" : "Unlock your local key"
        notice.informativeText = chosenMode == .yubikey ? "Enter your OpenPGP PIN in Pinentry when prompted. Touch the YubiKey when it flashes, even if there is no separate prompt." : "Enter your OpenPGP passphrase in Pinentry if prompted."
        notice.addButton(withTitle: "Continue")
        notice.addButton(withTitle: "Cancel")
        guard notice.runModal() == .alertFirstButtonReturn else { status = "Canceled. No file was decrypted."; return }
        busy = true
        status = Phase.decrypting.rawValue
        let report: @Sendable (Phase) -> Void = { [weak self] phase in
            Task { @MainActor in if self?.busy == true { self?.status = phase.rawValue } }
        }
        Task {
            do {
                try await Task.detached(priority: .userInitiated) {
                    let engine = EncryptionEngine(gpg: gpg)
                    if chosenMode == .yubikey {
                        try engine.decryptWithCard(source: source, selectedRecipient: chosenCard, destination: destination, progress: report)
                    } else {
                        try engine.verifyLocalSecret(chosenLocal)
                        try engine.decrypt(source: source, destination: destination, expectedRecipient: chosenLocal, progress: report)
                    }
                }.value
                status = "Decrypted: \(destination.lastPathComponent). Open it to recover the files."
            } catch {
                if chosenMode == .yubikey, error is CardSelectionChangedError || error is CardUnavailableError {
                    recipient = ""
                }
                self.error = FriendlyError.message(for: error)
                status = "Decryption canceled or failed. The encrypted original is unchanged."
            }
            busy = false
        }
    }

    func encrypt() {
        guard !busy, ready, !items.isEmpty, let chosenMode = mode else { return }
        let chosenLocal = selectedLocal
        let chosenCard = recipient
        guard let gpg = EncryptionEngine.findGPG() else { error = "GnuPG is unavailable. Install or repair the application before continuing."; return }
        let panel = NSSavePanel()
        let formatter = DateFormatter()
        formatter.dateFormat = "yyyy-MM-dd_HHmmss"
        panel.nameFieldStringValue = "Encrypted_\(formatter.string(from: Date())).tar.gpg"
        panel.directoryURL = FileManager.default.urls(for: .desktopDirectory, in: .userDomainMask).first
        panel.canCreateDirectories = true
        panel.prompt = "Save encrypted file"
        panel.message = "Choose where to save the encrypted file. Originals will not be modified."
        guard panel.runModal() == .OK, let destination = panel.url else {
            status = "Canceled. No files were copied."
            return
        }
        let urls = items.map(\.url)
        busy = true
        status = Phase.checking.rawValue
        let report: @Sendable (Phase) -> Void = { [weak self] phase in
            Task { @MainActor in
                if self?.busy == true { self?.status = phase.rawValue }
            }
        }
        Task {
            do {
                try await Task.detached(priority: .userInitiated) {
                    let engine = EncryptionEngine(gpg: gpg)
                    if chosenMode == .yubikey {
                        try engine.encryptWithCard(sources: urls, selectedRecipient: chosenCard, destination: destination, progress: report)
                    } else {
                        try engine.verifyLocalSecret(chosenLocal)
                        try engine.encrypt(sources: urls, recipient: chosenLocal, destination: destination, progress: report)
                    }
                }.value
                status = "Encrypted: \(destination.lastPathComponent)"
            } catch {
                if chosenMode == .yubikey, error is CardSelectionChangedError || error is CardUnavailableError {
                    recipient = ""
                }
                self.error = FriendlyError.message(for: error)
                status = "Encryption canceled or failed. Originals are unchanged."
            }
            busy = false
        }
    }
}

struct ContentView: View {
    @ObservedObject var model: FileSelection

    private var keyPanel: some View {
            VStack(alignment: .leading, spacing: 8) {
                Text("Encryption key").font(.headline)
                Picker("Key source", selection: $model.mode) {
                    ForEach(KeyMode.allCases) { mode in Text(mode.rawValue).tag(Optional(mode)) }
                }
                .pickerStyle(.segmented).labelsHidden().disabled(model.busy)
                if model.mode == .yubikey {
                    HStack {
                        Text(model.recipient.isEmpty ? "Connect your YubiKey" : model.recipient)
                            .font(.system(.caption, design: .monospaced)).textSelection(.enabled)
                            .frame(maxWidth: .infinity, alignment: .leading)
                        Button("Detect YubiKey", action: model.detectCard).disabled(model.busy)
                    }
                    Text("Verify the displayed fingerprint before continuing. If the card changes, detect it again. Decryption requires your PIN and touch according to the card policy.")
                        .font(.caption).foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true)
                } else if model.mode == .existing {
                    HStack {
                        Picker("Local key", selection: $model.selectedLocal) {
                            Text("Choose a local key…").tag("")
                            ForEach(model.localKeys) { key in Text(key.label).tag(key.fingerprint) }
                        }.labelsHidden().disabled(model.busy)
                        Button("Refresh", action: model.refreshLocalKeys).disabled(model.busy)
                        Button("Export backup…", action: model.backupSelectedKey).disabled(model.busy || !model.ready)
                    }
                    Text("Use a private encryption key already stored in this computer's OpenPGP keyring. Card-only keys cannot be selected here.")
                        .font(.caption).foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true)
                } else if model.mode == .generate {
                    HStack {
                        Text("Create a new password-protected OpenPGP key on this Mac.")
                            .font(.caption).foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true)
                        Spacer()
                        Button("Generate key…") { model.showingGenerator = true }.disabled(model.busy)
                    }
                } else {
                    Text("Choose a YubiKey, an existing local key, or generate a new one.")
                        .font(.caption).foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true)
                }
            }
    }

    var body: some View {
        VStack(alignment: .leading, spacing: 18) {
            HStack(spacing: 11) {
                Image(systemName: "lock.shield")
                    .font(.system(size: 28, weight: .medium)).foregroundStyle(.tint)
                VStack(alignment: .leading, spacing: 3) {
                    Text("YubiKey Encryptor").font(.title2.bold())
                    Text("Local files · OpenPGP · AES-256")
                        .font(.subheadline).foregroundStyle(.secondary)
                }
                Spacer()
            }
            VStack(spacing: 10) {
                Image(systemName: "arrow.down.doc")
                    .font(.system(size: 30, weight: .light)).foregroundStyle(.secondary)
                Text("Drop files or folders here").font(.headline)
                Text("Only references are added. Originals are not copied yet.").font(.caption).foregroundStyle(.secondary)
                Button("Add files…", action: model.chooseFiles)
                    .disabled(model.busy)
            }
            .frame(maxWidth: .infinity, minHeight: 135)
            .background(model.dropTargeted ? Color.accentColor.opacity(0.12) : Color.secondary.opacity(0.055), in: RoundedRectangle(cornerRadius: 13))
            .overlay(RoundedRectangle(cornerRadius: 13).strokeBorder(model.dropTargeted ? Color.accentColor : Color.secondary.opacity(0.35), style: StrokeStyle(lineWidth: 1.5, dash: [5, 5])))
            .onDrop(of: [UTType.fileURL], isTargeted: $model.dropTargeted) { providers in
                guard !model.busy else { return false }
                for provider in providers {
                    _ = provider.loadObject(ofClass: URL.self) { url, _ in
                        if let url { Task { @MainActor in model.add([url]) } }
                    }
                }
                return !providers.isEmpty
            }
            HStack {
                Text("Selected").font(.headline)
                Spacer()
                Text("\(model.items.count)").foregroundStyle(.secondary).monospacedDigit()
            }
            ScrollView {
                if model.items.isEmpty {
                    Text("No files selected yet.").foregroundStyle(.secondary)
                        .frame(maxWidth: .infinity, minHeight: 90)
                } else {
                    LazyVStack(spacing: 0) {
                        ForEach(model.items) { item in
                            HStack(spacing: 10) {
                                Image(systemName: item.url.hasDirectoryPath ? "folder" : "doc")
                                    .foregroundStyle(.secondary)
                                VStack(alignment: .leading, spacing: 3) {
                                    Text(item.url.lastPathComponent).font(.body.weight(.medium))
                                    Text(item.url.path).font(.caption).foregroundStyle(.secondary)
                                        .lineLimit(2).textSelection(.enabled)
                                }
                                Spacer(minLength: 5)
                                Button { model.remove(item) } label: { Image(systemName: "xmark.circle.fill").foregroundStyle(.secondary) }
                                    .buttonStyle(.plain).disabled(model.busy)
                                    .accessibilityLabel("Remove \(item.url.lastPathComponent)")
                            }.padding(10)
                            Divider()
                        }
                    }
                }
            }
            .frame(minHeight: 105)
            .background(Color(nsColor: .controlBackgroundColor), in: RoundedRectangle(cornerRadius: 8))
            keyPanel
            Button(action: model.encrypt) {
                HStack { Image(systemName: "lock.fill"); Text("Encrypt files").fontWeight(.semibold) }
                    .frame(maxWidth: .infinity).padding(.vertical, 8)
            }
            .buttonStyle(.borderedProminent).controlSize(.large)
            .disabled(model.items.isEmpty || model.busy || !model.ready)
            Button(action: model.decrypt) {
                HStack { Image(systemName: "lock.open.fill"); Text("Decrypt file…").fontWeight(.medium) }
                    .frame(maxWidth: .infinity).padding(.vertical, 5)
            }
            .buttonStyle(.bordered).controlSize(.large).disabled(model.busy || !model.ready)
            HStack(spacing: 8) {
                if model.busy { ProgressView().controlSize(.small) }
                Text(model.status).font(.callout).foregroundStyle(.secondary).textSelection(.enabled)
                Spacer()
            }.frame(minHeight: 23)
        }
        .padding(24)
        .onAppear { model.modeChanged() }
        .onChange(of: model.mode) { _, _ in model.modeChanged() }
        .onChange(of: model.selectedLocal) { _, _ in model.selectLocalKey() }
        .sheet(isPresented: $model.showingGenerator) {
            KeyGenerationView { name, email, passphrase in
                model.showingGenerator = false
                model.generateKey(name: name, email: email, passphrase: passphrase)
            } cancel: { model.showingGenerator = false }
        }
        .alert("Could not complete", isPresented: Binding(get: { model.error != nil }, set: { if !$0 { model.error = nil } })) {
            Button("OK", role: .cancel) { model.error = nil }
        } message: { Text(model.error ?? "Unknown error") }
    }
}


@MainActor final class KeyGenerationForm: ObservableObject {
    @Published var name = ""
    @Published var email = ""
    @Published var passphrase = ""
    @Published var confirmation = ""
}

struct KeyGenerationView: View {
    @StateObject private var form = KeyGenerationForm()
    let create: (String, String, String) -> Void
    let cancel: () -> Void

    var body: some View {
        VStack(alignment: .leading, spacing: 14) {
            Text("Generate an OpenPGP key").font(.title2.bold())
            Text("The private key stays on this Mac, protected by the passphrase you choose. Save your passphrase and export a backup after generation.")
                .font(.callout).foregroundStyle(.secondary)
            TextField("Name", text: $form.name).textFieldStyle(.roundedBorder)
            TextField("Email (optional)", text: $form.email).textFieldStyle(.roundedBorder)
            SecureField("Passphrase (at least 12 characters)", text: $form.passphrase).textFieldStyle(.roundedBorder)
            SecureField("Repeat passphrase", text: $form.confirmation).textFieldStyle(.roundedBorder)
            if !form.confirmation.isEmpty && form.passphrase != form.confirmation { Text("Passphrases do not match.").foregroundStyle(.red).font(.caption) }
            HStack {
                Spacer()
                Button("Cancel") { form.passphrase = ""; form.confirmation = ""; cancel() }.keyboardShortcut(.cancelAction)
                Button("Generate") {
                    let secret = form.passphrase; form.passphrase = ""; form.confirmation = ""
                    create(form.name, form.email, secret)
                }.buttonStyle(.borderedProminent).keyboardShortcut(.defaultAction)
                    .disabled(form.name.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty || form.passphrase.count < 12 || form.passphrase.utf8.count > 1024 || form.passphrase != form.confirmation || form.passphrase.contains("\n") || form.passphrase.contains("\r"))
            }
        }.padding(24).frame(width: 460)
        .onDisappear { form.passphrase = ""; form.confirmation = "" }
    }
}
