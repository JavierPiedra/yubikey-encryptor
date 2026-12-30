# YubiKey Encryptor

A minimal local macOS app that packages selected files or folders into a TAR and encrypts them with OpenPGP and AES-256. It does not upload files or rely on an online service.

## YubiKey compatibility

A YubiKey is optional: the two software-key modes work without hardware. For hardware mode, the device must expose a working OpenPGP smart-card applet over USB (CCID) and already contain an OpenPGP encryption/decryption key. FIDO2/WebAuthn or PIV support alone is not sufficient.

- **Recommended and tested:** [YubiKey 5C NFC](https://www.yubico.com/product/yubikey-5-series/yubikey-5c-nfc/) via USB-C. This is the model used for the physical-card tests described below.
- **Other OpenPGP-capable models:** YubiKey 5 Series (such as 5 NFC, 5C, 5 Nano, 5C Nano and 5Ci), YubiKey 5 FIPS Series, and older YubiKey 4 and NEO models provide OpenPGP support, but have not been individually tested with this app. Firmware, supported key algorithms and certificate storage vary; older cards may require the matching public certificate to be imported into GnuPG separately.
- **Not suitable:** FIDO-only devices, including the standard Security Key series and YubiKey Bio FIDO Edition, cannot provide the required OpenPGP functionality.

Check the actual device with `gpg --card-status` and refer to [Yubico's OpenPGP documentation](https://developers.yubico.com/PGP/) before purchasing or provisioning a card. A new, unconfigured YubiKey is not ready for encryption until its OpenPGP key has been provisioned. The app does not generate or overwrite keys on the hardware.

## Choose your encryption key

All three choices are always visible. The app remembers the selected mode and, for software keys, the chosen fingerprint. Change it any time.

- **YubiKey:** connect an OpenPGP-provisioned card. The app binds each operation to the displayed, previously detected encryption fingerprint. If a fresh card check finds a different fingerprint, it stops before copying or decrypting; detect the new card explicitly before retrying. If its public certificate is not cached in the local GnuPG keyring, the app reads it from `OPENPGP.3`, checks that it is public-only and matches the active encryption fingerprint, and imports it locally. Decryption requires a card-backed key reference and verifies the exact decryption fingerprint. The physical PIN and touch policies are respected; the app never handles your card PIN.
- **Existing key:** pick one of the valid OpenPGP encryption keys with local private material in the selected GnuPG keyring. A card-only reference or a public-only key is not a software-key choice. The app checks the selected fingerprint again for each operation and does not silently switch to another key.
- **Generate key:** create a new password-protected OpenPGP identity in the local GnuPG keyring. Choose a passphrase of at least 12 characters, which is passed to GnuPG through a pipe rather than command-line arguments or files. No passphrase is stored by the app. Export an encrypted private-key backup to a safe offline location; losing the private key or its passphrase can make your encrypted files unrecoverable. The backup function refuses unprotected private material and does not overwrite files.

## Encrypt or decrypt

1. Drag files or folders from Finder, or use **Add files…**. References are accumulated; remove any item with ×. Files are not copied until encryption starts.
2. Choose your key source, select a key or connect a configured YubiKey, click **Encrypt files**, and save a new `.tar.gpg` outside selected directories. The app creates a private temporary copy and TAR, encrypts with AES-256 and removes the plaintext scratch files. Duplicate top-level names are renamed; internal folder hierarchy is preserved. Symlinks and special files are refused.
3. To recover items, choose the matching key source and key, click **Decrypt file…**, select the `.tar.gpg` and save a new `.tar`. With a local key, enter your OpenPGP passphrase in Pinentry if prompted. With a YubiKey, enter the OpenPGP User PIN, not the FIDO2 PIN, and touch the metal sensor when it flashes if the card requires it. Stop if the PIN is rejected. Only authenticated successful decryption using the exact selected recipient is saved. Open the restored TAR in Finder to extract it; the app deliberately does not extract arbitrary archives automatically.

Originals remain untouched. Temporary plaintext is normally removed on success and recoverable errors. Ordinary deletion does **not** guarantee physical erasure on SSD/APFS. A force quit, crash or power loss may leave a private scratch directory named `yubikey-encrypt-*` or `yubikey-decrypt-*` in the macOS temporary directory. Keep FileVault enabled for sensitive files. Do not modify selected folders while processing. Final output publication uses an atomic no-replace rename; if another writer creates the destination, the operation fails without overwriting it.

## One-time portable YubiKey certificate provisioning

For an OpenPGP YubiKey that has no certificate in `OPENPGP.3`, its matching **public** keyblock can be provisioned with a recent GnuPG:

```
gpg-card --no-history 'writecert --openpgp OPENPGP.3 PRIMARY_FINGERPRINT'
```

Inspect the slot first and never replace an existing certificate without authorization. Use the Admin PIN only in Pinentry. This stores public data only. Once provisioned, the card can be used with a fresh keyring offline. No private-key import or network key fetch is performed. The Security Key series (FIDO-only) does not provide an OpenPGP applet.

## Build & test

The development app supports macOS 14+ with separately installed GnuPG and Pinentry. The separate bundled-runtime build targets the specific architecture and minimum OS of its actual dependencies; see `tools/runtime-README.md` and its manifest. No claim of Intel or older-system compatibility is made without testing.

```sh
make app
make test
```

The tests create isolated disposable GnuPG homes and synthetic protected and unprotected keys. They exercise encryption/decryption, key selection and generation, public certificate import, key backups, recipient validation, duplicate names, directory preservation, failure cleanup, and user-friendly error handling. No real user files or keys are involved.

For a tested GnuPG 2.5.25 runtime, build the portable bundle in a fresh, non-synced staging directory to avoid filesystem metadata causing macOS code-signature verification failures:

```bash
stage=$(mktemp -d /tmp/yke-portable.XXXXXXXX)
make portable-app RUNTIME_DIR=/path/to/verified/GnuPG PORTABLE_APP="$stage/YubiKey Encryptor.app"
```

A shareable bundle must include the matching third-party notices and corresponding source package for its included GPL/LGPL components. Developer ID signing and Apple notarization are separate from the development build. Do not distribute an obsolete or unverified bundled cryptography runtime.

## Status and licensing

Experimental software. The prior snapshot was independently reviewed and two release blockers were identified; this candidate implements corrections but requires independent re-review. The local key and card handling, encryption, authenticated decryption, backup, and failure-cleanup paths are covered by 77 isolated integration assertions and 103 synthetic security regression assertions. A real card was used to verify offline certificate retrieval and encryption. A clean separate Mac and a physical decryption test with the bundled GnuPG 2.5.25 runtime are still release gates. Do not rely on a new version for irreplaceable data until you have verified restoration and retained an independent backup.

The application source is MIT-licensed; see `LICENSE`. GnuPG, Pinentry, and their bundled dependencies are separate components subject to their own licenses, including GPL/LGPL terms. Keep the exact corresponding source and notices with any redistributed portable binary. This project is not affiliated with Yubico or GnuPG.
