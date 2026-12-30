SWIFTC ?= swiftc
BUILD ?= .build/macos14
TARGET ?= $(shell uname -m)-apple-macosx14.0
APP := dist/.build.noindex/YubiKey Encryptor.app
CORE := Sources/EncryptionCore/EncryptionCore.swift
UI := Sources/YubiKeyEncryptor/YubiKeyEncryptorApp.swift
.PHONY: build test app portable-app
build: $(BUILD)/YubiKeyEncryptor
$(BUILD)/libEncryptionCore.a: $(CORE)
	mkdir -p '$(BUILD)'
	$(SWIFTC) -target $(TARGET) -swift-version 5 -emit-module -emit-library -static -module-name EncryptionCore $(CORE) -emit-module-path '$(BUILD)/EncryptionCore.swiftmodule' -o '$@'
$(BUILD)/YubiKeyEncryptor: $(BUILD)/libEncryptionCore.a $(UI)
	$(SWIFTC) -target $(TARGET) -swift-version 5 -parse-as-library -I '$(BUILD)' -L '$(BUILD)' -lEncryptionCore $(UI) -o '$@'
$(BUILD)/EncryptionCoreTests: $(BUILD)/libEncryptionCore.a Tests/EncryptionCoreTests/main.swift
	$(SWIFTC) -target $(TARGET) -swift-version 5 -I '$(BUILD)' -L '$(BUILD)' -lEncryptionCore Tests/EncryptionCoreTests/main.swift -o '$@'
$(BUILD)/SecurityRegressionTests: $(BUILD)/libEncryptionCore.a Tests/SecurityRegressionTests/main.swift
	$(SWIFTC) -target $(TARGET) -swift-version 5 -I '$(BUILD)' -L '$(BUILD)' -lEncryptionCore Tests/SecurityRegressionTests/main.swift -o '$@'
test: $(BUILD)/EncryptionCoreTests $(BUILD)/SecurityRegressionTests
	'$(BUILD)/EncryptionCoreTests'
	'$(BUILD)/SecurityRegressionTests' Tests/SecurityRegressionTests/mock-gpg.py
app: build
	mkdir -p '$(APP)/Contents/MacOS' '$(APP)/Contents/Resources'
	cp '$(BUILD)/YubiKeyEncryptor' '$(APP)/Contents/MacOS/'
	cp Info.plist '$(APP)/Contents/Info.plist'
	cp Resources/AppIcon.icns Resources/AppIcon.png '$(APP)/Contents/Resources/'
	xattr -d com.apple.FinderInfo '$(APP)' 2>/dev/null || true
	codesign --force --sign - '$(APP)'

# A tested, relocatable runtime and its corresponding-source archive are required.
RUNTIME_DIR ?=
PORTABLE_APP ?=
portable-app: app
	test -n '$(PORTABLE_APP)'
	test -n '$(RUNTIME_DIR)'
	test -x '$(RUNTIME_DIR)/bin/gpg'
	'$(RUNTIME_DIR)/bin/gpg' --version | head -n 1 | grep -Fx 'gpg (GnuPG) 2.5.25'
	test ! -e '$(PORTABLE_APP)'
	/usr/bin/ditto --noextattr --norsrc '$(APP)' '$(PORTABLE_APP)'
	/usr/bin/ditto --noextattr --norsrc '$(RUNTIME_DIR)' '$(PORTABLE_APP)/Contents/Resources/GnuPG'
	/usr/libexec/PlistBuddy -c 'Set :LSMinimumSystemVersion 27.0' '$(PORTABLE_APP)/Contents/Info.plist'
	/usr/libexec/PlistBuddy -c 'Set :CFBundleShortVersionString 0.4.2' '$(PORTABLE_APP)/Contents/Info.plist'
	/usr/libexec/PlistBuddy -c 'Set :CFBundleVersion 8' '$(PORTABLE_APP)/Contents/Info.plist'
	xattr -dr com.apple.FinderInfo '$(PORTABLE_APP)' 2>/dev/null || true
	xattr -dr com.apple.ResourceFork '$(PORTABLE_APP)' 2>/dev/null || true
	codesign --force --sign - '$(PORTABLE_APP)'
	codesign --verify --deep --strict '$(PORTABLE_APP)'
