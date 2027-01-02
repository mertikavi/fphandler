// SPDX-License-Identifier: LGPL-2.1-or-later
// FphandlerUI: Menu bar status, native fingerprint enrollment/management,
// and automatic SecurityAgent / Lock Screen unlock helper.

import AppKit
import ApplicationServices
import Carbon.HIToolbox
import Darwin
import Foundation
import LocalAuthentication
import QuartzCore
import Security
import notify

// MARK: - Daemon IPC Client (matches src/ipc/fp_ipc.h, magic "FPH2")

private let kSocketPath = "/var/run/fphandler.sock"
private let kIpcMagic: UInt32 = 0x46504832 // "FPH2"
private let kVerifyFlagLed: UInt32 = 0x80000000
private let kVerifyFlagHud: UInt32 = 0x40000000
private let kVerifyTimeoutMask: UInt32 = 0x00FFFFFF
private let kHudNotifyName = "com.fphandler.hud"

private let kHudCtxGeneric: UInt32   = 0
private let kHudCtxSudo: UInt32      = 1
private let kHudCtxAdmin: UInt32     = 2
private let kHudCtxQuickFill: UInt32 = 3
private let kHudCtxTest: UInt32      = 4
private let kHudCtxLock: UInt32      = 5

private func hudCtxBits(_ ctx: UInt32) -> UInt32 {
    return (ctx & 0x0F) << 24
}

private enum FpOp: UInt32 {
    case ping       = 1
    case verify     = 2
    case status     = 3
    case list       = 4
    case delete     = 5
    case enroll     = 6
    case hidType    = 7
    case hidBlink   = 8
    case prewarm    = 9
    case release    = 10
    case checkToken = 11
}

private enum FpStatus: UInt32 {
    case ok          = 0
    case noMatch     = 1
    case timeout     = 2
    case notEnrolled = 3
    case lockedOut   = 4
    case denied      = 5
    case error       = 6
    case enrollTouch = 10
    case enrollLift  = 11
    case enrollRetry = 12
    case enrollShift = 13
}

private struct FpReply {
    let status: FpStatus
    let detail: String
}

private final class CancellableIpcCall {
    private let lock = NSLock()
    private var fd: Int32 = -1
    private var cancelled = false

    func cancel() {
        lock.lock()
        cancelled = true
        let cur = fd
        fd = -1
        lock.unlock()
        if cur >= 0 {
            Darwin.shutdown(cur, SHUT_RDWR)
            Darwin.close(cur)
        }
    }

    private func connectAndSendRaw(op: FpOp, user: String, rawArg: [UInt8], timeoutMs: UInt32, recvTimeoutSec: Int) -> Int32 {
        let sock = Darwin.socket(AF_UNIX, SOCK_STREAM, 0)
        guard sock >= 0 else { return -1 }

        lock.lock()
        if cancelled {
            lock.unlock()
            Darwin.close(sock)
            return -1
        }
        fd = sock
        lock.unlock()

        var tv = timeval(tv_sec: recvTimeoutSec, tv_usec: 0)
        setsockopt(sock, SOL_SOCKET, SO_RCVTIMEO, &tv, socklen_t(MemoryLayout<timeval>.size))
        setsockopt(sock, SOL_SOCKET, SO_SNDTIMEO, &tv, socklen_t(MemoryLayout<timeval>.size))

        var addr = sockaddr_un()
        addr.sun_family = sa_family_t(AF_UNIX)
        let pathBytes = Array(kSocketPath.utf8)
        let maxPath = MemoryLayout.size(ofValue: addr.sun_path) - 1
        guard pathBytes.count <= maxPath else {
            closeSocket(sock)
            return -1
        }
        withUnsafeMutableBytes(of: &addr.sun_path) { raw in
            raw.initializeMemory(as: UInt8.self, repeating: 0)
            for (i, b) in pathBytes.enumerated() {
                raw[i] = b
            }
        }

        let connRes = withUnsafePointer(to: &addr) { ptr in
            ptr.withMemoryRebound(to: sockaddr.self, capacity: 1) { sa in
                Darwin.connect(sock, sa, socklen_t(MemoryLayout<sockaddr_un>.size))
            }
        }
        guard connRes == 0 else {
            closeSocket(sock)
            return -1
        }

        // Build 204-byte fp_request_t (magic:4, op:4, timeout_ms:4, user:64, arg:128)
        var req = Data(capacity: 204)
        var m = kIpcMagic.littleEndian
        var o = op.rawValue.littleEndian
        var t = timeoutMs.littleEndian
        req.append(Data(bytes: &m, count: 4))
        req.append(Data(bytes: &o, count: 4))
        req.append(Data(bytes: &t, count: 4))

        var userBuf = [UInt8](repeating: 0, count: 64)
        for (i, b) in user.utf8.prefix(63).enumerated() { userBuf[i] = b }
        req.append(contentsOf: userBuf)

        var argBuf = [UInt8](repeating: 0, count: 128)
        for (i, b) in rawArg.prefix(128).enumerated() { argBuf[i] = b }
        req.append(contentsOf: argBuf)

        guard writeAll(sock, req) else {
            closeSocket(sock)
            return -1
        }
        return sock
    }

    private func connectAndSend(op: FpOp, user: String, arg: String, timeoutMs: UInt32, recvTimeoutSec: Int) -> Int32 {
        return connectAndSendRaw(op: op, user: user, rawArg: Array(arg.utf8.prefix(127)),
                                 timeoutMs: timeoutMs, recvTimeoutSec: recvTimeoutSec)
    }

    func hidType(user: String, pairs: [UInt8], wakeShift: Bool) -> FpReply {
        let totalKeys = min(256, pairs.count / 2)
        guard totalKeys > 0 else { return FpReply(status: .error, detail: "") }
        var offsetKeys = 0
        var lastReply = FpReply(status: .error, detail: "")
        while offsetKeys < totalKeys {
            let chunkKeys = min(64, totalKeys - offsetKeys)
            let isFirst = (offsetKeys == 0)
            let hasMore = (offsetKeys + chunkKeys < totalKeys)
            let byteStart = offsetKeys * 2
            let byteEnd = byteStart + chunkKeys * 2
            let slice = Array(pairs[byteStart..<byteEnd])
            var flags = UInt32(chunkKeys)
            if isFirst && wakeShift { flags |= 0x100 }
            if hasMore { flags |= 0x200 }
            let sock = connectAndSendRaw(op: .hidType, user: user, rawArg: slice, timeoutMs: flags, recvTimeoutSec: 8)
            guard sock >= 0 else { return FpReply(status: .error, detail: "") }
            let r = readReply(sock) ?? FpReply(status: .error, detail: "")
            closeSocket(sock)
            lastReply = r
            if r.status != .ok { return r }
            offsetKeys += chunkKeys
        }
        return lastReply
    }

    private func closeSocket(_ sock: Int32) {
        lock.lock()
        let shouldClose = (fd == sock)
        if shouldClose { fd = -1 }
        lock.unlock()
        if shouldClose { Darwin.close(sock) }
    }

    private func readReply(_ sock: Int32) -> FpReply? {
        guard let resp = readExact(sock, count: 72), resp.count == 72 else { return nil }
        let rMagic = resp.withUnsafeBytes { $0.load(fromByteOffset: 0, as: UInt32.self).littleEndian }
        let rStatusRaw = resp.withUnsafeBytes { $0.load(fromByteOffset: 4, as: UInt32.self).littleEndian }
        guard rMagic == kIpcMagic else { return nil }

        let detailSlice = resp.subdata(in: 8..<72)
        let nulIdx = detailSlice.firstIndex(of: 0) ?? detailSlice.count
        let detail = String(data: detailSlice.prefix(nulIdx), encoding: .utf8) ?? ""
        let status = FpStatus(rawValue: rStatusRaw) ?? .error
        return FpReply(status: status, detail: detail)
    }

    func call(op: FpOp, user: String, arg: String = "", timeoutMs: UInt32) -> FpReply {
        let realMs = timeoutMs & kVerifyTimeoutMask
        let waitSec = max(3, Int((realMs / 1000) + 5))
        let sock = connectAndSend(op: op, user: user, arg: arg, timeoutMs: timeoutMs, recvTimeoutSec: waitSec)
        guard sock >= 0 else { return FpReply(status: .error, detail: "") }
        defer { closeSocket(sock) }
        return readReply(sock) ?? FpReply(status: .error, detail: "")
    }

    func enrollStream(user: String, finger: String, views: UInt32, onProgress: (FpReply) -> Void) -> FpReply {
        let sock = connectAndSend(op: .enroll, user: user, arg: finger, timeoutMs: views, recvTimeoutSec: 30)
        guard sock >= 0 else { return FpReply(status: .error, detail: "") }
        defer { closeSocket(sock) }

        while let msg = readReply(sock) {
            switch msg.status {
            case .enrollTouch, .enrollLift, .enrollRetry, .enrollShift:
                onProgress(msg)
            default:
                return msg
            }
        }
        return FpReply(status: .error, detail: "")
    }

    private func writeAll(_ fd: Int32, _ data: Data) -> Bool {
        var sent = 0
        return data.withUnsafeBytes { raw in
            guard let base = raw.baseAddress else { return false }
            while sent < data.count {
                let n = Darwin.write(fd, base.advanced(by: sent), data.count - sent)
                if n <= 0 {
                    if errno == EINTR { continue }
                    return false
                }
                sent += n
            }
            return true
        }
    }

    private func readExact(_ fd: Int32, count: Int) -> Data? {
        var buf = [UInt8](repeating: 0, count: count)
        var got = 0
        while got < count {
            let n = Darwin.read(fd, &buf[got], count - got)
            if n <= 0 {
                if n < 0 && errno == EINTR { continue }
                return nil
            }
            got += n
        }
        return Data(buf)
    }
}

// MARK: - Keychain Password Store (never plaintext on disk)

private enum KeychainStore {
    private static let service = "com.fphandler.unlock"
    private static var account: String { NSUserName() }

    static func hasPassword() -> Bool {
        let query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecAttrAccount as String: account,
            kSecReturnAttributes as String: true,
            kSecMatchLimit as String: kSecMatchLimitOne,
        ]
        return SecItemCopyMatching(query as CFDictionary, nil) == errSecSuccess
    }

    static func save(password: String) -> OSStatus {
        guard let data = password.data(using: .utf8) else { return errSecParam }
        delete()
        let attrs: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecAttrAccount as String: account,
            kSecAttrLabel as String: "Fphandler Unlock Password",
            kSecAttrAccessible as String: kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly,
            kSecValueData as String: data,
        ]
        return SecItemAdd(attrs as CFDictionary, nil)
    }

    static func loadPassword() -> String? {
        let query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecAttrAccount as String: account,
            kSecReturnData as String: true,
            kSecMatchLimit as String: kSecMatchLimitOne,
        ]
        var result: AnyObject?
        let st = SecItemCopyMatching(query as CFDictionary, &result)
        guard st == errSecSuccess, let data = result as? Data else { return nil }
        return String(data: data, encoding: .utf8)
    }

    @discardableResult
    static func delete() -> OSStatus {
        let query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecAttrAccount as String: account,
        ]
        return SecItemDelete(query as CFDictionary)
    }

    // Per-app encrypted Keychain passwords (e.g. 1Password, Bitwarden, KeePassXC)
    struct AppProfile: Codable, Equatable {
        let name: String
        let bundleID: String
    }

    private static let appService = "com.fphandler.appfill"
    private static let profilesDefaultsKey = "SavedAppPasswordProfiles"

    static func listAppProfiles() -> [AppProfile] {
        guard let data = UserDefaults.standard.data(forKey: profilesDefaultsKey),
              let arr = try? JSONDecoder().decode([AppProfile].self, from: data) else {
            return []
        }
        return arr
    }

    private static func saveAppProfiles(_ profiles: [AppProfile]) {
        if let data = try? JSONEncoder().encode(profiles) {
            UserDefaults.standard.set(data, forKey: profilesDefaultsKey)
        }
    }

    static func saveAppPassword(name: String, bundleID: String, password: String) -> OSStatus {
        guard let data = password.data(using: .utf8) else { return errSecParam }
        deleteAppPasswordOnlyKeychain(bundleID: bundleID)
        let attrs: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: appService,
            kSecAttrAccount as String: bundleID,
            kSecAttrLabel as String: "Fphandler App Password (\(name))",
            kSecAttrAccessible as String: kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly,
            kSecValueData as String: data,
        ]
        let st = SecItemAdd(attrs as CFDictionary, nil)
        if st == errSecSuccess {
            var list = listAppProfiles().filter { $0.bundleID != bundleID }
            list.append(AppProfile(name: name, bundleID: bundleID))
            list.sort { $0.name.localizedCaseInsensitiveCompare($1.name) == .orderedAscending }
            saveAppProfiles(list)
        }
        return st
    }

    static func loadAppPassword(bundleID: String) -> String? {
        let query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: appService,
            kSecAttrAccount as String: bundleID,
            kSecReturnData as String: true,
            kSecMatchLimit as String: kSecMatchLimitOne,
        ]
        var result: AnyObject?
        let st = SecItemCopyMatching(query as CFDictionary, &result)
        guard st == errSecSuccess, let data = result as? Data else { return nil }
        return String(data: data, encoding: .utf8)
    }

    @discardableResult
    private static func deleteAppPasswordOnlyKeychain(bundleID: String) -> OSStatus {
        let query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: appService,
            kSecAttrAccount as String: bundleID,
        ]
        return SecItemDelete(query as CFDictionary)
    }

    static func deleteAppPassword(bundleID: String) {
        deleteAppPasswordOnlyKeychain(bundleID: bundleID)
        let list = listAppProfiles().filter { $0.bundleID != bundleID }
        saveAppProfiles(list)
    }

    static func matchingAppProfile(for app: NSRunningApplication?) -> AppProfile? {
        guard let app = app else { return nil }
        let profiles = listAppProfiles()
        guard !profiles.isEmpty else { return nil }
        let bid = (app.bundleIdentifier ?? "").lowercased()
        let name = (app.localizedName ?? "").lowercased()
        if !bid.isEmpty {
            if let exact = profiles.first(where: { $0.bundleID.lowercased() == bid }) {
                return exact
            }
            // Also match helper apps (e.g. com.1password.1password-launcher -> com.1password.1password)
            if let prefix = profiles.first(where: { bid.hasPrefix($0.bundleID.lowercased()) }) {
                return prefix
            }
        }
        if !name.isEmpty {
            if let byName = profiles.first(where: { name == $0.name.lowercased() || name.contains($0.name.lowercased()) }) {
                return byName
            }
        }
        return nil
    }
}

// MARK: - Active Keyboard Layout -> USB HID Usage Mapper (supports Turkish Q, US, etc.)

private enum HidLayoutMapper {
    // Standard Apple virtual keycode -> USB HID Keyboard/Keypad usage code
    private static let vkToHid: [(UInt16, UInt8)] = [
        (0x00, 0x04), (0x01, 0x16), (0x02, 0x07), (0x03, 0x09), (0x04, 0x0B),
        (0x05, 0x0A), (0x06, 0x1D), (0x07, 0x1B), (0x08, 0x06), (0x09, 0x19),
        (0x0A, 0x64), (0x0B, 0x05), (0x0C, 0x14), (0x0D, 0x1A), (0x0E, 0x08),
        (0x0F, 0x15), (0x10, 0x1C), (0x11, 0x17), (0x12, 0x1E), (0x13, 0x1F),
        (0x14, 0x20), (0x15, 0x21), (0x16, 0x23), (0x17, 0x22), (0x18, 0x2E),
        (0x19, 0x26), (0x1A, 0x24), (0x1B, 0x2D), (0x1C, 0x25), (0x1D, 0x27),
        (0x1E, 0x30), (0x1F, 0x12), (0x20, 0x18), (0x21, 0x2F), (0x22, 0x0C),
        (0x23, 0x13), (0x25, 0x0F), (0x26, 0x0D), (0x27, 0x34), (0x28, 0x0E),
        (0x29, 0x33), (0x2A, 0x31), (0x2B, 0x36), (0x2C, 0x38), (0x2D, 0x11),
        (0x2E, 0x10), (0x2F, 0x37), (0x31, 0x2C), (0x32, 0x35),
    ]

    static func encodePassword(_ password: String) -> [UInt8]? {
        guard let src = TISCopyCurrentKeyboardLayoutInputSource()?.takeRetainedValue(),
              let rawPtr = TISGetInputSourceProperty(src, kTISPropertyUnicodeKeyLayoutData) else {
            return nil
        }
        let cfData = unsafeBitCast(rawPtr, to: CFData.self)
        guard let bytesPtr = CFDataGetBytePtr(cfData) else { return nil }
        let layoutPtr = UnsafeRawPointer(bytesPtr).assumingMemoryBound(to: UCKeyboardLayout.self)

        // Build lookup table: Character -> (hidMod, hidUsage)
        let modCombos: [(UInt32, UInt8)] = [
            (0, 0x00),
            (UInt32(shiftKey >> 8), 0x02),
            (UInt32(optionKey >> 8), 0x04),
            (UInt32((shiftKey | optionKey) >> 8), 0x06),
        ]
        var charMap: [Character: (UInt8, UInt8)] = [:]
        let kbdType = UInt32(LMGetKbdType())

        for (ucMod, hidMod) in modCombos {
            for (vk, hidUsage) in vkToHid {
                var deadState: UInt32 = 0
                var outChars = [UniChar](repeating: 0, count: 4)
                var outLen: Int = 0
                let st = UCKeyTranslate(
                    layoutPtr, vk, UInt16(kUCKeyActionDown), ucMod, kbdType,
                    OptionBits(kUCKeyTranslateNoDeadKeysMask),
                    &deadState, outChars.count, &outLen, &outChars
                )
                if st == noErr && outLen == 1 {
                    let s = String(utf16CodeUnits: outChars, count: 1)
                    if let ch = s.first, charMap[ch] == nil {
                        charMap[ch] = (hidMod, hidUsage)
                    }
                }
            }
        }

        var pairs: [UInt8] = []
        pairs.reserveCapacity(password.count * 2)
        for ch in password {
            guard let (m, u) = charMap[ch] else { return nil }
            pairs.append(m)
            pairs.append(u)
        }
        return pairs.isEmpty ? nil : pairs
    }
}

// MARK: - Keyboard Injection (Kernel Virtual HID primary, CGEvent fallback)

private enum KeyInjector {
    static func isAccessibilityTrusted(prompt: Bool = false) -> Bool {
        let key = kAXTrustedCheckOptionPrompt.takeUnretainedValue() as String
        return AXIsProcessTrustedWithOptions([key: prompt] as CFDictionary)
    }

    static func unlockWithPassword(_ password: String, preEncodedPairs: [UInt8]? = nil, user: String, wakeShift: Bool) {
        // Primary path: kernel-level virtual HID keyboard inside GoodixSPI.kext
        // (works on Sonoma Lock Screen Secure Input & SecurityAgent without TCC issues).
        var pairs: [UInt8]? = preEncodedPairs
        if pairs == nil {
            if Thread.isMainThread {
                pairs = HidLayoutMapper.encodePassword(password)
            } else {
                DispatchQueue.main.sync {
                    pairs = HidLayoutMapper.encodePassword(password)
                }
            }
        }
        if let p = pairs {
            let reply = CancellableIpcCall().hidType(user: user, pairs: p, wakeShift: wakeShift)
            fputs("FphandlerUI: hidType keys=\(p.count / 2) wake=\(wakeShift) -> status=\(reply.status)\n", stderr)
            fflush(stderr)
            if reply.status == .ok {
                return
            }
        } else {
            fputs("FphandlerUI: HidLayoutMapper could not map password characters, falling back to CGEvent\n", stderr)
            fflush(stderr)
        }
        // Fallback: CGEvent Unicode injection (requires Accessibility permission).
        if isAccessibilityTrusted(prompt: false) {
            typePasswordAndSubmit(password)
        }
    }

    static func typePasswordAndSubmit(_ password: String) {
        guard let src = CGEventSource(stateID: .hidSystemState) else { return }
        for scalar in password.utf16 {
            var ch = scalar
            if let down = CGEvent(keyboardEventSource: src, virtualKey: 0, keyDown: true) {
                down.keyboardSetUnicodeString(stringLength: 1, unicodeString: &ch)
                down.post(tap: .cghidEventTap)
            }
            if let up = CGEvent(keyboardEventSource: src, virtualKey: 0, keyDown: false) {
                up.keyboardSetUnicodeString(stringLength: 1, unicodeString: &ch)
                up.post(tap: .cghidEventTap)
            }
            usleep(6000)
        }
        usleep(25000)
        let returnKey = CGKeyCode(kVK_Return)
        if let down = CGEvent(keyboardEventSource: src, virtualKey: returnKey, keyDown: true) {
            down.post(tap: .cghidEventTap)
        }
        if let up = CGEvent(keyboardEventSource: src, virtualKey: returnKey, keyDown: false) {
            up.post(tap: .cghidEventTap)
        }
    }
}

// MARK: - Native Fingerprint Enrollment Window

private final class EnrollWindowController: NSWindowController, NSWindowDelegate {
    private let iconView = NSImageView()
    private let titleLabel = NSTextField(labelWithString: "")
    private let guideLabel = NSTextField(labelWithString: "")
    private let statusLabel = NSTextField(labelWithString: "")
    private let progressBar = NSProgressIndicator()
    private let actionButton = NSButton(title: "Cancel", target: nil, action: nil)

    private var activeCall: CancellableIpcCall?
    private var finished = false
    private let onComplete: (Bool) -> Void

    init(fingerName: String, totalViews: Int, onComplete: @escaping (Bool) -> Void) {
        self.onComplete = onComplete
        let win = NSWindow(
            contentRect: NSRect(x: 0, y: 0, width: 420, height: 280),
            styleMask: [.titled, .closable],
            backing: .buffered,
            defer: false
        )
        win.title = "Add Fingerprint"
        win.isReleasedWhenClosed = false
        win.level = .floating
        win.center()
        super.init(window: win)
        win.delegate = self

        let content = NSView(frame: win.contentRect(forFrameRect: win.frame))
        win.contentView = content

        iconView.frame = NSRect(x: 174, y: 184, width: 72, height: 72)
        iconView.imageScaling = .scaleProportionallyUpOrDown
        if let img = NSImage(systemSymbolName: "touchid", accessibilityDescription: "Touch ID") {
            let cfg = NSImage.SymbolConfiguration(pointSize: 56, weight: .light)
            iconView.image = img.withSymbolConfiguration(cfg)
        }
        iconView.contentTintColor = .systemBlue
        content.addSubview(iconView)

        titleLabel.frame = NSRect(x: 20, y: 152, width: 380, height: 24)
        titleLabel.alignment = .center
        titleLabel.font = .boldSystemFont(ofSize: 15)
        titleLabel.stringValue = "Finger: \(fingerName)"
        content.addSubview(titleLabel)

        guideLabel.frame = NSRect(x: 20, y: 118, width: 380, height: 30)
        guideLabel.alignment = .center
        guideLabel.font = .systemFont(ofSize: 13, weight: .medium)
        guideLabel.textColor = .labelColor
        guideLabel.stringValue = "Preparing sensor..."
        content.addSubview(guideLabel)

        statusLabel.frame = NSRect(x: 20, y: 90, width: 380, height: 24)
        statusLabel.alignment = .center
        statusLabel.font = .systemFont(ofSize: 12)
        statusLabel.textColor = .secondaryLabelColor
        statusLabel.stringValue = "Slightly shift your finger on each step to capture the full print."
        content.addSubview(statusLabel)

        progressBar.frame = NSRect(x: 40, y: 62, width: 340, height: 18)
        progressBar.isIndeterminate = false
        progressBar.minValue = 0
        progressBar.maxValue = Double(totalViews)
        progressBar.doubleValue = 0
        content.addSubview(progressBar)

        actionButton.frame = NSRect(x: 160, y: 18, width: 100, height: 30)
        actionButton.bezelStyle = .rounded
        actionButton.target = self
        actionButton.action = #selector(onActionClick)
        content.addSubview(actionButton)
    }

    required init?(coder: NSCoder) { fatalError("init(coder:) not supported") }

    func start(user: String, finger: String, views: UInt32, queue: DispatchQueue) {
        NSApp.activate(ignoringOtherApps: true)
        showWindow(nil)
        window?.makeKeyAndOrderFront(nil)

        let call = CancellableIpcCall()
        activeCall = call

        queue.async { [weak self] in
            let finalReply = call.enrollStream(user: user, finger: finger, views: views) { msg in
                DispatchQueue.main.async {
                    self?.handleProgress(msg)
                }
            }
            DispatchQueue.main.async {
                self?.handleFinal(finalReply, finger: finger)
            }
        }
    }

    private func parseStep(_ detail: String) -> (Int, Int) {
        let parts = detail.split(separator: "/")
        let cur = parts.first.flatMap { Int($0) } ?? 0
        let tot = parts.count > 1 ? (Int(parts[1]) ?? 12) : 12
        return (cur, tot)
    }

    private func guidanceText(step: Int, total: Int) -> String {
        switch step {
        case 1...4: return "Place the CENTER of your finger flat on the sensor"
        case 5...6: return "Shift slightly UP toward your fingertip"
        case 7...8: return "Shift slightly DOWN toward the lower pad"
        case 9:     return "Rest the LEFT edge of your finger on the sensor"
        case 10:    return "Rest the RIGHT edge of your finger on the sensor"
        default:    return "Touch naturally at a slight everyday angle"
        }
    }

    private func handleProgress(_ msg: FpReply) {
        let (cur, tot) = parseStep(msg.detail)
        progressBar.maxValue = Double(tot)
        switch msg.status {
        case .enrollTouch:
            progressBar.doubleValue = Double(max(0, cur - 1))
            iconView.contentTintColor = .systemBlue
            guideLabel.stringValue = "Step \(cur)/\(tot): \(guidanceText(step: cur, total: tot))"
            statusLabel.stringValue = "Hold your finger steady on the sensor..."
        case .enrollLift:
            progressBar.doubleValue = Double(cur)
            iconView.contentTintColor = .systemGreen
            guideLabel.stringValue = "Captured (\(cur)/\(tot))"
            statusLabel.stringValue = "Lift your finger off the sensor..."
        case .enrollRetry:
            iconView.contentTintColor = .systemOrange
            guideLabel.stringValue = "Low capture quality, try again"
            statusLabel.stringValue = "Lift and press firmly to cover the sensor."
        case .enrollShift:
            iconView.contentTintColor = .systemOrange
            guideLabel.stringValue = "Same spot detected (\(cur)/\(tot))"
            statusLabel.stringValue = "Lift and shift your finger 2 to 3 mm in any direction."
        default:
            break
        }
    }

    private func handleFinal(_ reply: FpReply, finger: String) {
        activeCall = nil
        finished = true
        actionButton.title = "Done"
        if reply.status == .ok {
            progressBar.doubleValue = progressBar.maxValue
            iconView.contentTintColor = .systemGreen
            guideLabel.stringValue = "'\(finger)' enrolled successfully"
            statusLabel.stringValue = "Additional angles will be learned automatically with use."
            onComplete(true)
        } else if reply.status == .timeout {
            iconView.contentTintColor = .systemRed
            guideLabel.stringValue = "Enrollment timed out or cancelled."
            statusLabel.stringValue = ""
            onComplete(false)
        } else {
            iconView.contentTintColor = .systemRed
            guideLabel.stringValue = "Enrollment failed (sensor/daemon error)."
            statusLabel.stringValue = ""
            onComplete(false)
        }
    }

    @objc private func onActionClick() {
        if !finished {
            activeCall?.cancel()
        }
        window?.close()
    }

    func windowWillClose(_ notification: Notification) {
        if !finished {
            activeCall?.cancel()
            finished = true
            onComplete(false)
        }
    }
}

// MARK: - Native Frosted-Glass Touch ID HUD

private final class TouchHudController {
    private var panel: NSPanel!
    private var iconView: NSImageView!
    private var titleLabel: NSTextField!
    private var subtitleLabel: NSTextField!
    private var hideWorkItem: DispatchWorkItem?
    private var showingTerminalState = false
    private var customQuickFillTitle: String?

    func setQuickFillTitle(_ title: String?) {
        DispatchQueue.main.async {
            self.customQuickFillTitle = title
        }
    }

    private static func roundedMaskImage(size: NSSize, radius: CGFloat) -> NSImage {
        return NSImage(size: size, flipped: false) { rect in
            let path = NSBezierPath(roundedRect: rect, xRadius: radius, yRadius: radius)
            NSColor.black.setFill()
            path.fill()
            return true
        }
    }

    init() {
        let width: CGFloat = 256
        let height: CGFloat = 148
        let radius: CGFloat = 22
        let p = NSPanel(
            contentRect: NSRect(x: 0, y: 0, width: width, height: height),
            styleMask: [.borderless, .nonactivatingPanel],
            backing: .buffered,
            defer: false
        )
        p.level = .statusBar
        p.backgroundColor = .clear
        p.isOpaque = false
        p.hasShadow = true
        p.ignoresMouseEvents = true
        p.hidesOnDeactivate = false
        p.collectionBehavior = [.canJoinAllSpaces, .fullScreenAuxiliary, .ignoresCycle, .stationary]
        p.alphaValue = 0

        let effect = NSVisualEffectView(frame: NSRect(x: 0, y: 0, width: width, height: height))
        effect.material = .hudWindow
        effect.blendingMode = .behindWindow
        effect.state = .active
        effect.maskImage = TouchHudController.roundedMaskImage(
            size: NSSize(width: width, height: height), radius: radius
        )
        effect.wantsLayer = true
        effect.layer?.cornerRadius = radius
        effect.layer?.cornerCurve = .continuous
        effect.layer?.masksToBounds = true

        let border = CAShapeLayer()
        border.frame = effect.bounds
        border.path = CGPath(
            roundedRect: effect.bounds.insetBy(dx: 0.5, dy: 0.5),
            cornerWidth: radius,
            cornerHeight: radius,
            transform: nil
        )
        border.fillColor = nil
        border.strokeColor = NSColor.white.withAlphaComponent(0.18).cgColor
        border.lineWidth = 1.0
        effect.layer?.addSublayer(border)

        let iv = NSImageView(frame: NSRect(x: (width - 54) / 2, y: 68, width: 54, height: 54))
        iv.imageScaling = .scaleProportionallyUpOrDown
        iv.wantsLayer = true
        effect.addSubview(iv)

        let tl = NSTextField(labelWithString: "Touch ID")
        tl.frame = NSRect(x: 16, y: 40, width: width - 32, height: 22)
        tl.alignment = .center
        tl.font = NSFont.systemFont(ofSize: 14, weight: .semibold)
        tl.textColor = .labelColor
        effect.addSubview(tl)

        let sl = NSTextField(labelWithString: "Touch the sensor")
        sl.frame = NSRect(x: 16, y: 18, width: width - 32, height: 18)
        sl.alignment = .center
        sl.font = NSFont.systemFont(ofSize: 12, weight: .regular)
        sl.textColor = .secondaryLabelColor
        effect.addSubview(sl)

        p.contentView = effect
        p.invalidateShadow()
        self.panel = p
        self.iconView = iv
        self.titleLabel = tl
        self.subtitleLabel = sl
    }

    private func contextTitle(_ ctx: UInt32) -> String {
        switch ctx {
        case kHudCtxSudo:      return "Terminal sudo"
        case kHudCtxAdmin:     return "Administrator Auth"
        case kHudCtxQuickFill: return customQuickFillTitle ?? "Quick Password Fill"
        case kHudCtxTest:      return "Fingerprint Test"
        default:               return "Touch ID"
        }
    }

    private func positionPanel() {
        guard let screen = NSScreen.main ?? NSScreen.screens.first else { return }
        let vf = screen.visibleFrame
        let x = vf.midX - panel.frame.width / 2
        let y = vf.minY + 96
        panel.setFrameOrigin(NSPoint(x: x, y: y))
    }

    private func setSymbol(_ name: String, color: NSColor, size: CGFloat = 46) {
        let cfg = NSImage.SymbolConfiguration(pointSize: size, weight: .regular)
        if let img = NSImage(systemSymbolName: name, accessibilityDescription: "Touch ID")?.withSymbolConfiguration(cfg) {
            iconView.image = img
            iconView.contentTintColor = color
        }
    }

    private func startPulse(duration: CFTimeInterval, minAlpha: CGFloat) {
        iconView.layer?.removeAllAnimations()
        let anim = CABasicAnimation(keyPath: "opacity")
        anim.fromValue = 1.0
        anim.toValue = minAlpha
        anim.duration = duration
        anim.autoreverses = true
        anim.repeatCount = .infinity
        anim.timingFunction = CAMediaTimingFunction(name: .easeInEaseOut)
        iconView.layer?.add(anim, forKey: "pulse")
    }

    private func shakeIcon() {
        iconView.layer?.removeAllAnimations()
        let shake = CAKeyframeAnimation(keyPath: "transform.translation.x")
        shake.timingFunction = CAMediaTimingFunction(name: .linear)
        shake.duration = 0.42
        shake.values = [0, -10, 10, -8, 8, -4, 4, 0]
        iconView.layer?.add(shake, forKey: "shake")
    }

    private func popIcon() {
        iconView.layer?.removeAllAnimations()
        let pop = CAKeyframeAnimation(keyPath: "transform.scale")
        pop.duration = 0.28
        pop.values = [0.78, 1.12, 1.0]
        pop.timingFunction = CAMediaTimingFunction(name: .easeOut)
        iconView.layer?.add(pop, forKey: "pop")
    }

    private func showPanel() {
        positionPanel()
        if !panel.isVisible || panel.alphaValue < 0.99 {
            panel.orderFrontRegardless()
            NSAnimationContext.runAnimationGroup { ctx in
                ctx.duration = 0.16
                panel.animator().alphaValue = 1.0
            }
        }
    }

    private func scheduleHide(after delay: TimeInterval) {
        hideWorkItem?.cancel()
        let item = DispatchWorkItem { [weak self] in
            self?.fadeOut()
        }
        hideWorkItem = item
        DispatchQueue.main.asyncAfter(deadline: .now() + delay, execute: item)
    }

    private func fadeOut() {
        showingTerminalState = false
        iconView.layer?.removeAllAnimations()
        NSAnimationContext.runAnimationGroup({ ctx in
            ctx.duration = 0.22
            panel.animator().alphaValue = 0.0
        }, completionHandler: { [weak self] in
            guard let self = self else { return }
            if self.panel.alphaValue < 0.05 {
                self.panel.orderOut(nil)
            }
        })
    }

    func handle(event: UInt32, ctx: UInt32) {
        DispatchQueue.main.async {
            switch event {
            case 1: // WAITING
                self.hideWorkItem?.cancel()
                self.showingTerminalState = false
                self.titleLabel.stringValue = self.contextTitle(ctx)
                self.subtitleLabel.stringValue = "Touch the power button sensor"
                self.setSymbol("touchid", color: .systemBlue)
                self.startPulse(duration: 0.95, minAlpha: 0.42)
                self.showPanel()
                self.scheduleHide(after: 32.0)

            case 2: // READING
                self.hideWorkItem?.cancel()
                self.showingTerminalState = false
                self.titleLabel.stringValue = self.contextTitle(ctx)
                self.subtitleLabel.stringValue = "Scanning..."
                self.setSymbol("touchid", color: .systemTeal, size: 48)
                self.startPulse(duration: 0.30, minAlpha: 0.55)
                self.showPanel()

            case 3: // MATCH
                self.showingTerminalState = true
                self.titleLabel.stringValue = self.contextTitle(ctx)
                self.subtitleLabel.stringValue = "Authenticated"
                self.setSymbol("checkmark.circle.fill", color: .systemGreen, size: 48)
                self.showPanel()
                self.popIcon()
                self.scheduleHide(after: 0.85)

            case 4: // NO_MATCH
                self.showingTerminalState = true
                self.titleLabel.stringValue = self.contextTitle(ctx)
                self.subtitleLabel.stringValue = "Not Recognized"
                self.setSymbol("touchid", color: .systemRed)
                self.showPanel()
                self.shakeIcon()
                self.scheduleHide(after: 1.15)

            case 5: // LOCKED_OUT
                self.showingTerminalState = true
                self.titleLabel.stringValue = self.contextTitle(ctx)
                self.subtitleLabel.stringValue = "Sensor locked (1 min)"
                self.setSymbol("lock.fill", color: .systemOrange, size: 42)
                self.showPanel()
                self.shakeIcon()
                self.scheduleHide(after: 1.6)

            default: // DISMISS
                if !self.showingTerminalState {
                    self.hideWorkItem?.cancel()
                    self.fadeOut()
                }
            }
        }
    }
}

// MARK: - Global Quick-Fill Hotkey (Option + Command + F)

private final class GlobalHotKeyManager {
    private static var activeCallback: (() -> Void)?
    private var hotKeyRef: EventHotKeyRef?
    private var handlerRef: EventHandlerRef?

    func register(keyCode: UInt32, modifiers: UInt32, onTrigger: @escaping () -> Void) {
        GlobalHotKeyManager.activeCallback = onTrigger
        var eventSpec = EventTypeSpec(
            eventClass: OSType(kEventClassKeyboard),
            eventKind: UInt32(kEventHotKeyPressed)
        )
        let handler: EventHandlerUPP = { _, _, _ in
            DispatchQueue.main.async {
                GlobalHotKeyManager.activeCallback?()
            }
            return noErr
        }
        InstallEventHandler(GetApplicationEventTarget(), handler, 1, &eventSpec, nil, &handlerRef)
        let hotKeyID = EventHotKeyID(signature: OSType(0x46504844), id: 1) // 'FPHD'
        RegisterEventHotKey(keyCode, modifiers, hotKeyID, GetApplicationEventTarget(), 0, &hotKeyRef)
    }

    func unregister() {
        if let hk = hotKeyRef {
            UnregisterEventHotKey(hk)
            hotKeyRef = nil
        }
        if let hr = handlerRef {
            RemoveEventHandler(hr)
            handlerRef = nil
        }
        GlobalHotKeyManager.activeCallback = nil
    }
}

// MARK: - Main App Delegate

private final class AppDelegate: NSObject, NSApplicationDelegate {
    private var statusItem: NSStatusItem!
    private var statusLineItem: NSMenuItem!
    private var lastEventItem: NSMenuItem!
    private var fingersRootItem: NSMenuItem!
    private var fingersSubmenu: NSMenu!
    private var appPasswordsRootItem: NSMenuItem!
    private var appPasswordsSubmenu: NSMenu!
    private var autoUnlockItem: NSMenuItem!
    private var autoAppFillItem: NSMenuItem!
    private var lockFeedbackItem: NSMenuItem!
    private var hudToggleItem: NSMenuItem!
    private var keychainSetItem: NSMenuItem!
    private var keychainClearItem: NSMenuItem!
    private var accessibilityItem: NSMenuItem!
    private var enrollController: EnrollWindowController?
    private var hudController: TouchHudController!
    private let hotKeyManager = GlobalHotKeyManager()
    private var hudNotifyToken: Int32 = 0

    private let workQueue = DispatchQueue(label: "com.fphandler.ui.worker")
    private let pollQueue = DispatchQueue(label: "com.fphandler.ui.poll")
    private var pollTimer: DispatchSourceTimer?

    private var autoUnlockEnabled = true
    private var autoAppFillEnabled = true
    private var lockFeedbackEnabled = true
    private var hudEnabled = true
    private var nativeAuthPluginActive = false
    private var screenLocked = false
    private var screenAsleep = false
    private var isVerifying = false
    private var isEnrolling = false
    private var activeCall: CancellableIpcCall?
    private var activeSecurityWindowID: Int?
    private var handledSecurityWindowIDs = Set<Int>()
    private var activeAutoAppPid: pid_t?
    private var autoAppFieldHandled = false
    private var axEnabledPids = Set<pid_t>()
    private var lastAutoAppDiag = ""
    private var cachedLockPassword: String?
    private var cachedLockHidPairs: [UInt8]?
    private var enrolledFingers: [String] = []

    private let currentUser = NSUserName()
    private let defaultsAutoKey = "AutoUnlockEnabled"
    private let defaultsAutoAppFillKey = "AutoAppFillEnabled"
    private let defaultsFeedbackKey = "LockFeedbackEnabled"
    private let defaultsHudKey = "TouchHudEnabled"

    func applicationDidFinishLaunching(_ notification: Notification) {
        if UserDefaults.standard.object(forKey: defaultsAutoKey) != nil {
            autoUnlockEnabled = UserDefaults.standard.bool(forKey: defaultsAutoKey)
        }
        if UserDefaults.standard.object(forKey: defaultsAutoAppFillKey) != nil {
            autoAppFillEnabled = UserDefaults.standard.bool(forKey: defaultsAutoAppFillKey)
        }
        if UserDefaults.standard.object(forKey: defaultsFeedbackKey) != nil {
            lockFeedbackEnabled = UserDefaults.standard.bool(forKey: defaultsFeedbackKey)
        }
        if UserDefaults.standard.object(forKey: defaultsHudKey) != nil {
            hudEnabled = UserDefaults.standard.bool(forKey: defaultsHudKey)
        }
        hudController = TouchHudController()
        setupStatusBar()
        subscribeNotifications()
        subscribeHudNotifications()
        hotKeyManager.register(keyCode: UInt32(kVK_ANSI_F), modifiers: UInt32(optionKey | cmdKey)) { [weak self] in
            self?.onQuickFillHotkey()
        }
        checkNativeAuthPlugin()
        startPolling()
        refreshDaemonStatus()
    }

    func applicationWillTerminate(_ notification: Notification) {
        activeCall?.cancel()
        pollTimer?.cancel()
        hotKeyManager.unregister()
        if hudNotifyToken != 0 {
            notify_cancel(hudNotifyToken)
            hudNotifyToken = 0
        }
        cachedLockPassword = nil
    }

    private func subscribeHudNotifications() {
        var token: Int32 = 0
        let st = notify_register_dispatch(kHudNotifyName, &token, DispatchQueue.main) { [weak self] t in
            guard let self = self else { return }
            guard self.hudEnabled, !self.screenLocked, !self.screenAsleep else { return }
            var state: UInt64 = 0
            notify_get_state(t, &state)
            let ev = UInt32(state & 0xFF)
            let ctx = UInt32((state >> 8) & 0xFF)
            if ctx == kHudCtxLock { return }
            self.hudController.handle(event: ev, ctx: ctx)
        }
        if st == NOTIFY_STATUS_OK {
            hudNotifyToken = token
        }
    }

    private func checkNativeAuthPlugin() {
        workQueue.async { [weak self] in
            guard let self = self else { return }
            let bundlePath = "/Library/Security/SecurityAgentPlugins/FphandlerAuth.bundle"
            guard FileManager.default.fileExists(atPath: bundlePath) else {
                self.nativeAuthPluginActive = false
                return
            }
            let proc = Process()
            proc.executableURL = URL(fileURLWithPath: "/usr/bin/security")
            proc.arguments = ["authorizationdb", "read", "authenticate"]
            let pipe = Pipe()
            proc.standardOutput = pipe
            proc.standardError = Pipe()
            do {
                try proc.run()
                let data = pipe.fileHandleForReading.readDataToEndOfFile()
                proc.waitUntilExit()
                let out = String(data: data, encoding: .utf8) ?? ""
                self.nativeAuthPluginActive = out.contains("FphandlerAuth:")
            } catch {
                self.nativeAuthPluginActive = false
            }
        }
    }

    // MARK: UI Setup

    private func setupStatusBar() {
        statusItem = NSStatusBar.system.statusItem(withLength: NSStatusItem.squareLength)
        updateIcon(state: .idle)

        let menu = NSMenu()
        statusLineItem = NSMenuItem(title: "Checking sensor status...", action: nil, keyEquivalent: "")
        statusLineItem.isEnabled = false
        menu.addItem(statusLineItem)

        lastEventItem = NSMenuItem(title: "Ready", action: nil, keyEquivalent: "")
        lastEventItem.isEnabled = false
        menu.addItem(lastEventItem)

        menu.addItem(NSMenuItem.separator())

        let addFingerItem = NSMenuItem(title: "Add Fingerprint...", action: #selector(onAddFingerprint), keyEquivalent: "n")
        addFingerItem.target = self
        menu.addItem(addFingerItem)

        fingersRootItem = NSMenuItem(title: "Enrolled Fingerprints", action: nil, keyEquivalent: "")
        fingersSubmenu = NSMenu(title: "Enrolled Fingerprints")
        fingersRootItem.submenu = fingersSubmenu
        menu.addItem(fingersRootItem)

        let testItem = NSMenuItem(title: "Test Fingerprint Now", action: #selector(onTestVerify), keyEquivalent: "t")
        testItem.target = self
        menu.addItem(testItem)

        let quickFillItem = NSMenuItem(title: "Quick Password Fill (⌥⌘F)", action: #selector(onQuickFillHotkey), keyEquivalent: "")
        quickFillItem.target = self
        menu.addItem(quickFillItem)

        appPasswordsRootItem = NSMenuItem(title: "App Passwords (⌥⌘F)", action: nil, keyEquivalent: "")
        appPasswordsSubmenu = NSMenu(title: "App Passwords")
        appPasswordsRootItem.submenu = appPasswordsSubmenu
        menu.addItem(appPasswordsRootItem)

        menu.addItem(NSMenuItem.separator())

        autoUnlockItem = NSMenuItem(title: "Auto-Unlock Lock Screen & Admin Dialogs", action: #selector(onToggleAutoUnlock), keyEquivalent: "a")
        autoUnlockItem.target = self
        autoUnlockItem.state = autoUnlockEnabled ? .on : .off
        menu.addItem(autoUnlockItem)

        autoAppFillItem = NSMenuItem(title: "Auto-Prompt on App Password Fields", action: #selector(onToggleAutoAppFill), keyEquivalent: "")
        autoAppFillItem.target = self
        autoAppFillItem.state = autoAppFillEnabled ? .on : .off
        menu.addItem(autoAppFillItem)

        lockFeedbackItem = NSMenuItem(title: "Caps Lock LED & Sound Feedback", action: #selector(onToggleLockFeedback), keyEquivalent: "")
        lockFeedbackItem.target = self
        lockFeedbackItem.state = lockFeedbackEnabled ? .on : .off
        menu.addItem(lockFeedbackItem)

        hudToggleItem = NSMenuItem(title: "Touch ID On-Screen HUD", action: #selector(onToggleHud), keyEquivalent: "")
        hudToggleItem.target = self
        hudToggleItem.state = hudEnabled ? .on : .off
        menu.addItem(hudToggleItem)

        keychainSetItem = NSMenuItem(title: "Set Keychain Password...", action: #selector(onSetPassword), keyEquivalent: "")
        keychainSetItem.target = self
        menu.addItem(keychainSetItem)

        keychainClearItem = NSMenuItem(title: "Remove Keychain Password", action: #selector(onClearPassword), keyEquivalent: "")
        keychainClearItem.target = self
        menu.addItem(keychainClearItem)

        accessibilityItem = NSMenuItem(title: "Grant Accessibility Permission...", action: #selector(onRequestAccessibility), keyEquivalent: "")
        accessibilityItem.target = self
        menu.addItem(accessibilityItem)

        menu.addItem(NSMenuItem.separator())

        let refreshItem = NSMenuItem(title: "Refresh Status", action: #selector(onRefresh), keyEquivalent: "r")
        refreshItem.target = self
        menu.addItem(refreshItem)

        let quitItem = NSMenuItem(title: "Quit", action: #selector(onQuit), keyEquivalent: "q")
        quitItem.target = self
        menu.addItem(quitItem)

        statusItem.menu = menu
        refreshMenuCapabilityItems()
    }

    private enum IconState {
        case idle, waiting, paused, warning
    }

    private func updateIcon(state: IconState) {
        DispatchQueue.main.async {
            guard let btn = self.statusItem.button else { return }
            let symbolName: String
            switch state {
            case .idle: symbolName = "touchid"
            case .waiting: symbolName = "touchid"
            case .paused: symbolName = "hand.raised.slash"
            case .warning: symbolName = "exclamationmark.triangle"
            }
            if let img = NSImage(systemSymbolName: symbolName, accessibilityDescription: "Fphandler") {
                img.isTemplate = (state != .waiting)
                btn.image = img
                btn.contentTintColor = (state == .waiting) ? NSColor.systemBlue : nil
            } else {
                btn.title = "FP"
            }
        }
    }

    private func setLastEvent(_ text: String) {
        DispatchQueue.main.async {
            self.lastEventItem.title = text
        }
    }

    private func refreshMenuCapabilityItems() {
        DispatchQueue.main.async {
            let hasPw = KeychainStore.hasPassword()
            let axOk = KeyInjector.isAccessibilityTrusted(prompt: false)
            self.keychainSetItem.title = hasPw ? "Update Keychain Password" : "Set Keychain Password..."
            self.keychainClearItem.isHidden = !hasPw
            self.accessibilityItem.title = axOk ? "Accessibility Permission: Granted" : "Accessibility Permission Required..."
            self.autoUnlockItem.state = self.autoUnlockEnabled ? .on : .off
            self.autoAppFillItem.state = self.autoAppFillEnabled ? .on : .off
            self.lockFeedbackItem.state = self.lockFeedbackEnabled ? .on : .off
            self.hudToggleItem.state = self.hudEnabled ? .on : .off
            self.rebuildAppPasswordsSubmenu()
        }
    }

    private func rebuildAppPasswordsSubmenu() {
        let profiles = KeychainStore.listAppProfiles()
        appPasswordsSubmenu.removeAllItems()
        appPasswordsRootItem.title = profiles.isEmpty ? "App Passwords (⌥⌘F)" : "App Passwords (\(profiles.count))"

        let addItem = NSMenuItem(title: "Add / Update App Password...", action: #selector(onAddAppPassword), keyEquivalent: "")
        addItem.target = self
        appPasswordsSubmenu.addItem(addItem)

        if !profiles.isEmpty {
            appPasswordsSubmenu.addItem(NSMenuItem.separator())
            for p in profiles {
                let item = NSMenuItem(title: p.name, action: nil, keyEquivalent: "")
                let sub = NSMenu()
                let del = NSMenuItem(title: "Remove '\(p.name)' Password...", action: #selector(onDeleteAppPassword(_:)), keyEquivalent: "")
                del.target = self
                del.representedObject = p.bundleID
                sub.addItem(del)
                item.submenu = sub
                appPasswordsSubmenu.addItem(item)
            }
        }
    }

    private func rebuildFingersSubmenu(_ names: [String]) {
        DispatchQueue.main.async {
            self.enrolledFingers = names
            self.fingersSubmenu.removeAllItems()
            self.fingersRootItem.title = "Enrolled Fingerprints (\(names.count))"
            if names.isEmpty {
                let empty = NSMenuItem(title: "No fingerprints enrolled", action: nil, keyEquivalent: "")
                empty.isEnabled = false
                self.fingersSubmenu.addItem(empty)
                return
            }
            for name in names {
                let item = NSMenuItem(title: name, action: nil, keyEquivalent: "")
                let sub = NSMenu()
                let del = NSMenuItem(title: "Delete '\(name)'...", action: #selector(self.onDeleteFingerprint(_:)), keyEquivalent: "")
                del.target = self
                del.representedObject = name
                sub.addItem(del)
                item.submenu = sub
                self.fingersSubmenu.addItem(item)
            }
        }
    }

    private func refreshDaemonStatus() {
        workQueue.async {
            let call = CancellableIpcCall()
            let reply = call.call(op: .status, user: self.currentUser, timeoutMs: 2000)
            var names: [String] = []
            if reply.status == .ok || reply.status == .lockedOut {
                for idx: UInt32 in 0..<16 {
                    let r = CancellableIpcCall().call(op: .list, user: self.currentUser, timeoutMs: idx)
                    if r.status == .ok && !r.detail.isEmpty {
                        names.append(r.detail)
                    } else {
                        break
                    }
                }
            }
            self.rebuildFingersSubmenu(names)

            DispatchQueue.main.async {
                switch reply.status {
                case .ok:
                    let plural = names.count == 1 ? "finger" : "fingers"
                    self.statusLineItem.title = "Sensor: Ready (\(names.count) \(plural) enrolled)"
                    self.updateIcon(state: self.autoUnlockEnabled ? .idle : .paused)
                case .notEnrolled:
                    self.statusLineItem.title = "Sensor: No fingerprints enrolled"
                    self.updateIcon(state: .warning)
                case .lockedOut:
                    self.statusLineItem.title = "Sensor: Locked out (too many failed attempts)"
                    self.updateIcon(state: .warning)
                case .denied:
                    self.statusLineItem.title = "Sensor: Permission denied"
                    self.updateIcon(state: .warning)
                default:
                    self.statusLineItem.title = "Daemon (fphandlerd) not running"
                    self.updateIcon(state: .warning)
                }
                self.refreshMenuCapabilityItems()
            }
        }
    }

    // MARK: LocalAuthentication Guard for Enroll/Delete

    private func authenticateOwner(reason: String, completion: @escaping (Bool) -> Void) {
        let ctx = LAContext()
        var err: NSError?
        if ctx.canEvaluatePolicy(.deviceOwnerAuthentication, error: &err) {
            ctx.evaluatePolicy(.deviceOwnerAuthentication, localizedReason: reason) { ok, _ in
                DispatchQueue.main.async { completion(ok) }
            }
        } else {
            DispatchQueue.main.async { completion(true) }
        }
    }

    // MARK: Notifications (Lock Screen & Display Sleep)

    private func subscribeNotifications() {
        let dnc = DistributedNotificationCenter.default()
        dnc.addObserver(self, selector: #selector(onScreenLocked),
                        name: NSNotification.Name("com.apple.screenIsLocked"), object: nil)
        dnc.addObserver(self, selector: #selector(onScreenUnlocked),
                        name: NSNotification.Name("com.apple.screenIsUnlocked"), object: nil)

        let wnc = NSWorkspace.shared.notificationCenter
        wnc.addObserver(self, selector: #selector(onScreensDidSleep),
                        name: NSWorkspace.screensDidSleepNotification, object: nil)
        wnc.addObserver(self, selector: #selector(onScreensDidWake),
                        name: NSWorkspace.screensDidWakeNotification, object: nil)
        wnc.addObserver(self, selector: #selector(onSystemWillSleep),
                        name: NSWorkspace.willSleepNotification, object: nil)
        wnc.addObserver(self, selector: #selector(onSystemDidWake),
                        name: NSWorkspace.didWakeNotification, object: nil)
    }

    @objc private func onScreenLocked() {
        screenLocked = true
        if autoUnlockEnabled {
            cachedLockPassword = KeychainStore.loadPassword()
            if let pw = cachedLockPassword {
                cachedLockHidPairs = HidLayoutMapper.encodePassword(pw)
                fputs("FphandlerUI: screenLocked hidPairs=\((cachedLockHidPairs?.count ?? 0) / 2)\n", stderr)
                fflush(stderr)
                startLockScreenLoop(initialDelaySec: 0.15)
            } else {
                fputs("FphandlerUI: screenLocked but no Keychain password saved\n", stderr)
                fflush(stderr)
            }
        }
    }

    @objc private func onScreenUnlocked() {
        screenLocked = false
        cachedLockPassword = nil
        cachedLockHidPairs = nil
        activeCall?.cancel()
        setLastEvent("Screen unlocked")
        updateIcon(state: autoUnlockEnabled ? .idle : .paused)
    }

    @objc private func onScreensDidSleep() {
        screenAsleep = true
        activeCall?.cancel()
    }

    @objc private func onScreensDidWake() {
        screenAsleep = false
        if screenLocked && autoUnlockEnabled && cachedLockPassword != nil {
            startLockScreenLoop(initialDelaySec: 0.30)
        }
    }

    @objc private func onSystemWillSleep() {
        screenAsleep = true
        activeCall?.cancel()
        workQueue.async { [weak self] in
            guard let self = self else { return }
            _ = CancellableIpcCall().call(op: .release, user: self.currentUser, timeoutMs: 1000)
        }
    }

    @objc private func onSystemDidWake() {
        workQueue.asyncAfter(deadline: .now() + 0.35) { [weak self] in
            guard let self = self else { return }
            if !self.screenLocked && !self.isVerifying && !self.isEnrolling {
                _ = CancellableIpcCall().call(op: .prewarm, user: self.currentUser, timeoutMs: 5000)
            }
        }
    }

    private func emitLockFeedback(pattern: UInt32, soundName: String) {
        guard lockFeedbackEnabled else { return }
        DispatchQueue.main.async {
            NSSound(named: NSSound.Name(soundName))?.play()
        }
        _ = CancellableIpcCall().call(op: .hidBlink, user: currentUser, timeoutMs: pattern)
    }

    private func startLockScreenLoop(initialDelaySec: Double) {
        workQueue.asyncAfter(deadline: .now() + initialDelaySec) { [weak self] in
            guard let self = self else { return }
            while self.screenLocked && !self.screenAsleep && self.autoUnlockEnabled {
                guard let pw = self.cachedLockPassword else { break }
                let call = CancellableIpcCall()
                self.activeCall = call
                let tmo: UInt32 = 25000 | (self.lockFeedbackEnabled ? kVerifyFlagLed : 0)
                let reply = call.call(op: .verify, user: self.currentUser, timeoutMs: tmo)
                self.activeCall = nil
                if !self.screenLocked || self.screenAsleep { break }

                if reply.status == .ok {
                    KeyInjector.unlockWithPassword(pw, preEncodedPairs: self.cachedLockHidPairs,
                                                   user: self.currentUser, wakeShift: true)
                    Thread.sleep(forTimeInterval: 1.2)
                } else if reply.status == .noMatch {
                    Thread.sleep(forTimeInterval: 0.15)
                } else if reply.status == .lockedOut {
                    Thread.sleep(forTimeInterval: 3.0)
                } else if reply.status == .notEnrolled || reply.status == .error {
                    Thread.sleep(forTimeInterval: 2.0)
                } else {
                    Thread.sleep(forTimeInterval: 0.1)
                }
            }
        }
    }

    // MARK: SecurityAgent Watcher

    private func startPolling() {
        let timer = DispatchSource.makeTimerSource(queue: pollQueue)
        timer.schedule(deadline: .now() + 1.0, repeating: .milliseconds(450))
        timer.setEventHandler { [weak self] in
            self?.checkSecurityAgentWindows()
            self?.checkSavedAppPasswordFields()
        }
        timer.resume()
        pollTimer = timer
    }

    // MARK: Auto-Prompt on Saved App Password Fields (e.g. 1Password, Bitwarden)

    private func isFocusedElementSecureTextField(pid: pid_t, debugTag: String? = nil) -> Bool {
        let appEl = AXUIElementCreateApplication(pid)
        // Enable Chromium/Electron accessibility tree once per process (1Password 8, Bitwarden, etc.)
        if !axEnabledPids.contains(pid) {
            AXUIElementSetAttributeValue(appEl, "AXManualAccessibility" as CFString, kCFBooleanTrue)
            AXUIElementSetAttributeValue(appEl, "AXEnhancedUserInterface" as CFString, kCFBooleanTrue)
            axEnabledPids.insert(pid)
        }

        var focusedVal: CFTypeRef?
        var err = AXUIElementCopyAttributeValue(appEl, kAXFocusedUIElementAttribute as CFString, &focusedVal)
        if err != .success || focusedVal == nil {
            let sys = AXUIElementCreateSystemWide()
            err = AXUIElementCopyAttributeValue(sys, kAXFocusedUIElementAttribute as CFString, &focusedVal)
        }
        guard err == .success, let rawEl = focusedVal else {
            if let tag = debugTag {
                let diag = "\(tag) pid=\(pid) focusedErr=\(err.rawValue)"
                if diag != lastAutoAppDiag {
                    lastAutoAppDiag = diag
                    fputs("FphandlerUI: autoApp \(diag)\n", stderr)
                    fflush(stderr)
                }
            }
            return false
        }
        let el = rawEl as! AXUIElement

        // Verify element belongs to the expected PID
        var elPid: pid_t = 0
        if AXUIElementGetPid(el, &elPid) == .success && elPid != pid {
            return false
        }

        var roleVal: CFTypeRef?
        var subroleVal: CFTypeRef?
        var descVal: CFTypeRef?
        _ = AXUIElementCopyAttributeValue(el, kAXRoleAttribute as CFString, &roleVal)
        _ = AXUIElementCopyAttributeValue(el, kAXSubroleAttribute as CFString, &subroleVal)
        _ = AXUIElementCopyAttributeValue(el, kAXRoleDescriptionAttribute as CFString, &descVal)

        let role = (roleVal as? String) ?? ""
        let subrole = (subroleVal as? String) ?? ""
        let roleDesc = ((descVal as? String) ?? "").lowercased()

        let isSecure = (subrole == (kAXSecureTextFieldSubrole as String)) ||
                       (role == (kAXSecureTextFieldSubrole as String)) ||
                       (role == (kAXTextFieldRole as String) &&
                        (roleDesc.contains("secure") || roleDesc.contains("password") || roleDesc.contains("parola")))

        if let tag = debugTag {
            let diag = "\(tag) pid=\(pid) role=\(role) subrole=\(subrole) desc=\(roleDesc) isSecure=\(isSecure)"
            if diag != lastAutoAppDiag {
                lastAutoAppDiag = diag
                fputs("FphandlerUI: autoApp \(diag)\n", stderr)
                fflush(stderr)
            }
        }

        if isSecure {
            var enabledVal: CFTypeRef?
            if AXUIElementCopyAttributeValue(el, kAXEnabledAttribute as CFString, &enabledVal) == .success,
               let enabled = enabledVal as? Bool, !enabled {
                return false
            }
            return true
        }
        return false
    }

    private func checkSavedAppPasswordFields() {
        guard autoUnlockEnabled, autoAppFillEnabled, !screenLocked, !screenAsleep, !isEnrolling else {
            autoAppFieldHandled = false
            return
        }

        let frontApp = NSWorkspace.shared.frontmostApplication
        let matched = KeychainStore.matchingAppProfile(for: frontApp)
        guard let profile = matched else {
            if activeAutoAppPid != nil {
                activeAutoAppPid = nil
                activeCall?.cancel()
            }
            autoAppFieldHandled = false
            return
        }

        if !KeyInjector.isAccessibilityTrusted(prompt: false) {
            let diag = "\(profile.name) axTrusted=false"
            if diag != lastAutoAppDiag {
                lastAutoAppDiag = diag
                fputs("FphandlerUI: autoApp \(diag)\n", stderr)
                fflush(stderr)
            }
            return
        }

        let frontPid = frontApp?.processIdentifier ?? 0
        let onSecureField = (frontPid > 0) ? isFocusedElementSecureTextField(pid: frontPid, debugTag: profile.name) : false

        if let activePid = activeAutoAppPid {
            if frontPid != activePid || !onSecureField {
                activeAutoAppPid = nil
                activeCall?.cancel()
            }
            return
        }

        if !onSecureField {
            autoAppFieldHandled = false
            return
        }

        guard !isVerifying, !autoAppFieldHandled else { return }
        autoAppFieldHandled = true
        triggerAutoAppFill(profile: profile, pid: frontPid)
    }

    private func triggerAutoAppFill(profile: KeychainStore.AppProfile, pid: pid_t) {
        isVerifying = true
        activeAutoAppPid = pid
        hudController.setQuickFillTitle("Quick Fill (\(profile.name))")
        updateIcon(state: .waiting)
        setLastEvent("\(profile.name): Touch the sensor...")

        workQueue.async { [weak self] in
            guard let self = self else { return }
            let call = CancellableIpcCall()
            self.activeCall = call
            let tmo: UInt32 = 15000
                | (self.lockFeedbackEnabled ? kVerifyFlagLed : 0)
                | (self.hudEnabled ? (kVerifyFlagHud | hudCtxBits(kHudCtxQuickFill)) : 0)
            let reply = call.call(op: .verify, user: self.currentUser, timeoutMs: tmo)
            self.activeCall = nil
            self.activeAutoAppPid = nil
            self.isVerifying = false

            if reply.status == .ok {
                // Re-verify target app & password field are still focused before typing!
                let curPid = NSWorkspace.shared.frontmostApplication?.processIdentifier ?? 0
                let stillSecure = (curPid == pid) && self.isFocusedElementSecureTextField(pid: pid)
                if stillSecure, let pw = KeychainStore.loadAppPassword(bundleID: profile.bundleID) {
                    KeyInjector.unlockWithPassword(pw, user: self.currentUser, wakeShift: false)
                    self.setLastEvent("Unlocked \(profile.name) (\(reply.detail))")
                } else {
                    self.setLastEvent("Target password field closed")
                }
            } else if reply.status == .noMatch {
                self.setLastEvent("\(profile.name): Not recognized")
            } else if reply.status == .lockedOut {
                self.setLastEvent("\(profile.name): Sensor locked out")
            } else {
                self.setLastEvent("\(profile.name): Cancelled / timed out")
            }
            self.updateIcon(state: self.autoUnlockEnabled ? .idle : .paused)
        }
    }

    private func checkSecurityAgentWindows() {
        guard autoUnlockEnabled, !nativeAuthPluginActive, !screenLocked, !screenAsleep, !isEnrolling else { return }
        guard let list = CGWindowListCopyWindowInfo([.optionOnScreenOnly, .excludeDesktopElements], kCGNullWindowID) as? [[String: Any]] else {
            return
        }

        var currentIDs = Set<Int>()
        for win in list {
            guard let owner = win[kCGWindowOwnerName as String] as? String,
                  owner == "SecurityAgent",
                  let winID = win[kCGWindowNumber as String] as? Int else {
                continue
            }
            if let bounds = win[kCGWindowBounds as String] as? [String: Any],
               let w = bounds["Width"] as? Double,
               let h = bounds["Height"] as? Double,
               w > 180 && h > 100 {
                currentIDs.insert(winID)
            }
        }

        handledSecurityWindowIDs = handledSecurityWindowIDs.intersection(currentIDs)
        if let activeID = activeSecurityWindowID, !currentIDs.contains(activeID) {
            activeSecurityWindowID = nil
            activeCall?.cancel()
        }

        guard let targetID = currentIDs.subtracting(handledSecurityWindowIDs).first else {
            return
        }
        guard !isVerifying else { return }
        guard KeychainStore.hasPassword() else {
            return
        }

        handledSecurityWindowIDs.insert(targetID)
        triggerSecurityAgentVerify(windowID: targetID)
    }

    private func triggerSecurityAgentVerify(windowID: Int) {
        isVerifying = true
        activeSecurityWindowID = windowID
        updateIcon(state: .waiting)
        setLastEvent("Admin prompt: Touch the sensor...")

        workQueue.async { [weak self] in
            guard let self = self else { return }
            let call = CancellableIpcCall()
            self.activeCall = call
            let tmo: UInt32 = 15000
                | (self.lockFeedbackEnabled ? kVerifyFlagLed : 0)
                | (self.hudEnabled ? (kVerifyFlagHud | hudCtxBits(kHudCtxAdmin)) : 0)
            let reply = call.call(op: .verify, user: self.currentUser, timeoutMs: tmo)
            self.activeCall = nil
            self.activeSecurityWindowID = nil
            self.isVerifying = false

            if reply.status == .ok {
                let stillOpen = self.isWindowStillVisible(windowID)
                if stillOpen, let pw = KeychainStore.loadPassword() {
                    KeyInjector.unlockWithPassword(pw, user: self.currentUser, wakeShift: false)
                    self.setLastEvent("Approved (\(reply.detail))")
                } else {
                    self.setLastEvent("Dialog closed")
                }
            } else if reply.status == .noMatch {
                self.setLastEvent("Fingerprint did not match")
            } else if reply.status == .lockedOut {
                self.setLastEvent("Sensor locked out (enter password)")
            } else {
                self.setLastEvent("Timed out / cancelled")
            }
            self.updateIcon(state: self.autoUnlockEnabled ? .idle : .paused)
        }
    }

    private func isWindowStillVisible(_ targetID: Int) -> Bool {
        guard let list = CGWindowListCopyWindowInfo([.optionOnScreenOnly, .excludeDesktopElements], kCGNullWindowID) as? [[String: Any]] else {
            return false
        }
        return list.contains { ($0[kCGWindowNumber as String] as? Int) == targetID }
    }

    // MARK: Menu Actions

    @objc private func onAddFingerprint() {
        guard !isEnrolling && !isVerifying else { return }
        isEnrolling = true

        authenticateOwner(reason: "Authenticate to enroll a new fingerprint") { [weak self] ok in
            guard let self = self else { return }
            guard ok else {
                self.isEnrolling = false
                return
            }
            self.showAddFingerprintDialog()
        }
    }

    private func sanitizeFingerName(_ raw: String) -> String {
        let trimmed = raw.trimmingCharacters(in: .whitespacesAndNewlines)
        let allowed = CharacterSet(charactersIn: "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-_")
        let replaced = trimmed.replacingOccurrences(of: " ", with: "-")
        let filtered = replaced.unicodeScalars.filter { allowed.contains($0) }
        return String(String.UnicodeScalarView(filtered).prefix(48))
    }

    private func showAddFingerprintDialog() {
        NSApp.activate(ignoringOtherApps: true)
        let presets = ["right-index", "left-index", "right-thumb", "left-thumb", "right-middle", "left-middle"]
        let defaultName = presets.first(where: { !enrolledFingers.contains($0) }) ?? "finger-\(enrolledFingers.count + 1)"

        let alert = NSAlert()
        alert.messageText = "Add Fingerprint"
        alert.informativeText = "Choose or enter a name for this finger. You will then complete 12 guided touches covering the center, tip, lower pad, and edges."
        alert.addButton(withTitle: "Start")
        alert.addButton(withTitle: "Cancel")

        let combo = NSComboBox(frame: NSRect(x: 0, y: 0, width: 260, height: 26))
        combo.addItems(withObjectValues: presets)
        combo.stringValue = defaultName
        alert.accessoryView = combo
        alert.window.initialFirstResponder = combo

        guard alert.runModal() == .alertFirstButtonReturn else {
            isEnrolling = false
            return
        }

        let name = sanitizeFingerName(combo.stringValue)
        guard !name.isEmpty else {
            isEnrolling = false
            setLastEvent("Invalid finger name")
            return
        }

        let ctrl = EnrollWindowController(fingerName: name, totalViews: 12) { [weak self] success in
            guard let self = self else { return }
            self.isEnrolling = false
            self.setLastEvent(success ? "Enrolled '\(name)'" : "Enrollment not completed")
            self.refreshDaemonStatus()
        }
        enrollController = ctrl
        ctrl.start(user: currentUser, finger: name, views: 12, queue: workQueue)
    }

    @objc private func onDeleteFingerprint(_ sender: NSMenuItem) {
        guard let name = sender.representedObject as? String, !isEnrolling else { return }
        isEnrolling = true
        authenticateOwner(reason: "Authenticate to delete fingerprint '\(name)'") { [weak self] ok in
            guard let self = self else { return }
            guard ok else {
                self.isEnrolling = false
                return
            }
            NSApp.activate(ignoringOtherApps: true)
            let confirm = NSAlert()
            confirm.messageText = "Delete Fingerprint"
            confirm.informativeText = "'\(name)' will be permanently deleted. Are you sure?"
            confirm.alertStyle = .warning
            confirm.addButton(withTitle: "Delete")
            confirm.addButton(withTitle: "Cancel")
            guard confirm.runModal() == .alertFirstButtonReturn else {
                self.isEnrolling = false
                return
            }

            self.workQueue.async {
                let r = CancellableIpcCall().call(op: .delete, user: self.currentUser, arg: name, timeoutMs: 3000)
                DispatchQueue.main.async {
                    self.isEnrolling = false
                    self.setLastEvent(r.status == .ok ? "Deleted '\(name)'" : "Delete failed")
                    self.refreshDaemonStatus()
                }
            }
        }
    }

    @objc private func onAddAppPassword() {
        guard !isEnrolling && !isVerifying else { return }
        isEnrolling = true
        authenticateOwner(reason: "Authenticate to save an app password in Keychain") { [weak self] ok in
            guard let self = self else { return }
            self.isEnrolling = false
            guard ok else { return }
            self.showAddAppPasswordDialog()
        }
    }

    private func showAddAppPasswordDialog() {
        NSApp.activate(ignoringOtherApps: true)
        var options: [(String, String)] = [
            ("1Password", "com.1password.1password"),
            ("Bitwarden", "com.bitwarden.desktop"),
            ("KeePassXC", "org.keepassxc.keepassxc"),
            ("Google Chrome", "com.google.Chrome"),
            ("Safari", "com.apple.Safari"),
            ("Brave Browser", "com.brave.Browser"),
        ]
        var seen = Set(options.map { $0.1 })
        for app in NSWorkspace.shared.runningApplications where app.activationPolicy == .regular {
            if let bid = app.bundleIdentifier, let name = app.localizedName, !seen.contains(bid) {
                seen.insert(bid)
                options.append((name, bid))
            }
        }

        let alert = NSAlert()
        alert.messageText = "Add App Password (⌥⌘F)"
        alert.informativeText = "Choose an application and enter its password (stored encrypted in your macOS Login Keychain). Pressing Option+Command+F while that app is focused will verify your fingerprint and fill this password automatically."
        alert.addButton(withTitle: "Save")
        alert.addButton(withTitle: "Cancel")

        let accessory = NSView(frame: NSRect(x: 0, y: 0, width: 320, height: 66))
        let popup = NSPopUpButton(frame: NSRect(x: 0, y: 38, width: 320, height: 26), pullsDown: false)
        for (name, bid) in options {
            popup.addItem(withTitle: "\(name)  (\(bid))")
        }
        accessory.addSubview(popup)

        let field = NSSecureTextField(frame: NSRect(x: 0, y: 4, width: 320, height: 24))
        field.placeholderString = "App password (supports up to 256 chars)"
        accessory.addSubview(field)

        alert.accessoryView = accessory
        alert.window.initialFirstResponder = field

        if alert.runModal() == .alertFirstButtonReturn {
            let idx = popup.indexOfSelectedItem
            let pw = field.stringValue
            guard idx >= 0, idx < options.count, !pw.isEmpty else { return }
            let (name, bid) = options[idx]
            let st = KeychainStore.saveAppPassword(name: name, bundleID: bid, password: pw)
            if st == errSecSuccess {
                setLastEvent("Saved '\(name)' password to Keychain")
            } else {
                setLastEvent("Keychain error (\(st))")
            }
            refreshMenuCapabilityItems()
        }
    }

    @objc private func onDeleteAppPassword(_ sender: NSMenuItem) {
        guard let bid = sender.representedObject as? String else { return }
        KeychainStore.deleteAppPassword(bundleID: bid)
        setLastEvent("Removed app password (\(bid))")
        refreshMenuCapabilityItems()
    }

    @objc private func onQuickFillHotkey() {
        guard !screenLocked && !screenAsleep && !isVerifying && !isEnrolling else { return }
        let frontApp = NSWorkspace.shared.frontmostApplication
        let matchedProfile = KeychainStore.matchingAppProfile(for: frontApp)
        if matchedProfile == nil && !KeychainStore.hasPassword() {
            setLastEvent("Set your Keychain password first for Quick Fill")
            return
        }

        let targetLabel = matchedProfile?.name ?? "macOS"
        hudController.setQuickFillTitle(matchedProfile != nil ? "Quick Fill (\(targetLabel))" : nil)
        isVerifying = true
        updateIcon(state: .waiting)
        setLastEvent("Quick Fill (\(targetLabel)): Touch the sensor...")

        workQueue.async { [weak self] in
            guard let self = self else { return }
            let call = CancellableIpcCall()
            self.activeCall = call
            let tmo: UInt32 = 12000
                | (self.lockFeedbackEnabled ? kVerifyFlagLed : 0)
                | (self.hudEnabled ? (kVerifyFlagHud | hudCtxBits(kHudCtxQuickFill)) : 0)
            let reply = call.call(op: .verify, user: self.currentUser, timeoutMs: tmo)
            self.activeCall = nil
            self.isVerifying = false

            if reply.status == .ok {
                let pw: String? = matchedProfile != nil
                    ? KeychainStore.loadAppPassword(bundleID: matchedProfile!.bundleID)
                    : KeychainStore.loadPassword()
                if let pw = pw {
                    KeyInjector.unlockWithPassword(pw, user: self.currentUser, wakeShift: false)
                    self.setLastEvent("Filled \(targetLabel) (\(reply.detail))")
                } else {
                    self.setLastEvent("Keychain password unavailable for \(targetLabel)")
                }
            } else if reply.status == .noMatch {
                self.setLastEvent("Quick Fill: Not recognized")
            } else if reply.status == .lockedOut {
                self.setLastEvent("Quick Fill: Sensor locked out")
            } else {
                self.setLastEvent("Quick Fill: Cancelled / timed out")
            }
            self.updateIcon(state: self.autoUnlockEnabled ? .idle : .paused)
        }
    }

    @objc private func onTestVerify() {
        guard !isVerifying && !isEnrolling else { return }
        isVerifying = true
        updateIcon(state: .waiting)
        setLastEvent("Test: Touch the sensor...")

        workQueue.async { [weak self] in
            guard let self = self else { return }
            let call = CancellableIpcCall()
            self.activeCall = call
            let tmo: UInt32 = 10000
                | (self.lockFeedbackEnabled ? kVerifyFlagLed : 0)
                | (self.hudEnabled ? (kVerifyFlagHud | hudCtxBits(kHudCtxTest)) : 0)
            let reply = call.call(op: .verify, user: self.currentUser, timeoutMs: tmo)
            self.activeCall = nil
            self.isVerifying = false

            switch reply.status {
            case .ok: self.setLastEvent("Test PASSED (\(reply.detail))")
            case .noMatch: self.setLastEvent("Test: Not recognized")
            case .notEnrolled: self.setLastEvent("Test: No fingerprints enrolled")
            case .lockedOut: self.setLastEvent("Test: Sensor locked out")
            case .timeout: self.setLastEvent("Test: Timed out")
            default: self.setLastEvent("Test: Error / daemon offline")
            }
            self.refreshDaemonStatus()
        }
    }

    @objc private func onToggleAutoUnlock() {
        autoUnlockEnabled.toggle()
        UserDefaults.standard.set(autoUnlockEnabled, forKey: defaultsAutoKey)
        if !autoUnlockEnabled {
            activeCall?.cancel()
        }
        refreshMenuCapabilityItems()
        updateIcon(state: autoUnlockEnabled ? .idle : .paused)
        setLastEvent(autoUnlockEnabled ? "Auto-unlock enabled" : "Auto-unlock paused")
    }

    @objc private func onToggleAutoAppFill() {
        autoAppFillEnabled.toggle()
        UserDefaults.standard.set(autoAppFillEnabled, forKey: defaultsAutoAppFillKey)
        if !autoAppFillEnabled && activeAutoAppPid != nil {
            activeAutoAppPid = nil
            activeCall?.cancel()
        }
        refreshMenuCapabilityItems()
        setLastEvent(autoAppFillEnabled ? "Auto-prompt on app password fields enabled" : "Auto-prompt on app password fields disabled")
    }

    @objc private func onToggleLockFeedback() {
        lockFeedbackEnabled.toggle()
        UserDefaults.standard.set(lockFeedbackEnabled, forKey: defaultsFeedbackKey)
        refreshMenuCapabilityItems()
        setLastEvent(lockFeedbackEnabled ? "LED & sound feedback enabled" : "LED & sound feedback disabled")
    }

    @objc private func onToggleHud() {
        hudEnabled.toggle()
        UserDefaults.standard.set(hudEnabled, forKey: defaultsHudKey)
        refreshMenuCapabilityItems()
        setLastEvent(hudEnabled ? "Touch ID HUD enabled" : "Touch ID HUD disabled")
    }

    @objc private func onSetPassword() {
        NSApp.activate(ignoringOtherApps: true)
        let alert = NSAlert()
        alert.messageText = "Set Keychain Password"
        alert.informativeText = "Your macOS account password is stored encrypted inside your macOS Login Keychain only. It is used after fingerprint verification for Lock Screen unlock, Quick Fill, and fallback admin dialogs."
        alert.addButton(withTitle: "Save")
        alert.addButton(withTitle: "Cancel")

        let field = NSSecureTextField(frame: NSRect(x: 0, y: 0, width: 260, height: 24))
        field.placeholderString = "macOS account password"
        alert.accessoryView = field
        alert.window.initialFirstResponder = field

        if alert.runModal() == .alertFirstButtonReturn {
            let pw = field.stringValue
            guard !pw.isEmpty else { return }
            let st = KeychainStore.save(password: pw)
            if st == errSecSuccess {
                setLastEvent("Password saved to Keychain")
            } else {
                setLastEvent("Keychain error (\(st))")
            }
            refreshMenuCapabilityItems()
        }
    }

    @objc private func onClearPassword() {
        KeychainStore.delete()
        cachedLockPassword = nil
        setLastEvent("Keychain password removed")
        refreshMenuCapabilityItems()
    }

    @objc private func onRequestAccessibility() {
        _ = KeyInjector.isAccessibilityTrusted(prompt: true)
        if let url = URL(string: "x-apple.systempreferences:com.apple.preference.security?Privacy_Accessibility") {
            NSWorkspace.shared.open(url)
        }
        DispatchQueue.main.asyncAfter(deadline: .now() + 2.0) {
            self.refreshMenuCapabilityItems()
        }
    }

    @objc private func onRefresh() {
        checkNativeAuthPlugin()
        refreshDaemonStatus()
    }

    @objc private func onQuit() {
        NSApp.terminate(nil)
    }
}

// MARK: - Entry Point

@main
struct FphandlerUIMain {
    static func main() {
        let app = NSApplication.shared
        app.setActivationPolicy(.accessory)
        let delegate = AppDelegate()
        app.delegate = delegate
        app.run()
    }
}
