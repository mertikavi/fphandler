// SPDX-License-Identifier: LGPL-2.1-or-later
// FphandlerUI: Menu bar status, native fingerprint enrollment/management,
// and automatic SecurityAgent / Lock Screen unlock helper.

import AppKit
import ApplicationServices
import Carbon.HIToolbox
import Darwin
import Foundation
import LocalAuthentication
import Security

// MARK: - Daemon IPC Client (matches src/ipc/fp_ipc.h, magic "FPH2")

private let kSocketPath = "/var/run/fphandler.sock"
private let kIpcMagic: UInt32 = 0x46504832 // "FPH2"
private let kVerifyFlagLed: UInt32 = 0x80000000

private enum FpOp: UInt32 {
    case ping     = 1
    case verify   = 2
    case status   = 3
    case list     = 4
    case delete   = 5
    case enroll   = 6
    case hidType  = 7
    case hidBlink = 8
    case prewarm  = 9
    case release  = 10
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
        let keyCount = UInt32(min(64, pairs.count / 2))
        guard keyCount > 0 else { return FpReply(status: .error, detail: "") }
        let flags = keyCount | (wakeShift ? 0x100 : 0)
        let sock = connectAndSendRaw(op: .hidType, user: user, rawArg: pairs, timeoutMs: flags, recvTimeoutSec: 8)
        guard sock >= 0 else { return FpReply(status: .error, detail: "") }
        defer { closeSocket(sock) }
        return readReply(sock) ?? FpReply(status: .error, detail: "")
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
        let realMs = timeoutMs & ~kVerifyFlagLed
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
    private let actionButton = NSButton(title: "İptal", target: nil, action: nil)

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
        win.title = "Yeni Parmak İzi Ekle"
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
        titleLabel.stringValue = "Parmak: \(fingerName)"
        content.addSubview(titleLabel)

        guideLabel.frame = NSRect(x: 20, y: 118, width: 380, height: 30)
        guideLabel.alignment = .center
        guideLabel.font = .systemFont(ofSize: 13, weight: .medium)
        guideLabel.textColor = .labelColor
        guideLabel.stringValue = "Sensör hazırlanıyor..."
        content.addSubview(guideLabel)

        statusLabel.frame = NSRect(x: 20, y: 90, width: 380, height: 24)
        statusLabel.alignment = .center
        statusLabel.font = .systemFont(ofSize: 12)
        statusLabel.textColor = .secondaryLabelColor
        statusLabel.stringValue = "Her adımda parmağınızı hafif kaydırarak tüm yüzeyi tanıtın."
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
        case 1...4: return "Parmağınızın ORTASINI düz şekilde dokundurun"
        case 5...6: return "Parmağınızı hafif YUKARI (uç kısmına) kaydırın"
        case 7...8: return "Parmağınızı hafif AŞAĞI (alt kısmına) kaydırın"
        case 9:     return "Parmağınızın SOL yan kenarını dokundurun"
        case 10:    return "Parmağınızın SAĞ yan kenarını dokundurun"
        default:    return "Günlük kullanımdaki gibi hafif AÇILI dokundurun"
        }
    }

    private func handleProgress(_ msg: FpReply) {
        let (cur, tot) = parseStep(msg.detail)
        progressBar.maxValue = Double(tot)
        switch msg.status {
        case .enrollTouch:
            progressBar.doubleValue = Double(max(0, cur - 1))
            iconView.contentTintColor = .systemBlue
            guideLabel.stringValue = "Adım \(cur)/\(tot): \(guidanceText(step: cur, total: tot))"
            statusLabel.stringValue = "Parmağınızı sensöre sabitçe bastırın..."
        case .enrollLift:
            progressBar.doubleValue = Double(cur)
            iconView.contentTintColor = .systemGreen
            guideLabel.stringValue = "Harika! (\(cur)/\(tot))"
            statusLabel.stringValue = "Parmağınızı sensörden kaldırın..."
        case .enrollRetry:
            iconView.contentTintColor = .systemOrange
            guideLabel.stringValue = "Düşük kalite — tekrar deneyin"
            statusLabel.stringValue = "Parmağınızı kaldırıp sensörü kaplayacak şekilde bastırın."
        case .enrollShift:
            iconView.contentTintColor = .systemOrange
            guideLabel.stringValue = "Aynı nokta tekrarlandı (\(cur)/\(tot))"
            statusLabel.stringValue = "Kaldırıp parmağınızı 2–3 mm farklı bir yöne kaydırın!"
        default:
            break
        }
    }

    private func handleFinal(_ reply: FpReply, finger: String) {
        activeCall = nil
        finished = true
        actionButton.title = "Tamam"
        if reply.status == .ok {
            progressBar.doubleValue = progressBar.maxValue
            iconView.contentTintColor = .systemGreen
            guideLabel.stringValue = "'\(finger)' başarıyla kaydedildi ✓"
            statusLabel.stringValue = "Kullandıkça sistem yeni açıları da otomatik öğrenecek."
            onComplete(true)
        } else if reply.status == .timeout {
            iconView.contentTintColor = .systemRed
            guideLabel.stringValue = "Zaman aşımı veya iptal edildi."
            statusLabel.stringValue = ""
            onComplete(false)
        } else {
            iconView.contentTintColor = .systemRed
            guideLabel.stringValue = "Kayıt başarısız oldu (sensör/daemon hatası)."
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

// MARK: - Main App Delegate

private final class AppDelegate: NSObject, NSApplicationDelegate {
    private var statusItem: NSStatusItem!
    private var statusLineItem: NSMenuItem!
    private var lastEventItem: NSMenuItem!
    private var fingersRootItem: NSMenuItem!
    private var fingersSubmenu: NSMenu!
    private var autoUnlockItem: NSMenuItem!
    private var lockFeedbackItem: NSMenuItem!
    private var keychainSetItem: NSMenuItem!
    private var keychainClearItem: NSMenuItem!
    private var accessibilityItem: NSMenuItem!
    private var enrollController: EnrollWindowController?

    private let workQueue = DispatchQueue(label: "com.fphandler.ui.worker")
    private let pollQueue = DispatchQueue(label: "com.fphandler.ui.poll")
    private var pollTimer: DispatchSourceTimer?

    private var autoUnlockEnabled = true
    private var lockFeedbackEnabled = true
    private var screenLocked = false
    private var screenAsleep = false
    private var isVerifying = false
    private var isEnrolling = false
    private var activeCall: CancellableIpcCall?
    private var activeSecurityWindowID: Int?
    private var handledSecurityWindowIDs = Set<Int>()
    private var cachedLockPassword: String?
    private var cachedLockHidPairs: [UInt8]?
    private var enrolledFingers: [String] = []

    private let currentUser = NSUserName()
    private let defaultsAutoKey = "AutoUnlockEnabled"
    private let defaultsFeedbackKey = "LockFeedbackEnabled"

    func applicationDidFinishLaunching(_ notification: Notification) {
        if UserDefaults.standard.object(forKey: defaultsAutoKey) != nil {
            autoUnlockEnabled = UserDefaults.standard.bool(forKey: defaultsAutoKey)
        }
        if UserDefaults.standard.object(forKey: defaultsFeedbackKey) != nil {
            lockFeedbackEnabled = UserDefaults.standard.bool(forKey: defaultsFeedbackKey)
        }
        setupStatusBar()
        subscribeNotifications()
        startPolling()
        refreshDaemonStatus()
    }

    func applicationWillTerminate(_ notification: Notification) {
        activeCall?.cancel()
        pollTimer?.cancel()
        cachedLockPassword = nil
    }

    // MARK: UI Setup

    private func setupStatusBar() {
        statusItem = NSStatusBar.system.statusItem(withLength: NSStatusItem.squareLength)
        updateIcon(state: .idle)

        let menu = NSMenu()
        statusLineItem = NSMenuItem(title: "Durum kontrol ediliyor...", action: nil, keyEquivalent: "")
        statusLineItem.isEnabled = false
        menu.addItem(statusLineItem)

        lastEventItem = NSMenuItem(title: "Hazır", action: nil, keyEquivalent: "")
        lastEventItem.isEnabled = false
        menu.addItem(lastEventItem)

        menu.addItem(NSMenuItem.separator())

        let addFingerItem = NSMenuItem(title: "Yeni Parmak İzi Ekle...", action: #selector(onAddFingerprint), keyEquivalent: "n")
        addFingerItem.target = self
        menu.addItem(addFingerItem)

        fingersRootItem = NSMenuItem(title: "Kayıtlı Parmaklar", action: nil, keyEquivalent: "")
        fingersSubmenu = NSMenu(title: "Kayıtlı Parmaklar")
        fingersRootItem.submenu = fingersSubmenu
        menu.addItem(fingersRootItem)

        let testItem = NSMenuItem(title: "Parmak İzini Şimdi Test Et", action: #selector(onTestVerify), keyEquivalent: "t")
        testItem.target = self
        menu.addItem(testItem)

        menu.addItem(NSMenuItem.separator())

        autoUnlockItem = NSMenuItem(title: "Yönetici & Kilit Ekranı Otomatik Açma", action: #selector(onToggleAutoUnlock), keyEquivalent: "a")
        autoUnlockItem.target = self
        autoUnlockItem.state = autoUnlockEnabled ? .on : .off
        menu.addItem(autoUnlockItem)

        lockFeedbackItem = NSMenuItem(title: "Caps Lock LED & Ses Geri Bildirimi", action: #selector(onToggleLockFeedback), keyEquivalent: "")
        lockFeedbackItem.target = self
        lockFeedbackItem.state = lockFeedbackEnabled ? .on : .off
        menu.addItem(lockFeedbackItem)

        keychainSetItem = NSMenuItem(title: "Keychain Şifresini Ayarla...", action: #selector(onSetPassword), keyEquivalent: "")
        keychainSetItem.target = self
        menu.addItem(keychainSetItem)

        keychainClearItem = NSMenuItem(title: "Keychain Şifresini Sil", action: #selector(onClearPassword), keyEquivalent: "")
        keychainClearItem.target = self
        menu.addItem(keychainClearItem)

        accessibilityItem = NSMenuItem(title: "Erişilebilirlik (Accessibility) İzni Ver...", action: #selector(onRequestAccessibility), keyEquivalent: "")
        accessibilityItem.target = self
        menu.addItem(accessibilityItem)

        menu.addItem(NSMenuItem.separator())

        let refreshItem = NSMenuItem(title: "Durumu Yenile", action: #selector(onRefresh), keyEquivalent: "r")
        refreshItem.target = self
        menu.addItem(refreshItem)

        let quitItem = NSMenuItem(title: "Çıkış", action: #selector(onQuit), keyEquivalent: "q")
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
            self.keychainSetItem.title = hasPw ? "Keychain Şifresini Güncelle ✓" : "Keychain Şifresini Ayarla..."
            self.keychainClearItem.isHidden = !hasPw
            self.accessibilityItem.title = axOk ? "Erişilebilirlik İzni: Verildi ✓" : "Erişilebilirlik İzni Gerekli..."
            self.autoUnlockItem.state = self.autoUnlockEnabled ? .on : .off
            self.lockFeedbackItem.state = self.lockFeedbackEnabled ? .on : .off
        }
    }

    private func rebuildFingersSubmenu(_ names: [String]) {
        DispatchQueue.main.async {
            self.enrolledFingers = names
            self.fingersSubmenu.removeAllItems()
            self.fingersRootItem.title = "Kayıtlı Parmaklar (\(names.count))"
            if names.isEmpty {
                let empty = NSMenuItem(title: "Henüz kayıtlı parmak yok", action: nil, keyEquivalent: "")
                empty.isEnabled = false
                self.fingersSubmenu.addItem(empty)
                return
            }
            for name in names {
                let item = NSMenuItem(title: name, action: nil, keyEquivalent: "")
                let sub = NSMenu()
                let del = NSMenuItem(title: "'\(name)' Parmağını Sil...", action: #selector(self.onDeleteFingerprint(_:)), keyEquivalent: "")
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
                    self.statusLineItem.title = "Sensör: Hazır (\(names.count) parmak kayıtlı)"
                    self.updateIcon(state: self.autoUnlockEnabled ? .idle : .paused)
                case .notEnrolled:
                    self.statusLineItem.title = "Sensör: Kayıtlı parmak izi yok"
                    self.updateIcon(state: .warning)
                case .lockedOut:
                    self.statusLineItem.title = "Sensör: Çok fazla hatalı deneme (kilitli)"
                    self.updateIcon(state: .warning)
                case .denied:
                    self.statusLineItem.title = "Sensör: Yetki hatası"
                    self.updateIcon(state: .warning)
                default:
                    self.statusLineItem.title = "Daemon (fphandlerd) çalışmıyor"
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
        setLastEvent("Ekran kilidi açıldı")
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
        }
        timer.resume()
        pollTimer = timer
    }

    private func checkSecurityAgentWindows() {
        guard autoUnlockEnabled, !screenLocked, !screenAsleep, !isEnrolling else { return }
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
        setLastEvent("Yönetici onayı: Parmağınızı dokundurun...")

        workQueue.async { [weak self] in
            guard let self = self else { return }
            let call = CancellableIpcCall()
            self.activeCall = call
            let tmo: UInt32 = 15000 | (self.lockFeedbackEnabled ? kVerifyFlagLed : 0)
            let reply = call.call(op: .verify, user: self.currentUser, timeoutMs: tmo)
            self.activeCall = nil
            self.activeSecurityWindowID = nil
            self.isVerifying = false

            if reply.status == .ok {
                let stillOpen = self.isWindowStillVisible(windowID)
                if stillOpen, let pw = KeychainStore.loadPassword() {
                    KeyInjector.unlockWithPassword(pw, user: self.currentUser, wakeShift: false)
                    self.setLastEvent("Onaylandı (\(reply.detail))")
                } else {
                    self.setLastEvent("Pencere kapandı")
                }
            } else if reply.status == .noMatch {
                self.setLastEvent("Parmak izi eşleşmedi")
            } else if reply.status == .lockedOut {
                self.setLastEvent("Sensör kilitli (şifre girin)")
            } else {
                self.setLastEvent("Zaman aşımı / iptal")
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

        authenticateOwner(reason: "Yeni parmak izi eklemek için kimliğinizi doğrulayın") { [weak self] ok in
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
        alert.messageText = "Yeni Parmak İzi Ekle"
        alert.informativeText = "Kaydedilecek parmak için bir ad seçin veya yazın. Ardından 12 adımlı rehberle parmağınızın orta, uç, alt ve yan kenarlarını tanıtacaksınız."
        alert.addButton(withTitle: "Başlat")
        alert.addButton(withTitle: "İptal")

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
            setLastEvent("Geçersiz parmak adı")
            return
        }

        let ctrl = EnrollWindowController(fingerName: name, totalViews: 12) { [weak self] success in
            guard let self = self else { return }
            self.isEnrolling = false
            self.setLastEvent(success ? "'\(name)' kaydedildi ✓" : "Kayıt tamamlanmadı")
            self.refreshDaemonStatus()
        }
        enrollController = ctrl
        ctrl.start(user: currentUser, finger: name, views: 12, queue: workQueue)
    }

    @objc private func onDeleteFingerprint(_ sender: NSMenuItem) {
        guard let name = sender.representedObject as? String, !isEnrolling else { return }
        isEnrolling = true
        authenticateOwner(reason: "'\(name)' parmak izini silmek için kimliğinizi doğrulayın") { [weak self] ok in
            guard let self = self else { return }
            guard ok else {
                self.isEnrolling = false
                return
            }
            NSApp.activate(ignoringOtherApps: true)
            let confirm = NSAlert()
            confirm.messageText = "Parmak İzini Sil"
            confirm.informativeText = "'\(name)' kaydı kalıcı olarak silinecek. Emin misiniz?"
            confirm.alertStyle = .warning
            confirm.addButton(withTitle: "Sil")
            confirm.addButton(withTitle: "İptal")
            guard confirm.runModal() == .alertFirstButtonReturn else {
                self.isEnrolling = false
                return
            }

            self.workQueue.async {
                let r = CancellableIpcCall().call(op: .delete, user: self.currentUser, arg: name, timeoutMs: 3000)
                DispatchQueue.main.async {
                    self.isEnrolling = false
                    self.setLastEvent(r.status == .ok ? "'\(name)' silindi" : "Silme hatası")
                    self.refreshDaemonStatus()
                }
            }
        }
    }

    @objc private func onTestVerify() {
        guard !isVerifying && !isEnrolling else { return }
        isVerifying = true
        updateIcon(state: .waiting)
        setLastEvent("Test: Parmağınızı dokundurun...")

        workQueue.async { [weak self] in
            guard let self = self else { return }
            let call = CancellableIpcCall()
            self.activeCall = call
            let tmo: UInt32 = 10000 | (self.lockFeedbackEnabled ? kVerifyFlagLed : 0)
            let reply = call.call(op: .verify, user: self.currentUser, timeoutMs: tmo)
            self.activeCall = nil
            self.isVerifying = false

            switch reply.status {
            case .ok: self.setLastEvent("Test BAŞARILI (\(reply.detail)) ✓")
            case .noMatch: self.setLastEvent("Test: Eşleşmedi")
            case .notEnrolled: self.setLastEvent("Test: Kayıtlı parmak yok")
            case .lockedOut: self.setLastEvent("Test: Sensör kilitli")
            case .timeout: self.setLastEvent("Test: Zaman aşımı")
            default: self.setLastEvent("Test: Hata / daemon kapalı")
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
        setLastEvent(autoUnlockEnabled ? "Otomatik açma aktif" : "Otomatik açma duraklatıldı")
    }

    @objc private func onToggleLockFeedback() {
        lockFeedbackEnabled.toggle()
        UserDefaults.standard.set(lockFeedbackEnabled, forKey: defaultsFeedbackKey)
        refreshMenuCapabilityItems()
        setLastEvent(lockFeedbackEnabled ? "Kilit ekranı LED/ses açık" : "Kilit ekranı LED/ses kapalı")
    }

    @objc private func onSetPassword() {
        NSApp.activate(ignoringOtherApps: true)
        let alert = NSAlert()
        alert.messageText = "Keychain Şifresini Ayarla"
        alert.informativeText = "macOS oturum şifreniz yalnızca macOS Login Keychain içinde şifreli olarak saklanır. Yönetici onay kutularında ve kilit ekranında parmak iziniz doğrulandığında kullanılır."
        alert.addButton(withTitle: "Kaydet")
        alert.addButton(withTitle: "İptal")

        let field = NSSecureTextField(frame: NSRect(x: 0, y: 0, width: 260, height: 24))
        field.placeholderString = "macOS hesap şifresi"
        alert.accessoryView = field
        alert.window.initialFirstResponder = field

        if alert.runModal() == .alertFirstButtonReturn {
            let pw = field.stringValue
            guard !pw.isEmpty else { return }
            let st = KeychainStore.save(password: pw)
            if st == errSecSuccess {
                setLastEvent("Şifre Keychain'e kaydedildi ✓")
            } else {
                setLastEvent("Keychain hatası (\(st))")
            }
            refreshMenuCapabilityItems()
        }
    }

    @objc private func onClearPassword() {
        KeychainStore.delete()
        cachedLockPassword = nil
        setLastEvent("Keychain şifresi silindi")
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
