import Darwin
import Foundation
import IDevice

// Full install flow: pairing tunnel → device info → 3u step2 → ATC
// RequestingSync/ReadyForSync → AFC afsync.rq/.sig → 3u step3 → AFC write
// afsync.rs/.sig → FinishedSyncingMetadata → IPA repersonalize (for imported
// IPAs) → upload to /PublicStaging → InstallationProxy install.

private final class StreamWatchFlag {
    private let lock = NSLock()
    private var stoppedFlag = false
    func stop() { lock.lock(); stoppedFlag = true; lock.unlock() }
    var stopped: Bool { lock.lock(); defer { lock.unlock() }; return stoppedFlag }
}

private struct InstallFailure: LocalizedError {
    let message: String
    var errorDescription: String? { message }
}

private struct DeviceInfo {
    var udid: String?
    var productVersion: String?
    var productType: String?
    var buildVersion: String?
    var fairPlayCertificate: Data?
    var fairPlayDeviceType: UInt64?
    var keyTypeSupportVersion: UInt64?
}

extension InstallEngine {
    static func flowRun(configuration: Configuration, source: InstallSource,
                        cancelToken: CancelToken,
                        onEvent: @escaping (InstallEvent) -> Void) {
        var stage: InstallStage = .prepare
        var bundleID: String?
        var appName = source.displayName

        func log(_ line: String) { onEvent(.log(line)) }
        func stageEvent(_ next: InstallStage, _ message: String) {
            stage = next
            onEvent(.stage(next, message))
        }
        func checkCancelled() throws {
            if cancelToken.isCancelled {
                throw InstallFailure(message: L("已取消"))
            }
        }
        func finishFailure(_ error: Error) {
            let message = error.localizedDescription
            log("Cài đặt thất bại: \(message)")
            onEvent(.finished(InstallReport(appName: appName, bundleIdentifier: bundleID,
                                            installed: false, message: message)))
        }

        do {
            idevice_set_global_timeout(15)
            guard isValidIPv4(configuration.peerIP) else {
                throw InstallFailure(message: "Địa chỉ đầu bên kia không phải IPv4: \(configuration.peerIP)")
            }
            guard configuration.pairingKind == .rppairing else {
                throw InstallFailure(message: "Cài đặt cần bản ghi ghép nối từ xa (hoặc ghép nối không dây iOS 27); ghép nối lockdown truyền thống không hỗ trợ toàn bộ quy trình cấp quyền")
            }

            var pairingFile: OpaquePointer? = nil
            let parseErr = configuration.pairingData.withUnsafeBytes { buf in
                rp_pairing_file_from_bytes(buf.baseAddress?.assumingMemoryBound(to: UInt8.self),
                                           UInt(configuration.pairingData.count), &pairingFile)
            }
            if let parseErr { throw ffiFailure(parseErr) }
            guard let pairingFile else { throw InstallFailure(message: "Tay cầm tệp ghép nối trống") }
            defer { rp_pairing_file_free(pairingFile) }

            stageEvent(.prepare, L("正在建立配对隧道…"))
            log("Cách ghép nối=Ghép nối từ xa peer=\(configuration.peerIP) remotePairingPort=\(configuration.remotePairingPort)")

            var adapter: OpaquePointer? = nil
            var handshake: OpaquePointer? = nil
            var tunnelErr: UnsafeMutablePointer<IdeviceFfiError>? = nil
            withSockaddr(ip: configuration.peerIP, port: configuration.remotePairingPort) { ptr, len in
                tunnelErr = "3uFPSync".withCString { host in
                    tunnel_create_rppairing(ptr, len, host, pairingFile, nil, nil, &adapter, &handshake)
                }
            }
            if let tunnelErr { throw ffiFailure(tunnelErr) }
            guard let adapter, let handshake else {
                throw InstallFailure(message: "Tay cầm đường hầm ghép nối trống")
            }
            defer {
                rsd_handshake_free(handshake)
                adapter_free(adapter)
            }
            try checkCancelled()
            log("Đường hầm ghép nối và bắt tay RSD đã thiết lập")
            onEvent(.progress(0.5))

            // Device info via RSD lockdown.
            stageEvent(.prepare, L("正在读取设备信息…"))
            let info = try readDeviceInfo(adapter: adapter, handshake: handshake, log: log)
            guard let udid = info.udid, !udid.isEmpty else {
                throw InstallFailure(message: "Không đọc được UDID thiết bị")
            }
            let fpCert = info.fairPlayCertificate ?? Data()
            let fpDeviceType = UInt32(info.fairPlayDeviceType ?? 0)
            let keyTypeSupport = UInt32(info.keyTypeSupportVersion ?? 0)
            log("Thiết bị: \(info.productType ?? "?") iOS \(info.productVersion ?? "?") UDID \(udid) "
                + "chứng chỉ FairPlay \(fpCert.count) byte loại thiết bị \(fpDeviceType) KeyType \(keyTypeSupport)")
            onEvent(.progress(1.0))
            try checkCancelled()

            // AFC connection is kept for auth files and IPA staging.
            var afc: OpaquePointer? = nil
            if let err = afc_client_connect_rsd(adapter, handshake, &afc) {
                throw ffiFailure(err)
            }
            guard let afc else { throw InstallFailure(message: "Tay cầm AFC trống") }
            defer { afc_client_free(afc) }

            // MARK: - Authorize
            let skipAuth = source != .reauthorize && configuration.skipAuthorization
            if skipAuth {
                stageEvent(.authorize, L("使用已保存的设备授权"))
                log("Đã cấp quyền, bỏ qua xác thực trực tuyến step2 / ATC / step3")
                onEvent(.progress(1.0))
                try checkCancelled()
            } else {
                try performAuthorization(adapter: adapter, handshake: handshake, afc: afc,
                                         udid: udid, fpCert: fpCert, fpDeviceType: fpDeviceType,
                                         keyTypeSupport: keyTypeSupport, cancelToken: cancelToken,
                                         announceProgress: true, stageEvent: stageEvent,
                                         log: log, onEvent: onEvent)
                try checkCancelled()
            }

            // MARK: - Reauthorize / Repackage
            if case .reauthorize = source {
                stageEvent(.finished, L("授权已重新写入"))
                log("Cấp quyền lại hoàn tất (chưa cài ứng dụng nào)")
                onEvent(.finished(InstallReport(appName: L("设备授权"), bundleIdentifier: nil,
                                                installed: true, message: L("设备授权已重新写入"))))
                return
            }

            stageEvent(.repackage, L("正在准备 IPA…"))
            let workDir = FileManager.default.temporaryDirectory
                .appendingPathComponent("3uFPSync-\(UUID().uuidString)", isDirectory: true)
            try FileManager.default.createDirectory(at: workDir, withIntermediateDirectories: true)
            defer { try? FileManager.default.removeItem(at: workDir) }

            let ipaToInstall: URL
            switch source {
            case .localDevVPN:
                guard let bundled = Bundle.main.url(forResource: bundledLocalDevVPNResource,
                                                    withExtension: "ipa") else {
                    throw InstallFailure(message: "Thiếu IPA LocalDevVPN tích hợp")
                }
                ipaToInstall = bundled
                appName = "LocalDevVPN"
                bundleID = "com.jkcoxson.LocalDevVPN"
                let size = (try? bundled.resourceValues(forKeys: [.fileSizeKey]).fileSize) ?? 0
                log("Dùng IPA LocalDevVPN tích hợp (\(size) byte, đã cá nhân hoá lại theo cấp quyền 3u)")
                onEvent(.progress(1.0))
            case .reauthorize:
                throw InstallFailure(message: "Quy trình cấp quyền lại không nên vào giai đoạn xử lý IPA")
            case .ipaFile(let url):
                stageEvent(.repackage, L("正在读取 IPA 文件…"))
                let scoped = url.startAccessingSecurityScopedResource()
                defer { if scoped { url.stopAccessingSecurityScopedResource() } }
                let inputCopy = workDir.appendingPathComponent("input.ipa")
                try FileManager.default.copyItem(at: url, to: inputCopy)
                let output = workDir.appendingPathComponent("personalized.ipa")
                stageEvent(.repackage, L("正在检查并重新个性化 SINF…"))
                let result = try IPAPersonalizer.personalize(ipaURL: inputCopy,
                                                             outputURL: output, log: log)
                ipaToInstall = output
                appName = result.displayName ?? source.displayName
                bundleID = result.bundleIdentifier
                log("Xử lý IPA hoàn tất: đã sửa  \(result.modifiedSINFs)  SINF, bỏ qua  \(result.skippedSINFs)"
                    + "(tổng cộng  \(result.totalSINFs) )")
                onEvent(.progress(1.0))
            }
            try checkCancelled()

            // MARK: - Upload
            stageEvent(.upload, L("正在上传安装包…"))
            AfcIO.makeDirectory(client: afc, path: "/PublicStaging")
            let remotePath = "/PublicStaging/fpsync-\(UUID().uuidString).ipa"
            defer { AfcIO.remove(client: afc, path: remotePath) }

            let writeHandle = try AfcIO.openWrite(client: afc, path: remotePath)
            var closed = false
            defer { if !closed { AfcIO.close(handle: writeHandle) } }
            let fileHandle = try FileHandle(forReadingFrom: ipaToInstall)
            defer { try? fileHandle.close() }
            let total = (try? ipaToInstall.resourceValues(forKeys: [.fileSizeKey]).fileSize) ?? 0
            var sent = 0
            var lastLoggedMB = -1
            while true {
                try checkCancelled()
                let chunk = try fileHandle.read(upToCount: 512 * 1024) ?? Data()
                if chunk.isEmpty { break }
                try AfcIO.write(handle: writeHandle, data: chunk)
                sent += chunk.count
                if total > 0 {
                    onEvent(.progress(min(1, Double(sent) / Double(total))))
                }
                let mb = sent / (1024 * 1024)
                if mb != lastLoggedMB && mb % 4 == 0 {
                    lastLoggedMB = mb
                    log("Đã tải lên \(mb) MB / \(max(1, total / (1024 * 1024))) MB")
                }
            }
            AfcIO.close(handle: writeHandle)
            closed = true
            log("Tải lên hoàn tất: \(sent) byte → \(remotePath)")
            onEvent(.progress(1.0))
            try checkCancelled()

            // MARK: - Install
            stageEvent(.install, L("正在安装…"))
            func runInstall() throws -> Bool {
                try installPackageRaw(adapter: adapter, handshake: handshake,
                                      remotePath: remotePath, bundleIdentifier: bundleID,
                                      cancelToken: cancelToken, log: log,
                                      onProgress: { onEvent(.progress($0)) })
            }
            var skipped = false
            do {
                skipped = try runInstall()
            } catch let failure as InstallFailure where skipAuth && isKeybagMismatch(failure.message) {
                log("Cài đặt báo cấp quyền keybag không khớp, quay lại đồng bộ cấp quyền đầy đủ rồi thử lại")
                stageEvent(.install, L("授权失效，正在重新授权并重试…"))
                try performAuthorization(adapter: adapter, handshake: handshake, afc: afc,
                                         udid: udid, fpCert: fpCert, fpDeviceType: fpDeviceType,
                                         keyTypeSupport: keyTypeSupport, cancelToken: cancelToken,
                                         announceProgress: false, stageEvent: stageEvent,
                                         log: log, onEvent: onEvent)
                try checkCancelled()
                stageEvent(.install, L("正在安装…"))
                skipped = try runInstall()
            }
            if skipped {
                log("Thiết bị đã cài  \(appName), bỏ qua cài trùng")
            } else {
                log("installd cài đặt hoàn tất")
            }

            stageEvent(.finished, skipped ? L("已安装") : L("安装完成"))
            onEvent(.finished(InstallReport(appName: appName, bundleIdentifier: bundleID,
                                            installed: true,
                                            message: skipped
                                                ? String(format: L("%@ 已安装，已跳过重复安装"), appName)
                                                : String(format: L("%@ 已安装"), appName))))
        } catch {
            if !(error is InstallFailure) || (error as? InstallFailure)?.message != L("已取消") {
                log("Giai đoạn \(stage.rawValue) gặp lỗi: \(error.localizedDescription)")
            }
            finishFailure(error)
        }
    }

    // MARK: - Authorization

    /// Runs the 3u AirFair sync (step2 → ATC → step3 → FinishedSyncingMetadata)
    /// and writes the device keybag authorization. `announceProgress` is false
    /// when retrying from inside the install stage after a stale-keybag error.
    private static func performAuthorization(adapter: OpaquePointer, handshake: OpaquePointer,
                                             afc: OpaquePointer, udid: String,
                                             fpCert: Data, fpDeviceType: UInt32,
                                             keyTypeSupport: UInt32, cancelToken: CancelToken,
                                             announceProgress: Bool,
                                             stageEvent: (InstallStage, String) -> Void,
                                             log: @escaping (String) -> Void,
                                             onEvent: @escaping (InstallEvent) -> Void) throws {
        func checkCancelled() throws {
            if cancelToken.isCancelled { throw InstallFailure(message: "Đã hủy") }
        }
        func progress(_ value: Double) {
            if announceProgress { onEvent(.progress(value)) }
        }
        if announceProgress { stageEvent(.authorize, L("正在向 3u 验证设备…")) }
        let threeU = ThreeUClient()
        let step2 = try threeU.step2(udid: udid, log: log)
        log(String(format: "step2 đạt: value=0x%08x Grappa %d byte", step2.value, step2.grappa.count))
        progress(0.25)
        try checkCancelled()

        guard let atcPort = rsdServicePort(handshake: handshake,
                                           name: "com.apple.atc.shim.remote", log: log) else {
            throw InstallFailure(message: "RSD không công bố com.apple.atc.shim.remote")
        }
        var atcStreamRaw: OpaquePointer? = nil
        if let err = adapter_connect(adapter, atcPort, &atcStreamRaw) {
            throw ffiFailure(err)
        }
        guard let atcStream = atcStreamRaw else { throw InstallFailure(message: "Tay cầm luồng ATC trống") }
        defer { if let atcStreamRaw { idevice_stream_free(atcStreamRaw) } }

        let atcConnection = AtcConnection(adapterStream: atcStream, log: log)
        let atcResult = AtcHandshake.run(connection: atcConnection, grappa: step2.grappa,
                                         timeout: 30, cancelToken: cancelToken,
                                         rsdCheckinLabel: "3uFPSync", log: log)
        let outcome: AtcHandshake.Outcome
        switch atcResult {
        case .success(let value): outcome = value
        case .failure(let failure): throw InstallFailure(message: failure.message)
        }
        guard let readyGrappa = outcome.readyGrappa, !readyGrappa.isEmpty else {
            throw InstallFailure(message: "Trong ReadyForSync không có DeviceInfo.Grappa")
        }
        log("ReadyForSync hoàn tất, DeviceInfo.Grappa=\(readyGrappa.count) byte")
        progress(0.5)
        try checkCancelled()

        let rq = try AfcIO.readFile(client: afc, path: "/AirFair/sync/afsync.rq")
        let rqSig = try AfcIO.readFile(client: afc, path: "/AirFair/sync/afsync.rq.sig")
        log("Đọc afsync.rq=\(rq.count) byte，afsync.rq.sig=\(rqSig.count) byte")
        progress(0.65)

        if announceProgress { stageEvent(.authorize, L("正在提交 step3 授权…")) }
        let step3 = try threeU.step3(deviceType: fpDeviceType, keyTypeSupport: keyTypeSupport,
                                     step2Value: step2.value, udid: udid,
                                     certificate: fpCert, readyGrappa: readyGrappa,
                                     rq: rq, rqSig: rqSig, log: log)
        if !step3.crcMatches { log("Cảnh báo: CRC phản hồi step3 không khớp (tiếp tục)") }
        log("step3 đạt: afsync.rs=\(step3.rs.count) byte，afsync.rs.sig=\(step3.rsSig.count) byte")
        progress(0.8)

        try AfcIO.writeFile(client: afc, path: "/AirFair/sync/afsync.rs", data: step3.rs)
        try AfcIO.writeFile(client: afc, path: "/AirFair/sync/afsync.rs.sig", data: step3.rsSig)
        log("Đã ghi /AirFair/sync/afsync.rs và .sig")

        switch AtcHandshake.finishSync(connection: atcConnection, cancelToken: cancelToken, log: log) {
        case .success:
            log("Đã gửi FinishedSyncingMetadata")
        case .failure(let failure):
            throw InstallFailure(message: failure.message)
        }
        log("Đồng bộ cấp quyền hoàn tất" + (step3.numbers.isEmpty ? ""
            : "（auth numbers: \(String(decoding: step3.numbers, as: UTF8.self))）"))
        progress(1.0)
        onEvent(.authorized(udid: udid))
        idevice_stream_free(atcStream)
        atcStreamRaw = nil
    }

    private static func isKeybagMismatch(_ message: String) -> Bool {
        let lower = message.lowercased()
        return lower.contains("keybag") || lower.contains("matching key")
            || lower.contains("fairplay") || lower.contains("e8008018")
    }

    // MARK: - Raw InstallationProxy

    /// Own InstallationProxy client over the RSD shim so progress, errors and
    /// timeouts are visible (the FFI's blocking install hides all of them).
    /// Returns true when the app was already installed and installation was skipped.
    private static func installPackageRaw(adapter: OpaquePointer, handshake: OpaquePointer,
                                          remotePath: String, bundleIdentifier: String?,
                                          cancelToken: CancelToken,
                                          log: @escaping (String) -> Void,
                                          onProgress: @escaping (Double) -> Void) throws -> Bool {
        let candidateNames = ["com.apple.mobile.installation_proxy.shim.remote",
                              "com.apple.mobile.installation_proxy"]
        var port: UInt16? = nil
        for name in candidateNames {
            if let found = silentRSDServicePort(handshake: handshake, name: name) {
                port = found
                log("RSD \(name) port=\(found)")
                break
            }
        }
        guard let port else { throw InstallFailure(message: "RSD không công bố dịch vụ installation_proxy") }

        var streamRaw: OpaquePointer? = nil
        if let err = adapter_connect(adapter, port, &streamRaw) {
            throw ffiFailure(err)
        }
        guard let stream = streamRaw else { throw InstallFailure(message: "Tay cầm luồng InstallationProxy trống") }
        defer { idevice_stream_free(stream) }

        let connection = AtcConnection(adapterStream: stream, log: log)
        switch AtcHandshake.performRSDCheckin(connection: connection, label: "3uFPSync",
                                              cancelToken: cancelToken, timeout: 15, log: log) {
        case .failure(let failure):
            throw InstallFailure(message: failure.message)
        case .success:
            break
        }

        let timeout: TimeInterval = 180
        let deadline = ProcessInfo.processInfo.systemUptime + timeout
        let watchFlag = StreamWatchFlag()
        DispatchQueue.global(qos: .utility).async {
            while !watchFlag.stopped {
                if cancelToken.isCancelled || ProcessInfo.processInfo.systemUptime >= deadline {
                    connection.forceClose()
                    break
                }
                usleep(200_000)
            }
        }
        defer { watchFlag.stop() }

        func readReply(deadline: TimeInterval) throws -> [String: Any] {
            while true {
                if cancelToken.isCancelled { throw InstallFailure(message: L("已取消")) }
                if ProcessInfo.processInfo.systemUptime >= deadline || connection.wasForceClosed {
                    throw InstallFailure(message: "Chờ phản hồi installd hết thời gian")
                }
                switch connection.nextBigEndianFrame() {
                case .failure(let message):
                    if cancelToken.isCancelled { throw InstallFailure(message: L("已取消")) }
                    if ProcessInfo.processInfo.systemUptime >= deadline || connection.wasForceClosed {
                        throw InstallFailure(message: "Chờ phản hồi installd hết thời gian")
                    }
                    throw InstallFailure(message: "Đọc phản hồi installd thất bại: \(message)")
                case .frame(let reply):
                    return reply
                }
            }
        }

        // Lookup first: avoid Install failing on an already-present bundle.
        var alreadyInstalled = false
        if let bundleID = bundleIdentifier, !bundleID.isEmpty {
            let lookup: [String: Any] = [
                "Command": "Lookup",
                "ClientOptions": [
                    "ApplicationType": "Any",
                    "BundleIDs": [bundleID],
                ],
            ]
            if let error = connection.sendBigEndianPlist(lookup) {
                log("Gửi Lookup thất bại (tiếp tục xử lý như chưa cài): \(error)")
            } else {
                do {
                    let reply = try readReply(deadline: deadline)
                    if let result = reply["LookupResult"] as? [String: Any],
                       let installed = result[bundleID] as? [String: Any] {
                        alreadyInstalled = true
                        let version = installed["CFBundleShortVersionString"] as? String ?? "?"
                        let path = installed["Path"] as? String ?? ""
                        log("Thiết bị đã cài  \(bundleID) phiên bản \(version) \(path)")
                    } else {
                        log("Thiết bị chưa cài  \(bundleID)")
                    }
                } catch {
                    log("Lookup thất bại (tiếp tục xử lý như chưa cài): \(error.localizedDescription)")
                }
            }
        }

        if alreadyInstalled {
            // Built-in LocalDevVPN: keep the existing installation untouched.
            if bundleIdentifier == "com.jkcoxson.LocalDevVPN" {
                onProgress(1)
                return true
            }
            log("Chuyển sang lệnh Upgrade để ghi đè bản đã cài  \(bundleIdentifier ?? "ứng dụng")")
        }

        let command = alreadyInstalled ? "Upgrade" : "Install"
        let commandPlist: [String: Any] = [
            "Command": command,
            "ClientOptions": [String: Any](),
            "PackagePath": remotePath,
        ]
        if let error = connection.sendBigEndianPlist(commandPlist) {
            throw InstallFailure(message: "Gửi \(command) lệnh thất bại: \(error)")
        }
        log("Đã gửi \(command) lệnh, chờ installd phản hồi…")

        while true {
            let reply: [String: Any]
            do {
                reply = try readReply(deadline: deadline)
            } catch {
                if ProcessInfo.processInfo.systemUptime >= deadline || connection.wasForceClosed {
                    throw InstallFailure(message: "Cài đặt hết thời gian chờ (\(Int(timeout)) giây)")
                }
                throw error
            }
            log("installd ← \(reply)")
            if let description = reply["ErrorDescription"] as? String {
                throw InstallFailure(message: "Cài đặt thất bại: \(description)")
            }
            if let error = reply["Error"], !(error is NSNull) {
                let text = (reply["ErrorString"] as? String) ?? "\(error)"
                throw InstallFailure(message: "Cài đặt thất bại: \(text)")
            }
            let status = reply["Status"] as? String
            if let percent = (reply["PercentComplete"] as? NSNumber)?.doubleValue {
                onProgress(min(1, max(0, percent / 100.0)))
            }
            if status == "Complete" {
                onProgress(1)
                return false
            }
        }
    }

    private static func silentRSDServicePort(handshake: OpaquePointer, name: String) -> UInt16? {
        var info: UnsafeMutablePointer<CRsdService>? = nil
        let err = name.withCString { rsd_get_service_info(handshake, $0, &info) }
        if let err {
            idevice_error_free(err)
            return nil
        }
        guard let info else { return nil }
        defer { rsd_free_service(info) }
        return info.pointee.port
    }

    // MARK: - Device info

    private static func readDeviceInfo(adapter: OpaquePointer, handshake: OpaquePointer,
                                       log: @escaping (String) -> Void) throws -> DeviceInfo {
        var client: OpaquePointer? = nil
        if let err = lockdownd_connect_rsd(adapter, handshake, &client) {
            throw ffiFailure(err)
        }
        guard let client else { throw InstallFailure(message: "Tay cầm lockdown trống") }
        defer { lockdownd_client_free(client) }

        var info = DeviceInfo()
        info.productVersion = lockdownString(client: client, key: "ProductVersion", domain: nil, log: log)
        info.udid = lockdownString(client: client, key: "UniqueDeviceID", domain: nil, log: log)
        info.productType = lockdownString(client: client, key: "ProductType", domain: nil, log: log)
        info.buildVersion = lockdownString(client: client, key: "BuildVersion", domain: nil, log: log)
        let domain = "com.apple.mobile.iTunes"
        info.fairPlayCertificate = lockdownData(client: client, key: "FairPlayCertificate",
                                                domain: domain, log: log)
        info.fairPlayDeviceType = lockdownUInt(client: client, key: "FairPlayDeviceType",
                                               domain: domain, log: log)
        info.keyTypeSupportVersion = lockdownUInt(client: client, key: "KeyTypeSupportVersion",
                                                  domain: domain, log: log)
        return info
    }

    private static func lockdownString(client: OpaquePointer, key: String, domain: String?,
                                       log: @escaping (String) -> Void) -> String? {
        var value: plist_t? = nil
        let err = fetchLockdownValue(client: client, key: key, domain: domain, value: &value)
        if let err { log("lockdownd_get_value \(key) thất bại: \(AfcIO.describe(err))"); idevice_error_free(err); return nil }
        guard let value else { return nil }
        defer { plist_free(value) }
        var stringPtr: UnsafeMutablePointer<CChar>? = nil
        plist_get_string_val(value, &stringPtr)
        guard let stringPtr else { return nil }
        let result = String(cString: stringPtr)
        plist_mem_free(stringPtr)
        return result
    }

    private static func lockdownData(client: OpaquePointer, key: String, domain: String?,
                                     log: @escaping (String) -> Void) -> Data? {
        var value: plist_t? = nil
        let err = fetchLockdownValue(client: client, key: key, domain: domain, value: &value)
        if let err { log("lockdownd_get_value \(key) thất bại: \(AfcIO.describe(err))"); idevice_error_free(err); return nil }
        guard let value else { return nil }
        defer { plist_free(value) }
        var dataPtr: UnsafeMutablePointer<CChar>? = nil
        var length: UInt64 = 0
        plist_get_data_val(value, &dataPtr, &length)
        guard let dataPtr else { return nil }
        let result = Data(bytes: dataPtr, count: Int(length))
        plist_mem_free(dataPtr)
        return result
    }

    private static func lockdownUInt(client: OpaquePointer, key: String, domain: String?,
                                     log: @escaping (String) -> Void) -> UInt64? {
        var value: plist_t? = nil
        let err = fetchLockdownValue(client: client, key: key, domain: domain, value: &value)
        if let err { log("lockdownd_get_value \(key) thất bại: \(AfcIO.describe(err))"); idevice_error_free(err); return nil }
        guard let value else { return nil }
        defer { plist_free(value) }
        var number: UInt64 = 0
        plist_get_uint_val(value, &number)
        return number
    }

    private static func fetchLockdownValue(client: OpaquePointer, key: String, domain: String?,
                                           value: inout plist_t?) -> UnsafeMutablePointer<IdeviceFfiError>? {
        key.withCString { keyPtr in
            if let domain {
                return domain.withCString { domainPtr in
                    lockdownd_get_value(client, keyPtr, domainPtr, &value)
                }
            }
            return lockdownd_get_value(client, keyPtr, nil, &value)
        }
    }

    // MARK: - FFI helpers

    static func isValidIPv4(_ ip: String) -> Bool {
        var addr = in_addr()
        return inet_pton(AF_INET, ip, &addr) == 1
    }

    private static func rsdServicePort(handshake: OpaquePointer, name: String,
                                       log: @escaping (String) -> Void) -> UInt16? {
        var info: UnsafeMutablePointer<CRsdService>? = nil
        let err = name.withCString { rsd_get_service_info(handshake, $0, &info) }
        if let err {
            log("rsd_get_service_info \(name) thất bại: \(AfcIO.describe(err))")
            idevice_error_free(err)
            return nil
        }
        guard let info else { return nil }
        defer { rsd_free_service(info) }
        log("RSD \(name) port=\(info.pointee.port) usesRemoteXPC=\(info.pointee.uses_remote_xpc)")
        return info.pointee.port
    }

    private static func ffiFailure(_ err: UnsafeMutablePointer<IdeviceFfiError>) -> InstallFailure {
        let detail = AfcIO.describe(err)
        idevice_error_free(err)
        return InstallFailure(message: detail)
    }

    private static func withSockaddr(ip: String, port: UInt16,
                                     _ body: (UnsafePointer<sockaddr>, socklen_t) -> Void) {
        var addr = sockaddr_in()
        addr.sin_len = UInt8(MemoryLayout<sockaddr_in>.size)
        addr.sin_family = sa_family_t(AF_INET)
        addr.sin_port = port.bigEndian
        inet_pton(AF_INET, ip, &addr.sin_addr)
        withUnsafePointer(to: &addr) { ptr in
            ptr.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                body($0, socklen_t(MemoryLayout<sockaddr_in>.size))
            }
        }
    }
}
