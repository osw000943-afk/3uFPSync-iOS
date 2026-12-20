import Foundation

struct IPAPersonalizeResult {
    let bundleIdentifier: String?
    let displayName: String?
    let modifiedSINFs: Int
    let skippedSINFs: Int
    let totalSINFs: Int
}

enum IPAPersonalizerError: LocalizedError {
    case invalidInput(String)
    case invalidZIP(String)
    case zip64Unsupported
    case unsafePath(String)
    case duplicateEntry(String)
    case unsupported(String)
    case sinfMalformed(String)
    case sinfNotC1F2
    case unencryptedIPA
    case cryptoFailed(String)
    case ioFailed(String)

    var errorDescription: String? {
        switch self {
        case .invalidInput(let message):
            return "IPA đầu vào không hợp lệ: \(message)"
        case .invalidZIP(let message):
            return "Định dạng ZIP sai: \(message)"
        case .zip64Unsupported:
            return "Không hỗ trợ IPA định dạng ZIP64"
        case .unsafePath(let name):
            return "IPA chứa đường dẫn không an toàn: \(name)"
        case .duplicateEntry(let name):
            return "IPA chứa mục trùng lặp: \(name)"
        case .unsupported(let message):
            return "Không hỗ trợ: \(message)"
        case .sinfMalformed(let message):
            return "Cấu trúc SINF không hợp lệ: \(message)"
        case .sinfNotC1F2:
            return "SINF của IPA này không được mã hoá bằng chứng thực c1f2"
        case .unencryptedIPA:
            return "Chỉ hỗ trợ IPA mã hoá đã bị gỡ khỏi App Store; IPA chưa mã hoá hoặc đã giải mã sẽ không được cài"
        case .cryptoFailed(let message):
            return "Mã hoá/giải mã AES/MD5 thất bại: \(message)"
        case .ioFailed(let message):
            return "Đọc/ghi tệp thất bại: \(message)"
        }
    }
}

enum IPAPersonalizer {
    static let credentialHex = "c1f2fa8a9545286ebdc7dc59efc4ca3e"

    private static let maxSINFBytes = 16 * 1024 * 1024
    private static let maxInfoPlistBytes = 8 * 1024 * 1024

    /// Cá nhân hoá lại IPA mã hoá của App Store (SINF mã hoá bằng chứng thực c1f2) theo selector đích.
    /// IPA chưa mã hoá / đã giải mã (không có SINF) sẽ bị từ chối. Chạy đồng bộ, bên gọi nên gọi trên hàng đợi nền.
    static func personalize(ipaURL: URL, outputURL: URL, log: @escaping (String) -> Void) throws -> IPAPersonalizeResult {
        log("Mở IPA: \(ipaURL.lastPathComponent)")
        let archive: ZipArchive
        do {
            archive = try ZipArchive(url: ipaURL)
        } catch let error as IPAPersonalizerError {
            throw error
        } catch {
            throw IPAPersonalizerError.ioFailed("Không mở được \(ipaURL.path)：\(error.localizedDescription)")
        }
        defer { archive.close() }

        let sinfIndices = archive.entries.indices.filter {
            archive.entries[$0].nameString.lowercased().hasSuffix(".sinf")
        }
        log("Tìm thấy \(sinfIndices.count)  SINF")

        var replacements: [Int: Data] = [:]
        var modifiedCount = 0
        var skippedCount = 0

        for index in sinfIndices {
            let entry = archive.entries[index]
            let oldData = try archive.readEntryPayload(index: index, maxBytes: maxSINFBytes)
            let outcome = try SINFProcessor.process(sinfData: oldData, credentialHex: credentialHex) { message in
                log("[\(entry.nameString)] \(message)")
            }
            if outcome.modified {
                replacements[index] = outcome.data
                modifiedCount += 1
                log("Đã cá nhân hoá lại: \(entry.nameString)（\(oldData.count) → \(outcome.data.count) byte）")
            } else {
                skippedCount += 1
                log("Đã là selector đích, bỏ qua: \(entry.nameString)")
            }
        }

        let metadata = readInfoPlistMetadata(from: archive, log: log)

        guard !sinfIndices.isEmpty else {
            log("IPA không có SINF: từ chối cài IPA chưa mã hoá / đã giải mã")
            throw IPAPersonalizerError.unencryptedIPA
        }
        try ZipArchive.writeRewritten(archive: archive, replacements: replacements, outputURL: outputURL, log: log)
        log("Đã xuất: \(outputURL.path)")

        return IPAPersonalizeResult(
            bundleIdentifier: metadata.bundleIdentifier,
            displayName: metadata.displayName,
            modifiedSINFs: modifiedCount,
            skippedSINFs: skippedCount,
            totalSINFs: sinfIndices.count
        )
    }

    private static func readInfoPlistMetadata(from archive: ZipArchive, log: (String) -> Void) -> (bundleIdentifier: String?, displayName: String?) {
        guard let index = archive.entries.firstIndex(where: { isMainAppInfoPlist($0.nameString) }) else {
            return (nil, nil)
        }
        do {
            let data = try archive.readEntryPayload(index: index, maxBytes: maxInfoPlistBytes)
            let plist = try PropertyListSerialization.propertyList(from: data, options: [], format: nil)
            guard let dict = plist as? [String: Any] else { return (nil, nil) }
            let bundleID = dict["CFBundleIdentifier"] as? String
            let displayName = (dict["CFBundleDisplayName"] as? String) ?? (dict["CFBundleName"] as? String)
            return (bundleID, displayName)
        } catch {
            log("Đọc Info.plist thất bại (bỏ qua): \(error.localizedDescription)")
            return (nil, nil)
        }
    }

    private static func isMainAppInfoPlist(_ name: String) -> Bool {
        let parts = name.split(separator: "/", omittingEmptySubsequences: false).map(String.init)
        return parts.count == 3 && parts[0] == "Payload" && parts[1].hasSuffix(".app") && parts[2] == "Info.plist"
    }
}
