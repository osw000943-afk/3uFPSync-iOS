import Foundation
import Compression

/// Phân tích ZIP chỉ đọc + ghi lại dạng luồng (chỉ thay SINF; các mục khác sao chép nguyên dữ liệu nén).
final class ZipArchive {
    struct Entry {
        let name: Data
        let nameString: String
        let versionMadeBy: UInt16
        let versionNeeded: UInt16
        let flags: UInt16
        let method: UInt16
        let modTime: UInt16
        let modDate: UInt16
        let crc32: UInt32
        let compressedSize: UInt32
        let uncompressedSize: UInt32
        let extra: Data
        let comment: Data
        let internalAttributes: UInt16
        let externalAttributes: UInt32
        let localHeaderOffset: UInt32
    }

    struct LocalHeader {
        let versionNeeded: UInt16
        let flags: UInt16
        let method: UInt16
        let modTime: UInt16
        let modDate: UInt16
        let name: Data
        let extra: Data
        let dataOffset: UInt64
    }

    private struct WrittenRecord {
        let entry: Entry
        let centralFlags: UInt16
        let method: UInt16
        let crc: UInt32
        let compressedSize: UInt32
        let uncompressedSize: UInt32
        let localOffset: UInt32
    }

    private let handle: FileHandle
    let fileSize: UInt64
    let entries: [Entry]
    let archiveComment: Data
    private let centralDirectoryOffset: UInt64

    init(url: URL) throws {
        let attributes: [FileAttributeKey: Any]
        do {
            attributes = try FileManager.default.attributesOfItem(atPath: url.path)
        } catch {
            throw IPAPersonalizerError.ioFailed("Không đọc được thuộc tính tệp \(url.path)：\(error.localizedDescription)")
        }
        guard let sizeNumber = attributes[.size] as? NSNumber else {
            throw IPAPersonalizerError.ioFailed("Không lấy được kích thước tệp: \(url.path)")
        }
        let size = sizeNumber.uint64Value
        guard size >= 22 else {
            throw IPAPersonalizerError.invalidZIP("Tệp quá nhỏ, không phải IPA/ZIP hợp lệ")
        }
        let opened: FileHandle
        do {
            opened = try FileHandle(forReadingFrom: url)
        } catch {
            throw IPAPersonalizerError.ioFailed("Không mở được \(url.path)：\(error.localizedDescription)")
        }
        let parsed: (entries: [Entry], comment: Data, centralDirectoryOffset: UInt64)
        do {
            parsed = try ZipArchive.parseCentralDirectory(handle: opened, fileSize: size)
        } catch {
            try? opened.close()
            throw error
        }
        fileSize = size
        entries = parsed.entries
        archiveComment = parsed.comment
        centralDirectoryOffset = parsed.centralDirectoryOffset
        handle = opened
    }

    func close() {
        try? handle.close()
    }

    // MARK: - Reading

    func localHeader(for entry: Entry) throws -> LocalHeader {
        let base = UInt64(entry.localHeaderOffset)
        guard base + 30 <= fileSize else {
            throw IPAPersonalizerError.invalidZIP("Phần đầu tệp cục bộ vượt giới hạn: \(entry.nameString)")
        }
        try ZipArchive.seek(handle, base, what: "phần đầu tệp cục bộ")
        let fixed = [UInt8](try ZipArchive.readExact(handle, count: 30, what: "phần đầu tệp cục bộ"))
        guard ZipArchive.u32(fixed, 0) == 0x04034B50 else {
            throw IPAPersonalizerError.invalidZIP("Chữ ký phần đầu tệp cục bộ sai: \(entry.nameString)")
        }
        let versionNeeded = ZipArchive.u16(fixed, 4)
        let flags = ZipArchive.u16(fixed, 6)
        let method = ZipArchive.u16(fixed, 8)
        let modTime = ZipArchive.u16(fixed, 10)
        let modDate = ZipArchive.u16(fixed, 12)
        if ZipArchive.u32(fixed, 20) == 0xFFFFFFFF
            || ZipArchive.u32(fixed, 24) == 0xFFFFFFFF
            || ZipArchive.u16(fixed, 26) == 0xFFFF
            || ZipArchive.u16(fixed, 28) == 0xFFFF {
            throw IPAPersonalizerError.zip64Unsupported
        }
        let nameLen = Int(ZipArchive.u16(fixed, 26))
        let extraLen = Int(ZipArchive.u16(fixed, 28))
        let variableBytes = [UInt8](try ZipArchive.readExact(handle, count: nameLen + extraLen, what: "tên/phần mở rộng của phần đầu tệp cục bộ"))
        let localName = Data(variableBytes[0..<nameLen])
        let extra = Data(variableBytes[nameLen..<(nameLen + extraLen)])
        guard localName == entry.name else {
            throw IPAPersonalizerError.invalidZIP("Tên trong phần đầu tệp cục bộ và thư mục trung tâm không khớp: \(entry.nameString)")
        }
        if ZipArchive.hasZip64Extra(extra) {
            throw IPAPersonalizerError.zip64Unsupported
        }
        if flags & 0x0001 != 0 {
            throw IPAPersonalizerError.unsupported("Không hỗ trợ mục ZIP đã mã hoá: \(entry.nameString)")
        }
        guard method == entry.method else {
            throw IPAPersonalizerError.invalidZIP("Phương thức nén trong phần đầu tệp cục bộ và thư mục trung tâm không khớp: \(entry.nameString)")
        }
        let dataOffset = base + 30 + UInt64(nameLen) + UInt64(extraLen)
        guard dataOffset + UInt64(entry.compressedSize) <= centralDirectoryOffset else {
            throw IPAPersonalizerError.invalidZIP("Dữ liệu mục vượt giới hạn: \(entry.nameString)")
        }
        return LocalHeader(
            versionNeeded: versionNeeded,
            flags: flags,
            method: method,
            modTime: modTime,
            modDate: modDate,
            name: localName,
            extra: extra,
            dataOffset: dataOffset
        )
    }

    func readEntryPayload(index: Int, maxBytes: Int) throws -> Data {
        let entry = entries[index]
        guard Int(entry.uncompressedSize) <= maxBytes, Int(entry.compressedSize) <= maxBytes else {
            throw IPAPersonalizerError.unsupported("Mục quá lớn (nén  \(entry.compressedSize) / gốc  \(entry.uncompressedSize) byte）：\(entry.nameString)")
        }
        let local = try localHeader(for: entry)
        try ZipArchive.seek(handle, local.dataOffset, what: entry.nameString)
        let compressed = try ZipArchive.readExact(handle, count: Int(entry.compressedSize), what: entry.nameString)
        return try ZipArchive.decode(entry: entry, compressed: compressed)
    }

    // MARK: - Rewriting

    /// Khi không có SINF, sao chép nguyên từng byte từ đầu vào sang đầu ra.
    static func passThrough(archive: ZipArchive, outputURL: URL) throws {
        let tempURL = try makeTempURL(for: outputURL)
        do {
            let outHandle: FileHandle
            do {
                outHandle = try FileHandle(forWritingTo: tempURL)
            } catch {
                throw IPAPersonalizerError.ioFailed("Không mở được tệp tạm: \(error.localizedDescription)")
            }
            do {
                try ZipArchive.seek(archive.handle, 0, what: "tệp đầu vào")
                var remaining = archive.fileSize
                while remaining > 0 {
                    let count = Int(min(remaining, 1024 * 1024))
                    let chunk = try ZipArchive.readExact(archive.handle, count: count, what: "tệp đầu vào")
                    try outHandle.write(contentsOf: chunk)
                    remaining -= UInt64(count)
                }
                try outHandle.close()
            } catch {
                try? outHandle.close()
                throw error
            }
            try replaceOutput(tempURL: tempURL, outputURL: outputURL)
        } catch {
            try? FileManager.default.removeItem(at: tempURL)
            throw error
        }
    }

    static func writeRewritten(archive: ZipArchive, replacements: [Int: Data], outputURL: URL, log: (String) -> Void) throws {
        let tempURL = try makeTempURL(for: outputURL)
        let outHandle: FileHandle
        do {
            outHandle = try FileHandle(forWritingTo: tempURL)
        } catch {
            try? FileManager.default.removeItem(at: tempURL)
            throw IPAPersonalizerError.ioFailed("Không mở được tệp tạm: \(error.localizedDescription)")
        }

        do {
            var outOffset: UInt64 = 0
            var written: [WrittenRecord] = []
            written.reserveCapacity(archive.entries.count)

            for (index, entry) in archive.entries.enumerated() {
                let local = try archive.localHeader(for: entry)
                let replacement = replacements[index]
                let localFlags = local.flags & ~UInt16(0x0008)
                let centralFlags = entry.flags & ~UInt16(0x0008)

                let method: UInt16
                let crc: UInt32
                let compressedSize: UInt32
                let uncompressedSize: UInt32
                if let data = replacement {
                    guard data.count <= Int(UInt32.max) else {
                        throw IPAPersonalizerError.zip64Unsupported
                    }
                    method = 0
                    crc = CRC32.checksum(data)
                    compressedSize = UInt32(data.count)
                    uncompressedSize = UInt32(data.count)
                } else {
                    method = entry.method
                    crc = entry.crc32
                    compressedSize = entry.compressedSize
                    uncompressedSize = entry.uncompressedSize
                }

                guard outOffset <= UInt64(UInt32.max) else {
                    throw IPAPersonalizerError.zip64Unsupported
                }
                let localOffset = UInt32(outOffset)

                var header = Data()
                appendU32(&header, 0x04034B50)
                appendU16(&header, local.versionNeeded)
                appendU16(&header, localFlags)
                appendU16(&header, method)
                appendU16(&header, local.modTime)
                appendU16(&header, local.modDate)
                appendU32(&header, crc)
                appendU32(&header, compressedSize)
                appendU32(&header, uncompressedSize)
                appendU16(&header, UInt16(local.name.count))
                appendU16(&header, UInt16(local.extra.count))
                header.append(local.name)
                header.append(local.extra)
                try outHandle.write(contentsOf: header)
                outOffset += UInt64(header.count)

                if let data = replacement {
                    try outHandle.write(contentsOf: data)
                    outOffset += UInt64(data.count)
                } else {
                    try ZipArchive.seek(archive.handle, local.dataOffset, what: entry.nameString)
                    var remaining = UInt64(compressedSize)
                    while remaining > 0 {
                        let count = Int(min(remaining, 1024 * 1024))
                        let chunk = try ZipArchive.readExact(archive.handle, count: count, what: entry.nameString)
                        try outHandle.write(contentsOf: chunk)
                        outOffset += UInt64(count)
                        remaining -= UInt64(count)
                    }
                }

                written.append(WrittenRecord(
                    entry: entry,
                    centralFlags: centralFlags,
                    method: method,
                    crc: crc,
                    compressedSize: compressedSize,
                    uncompressedSize: uncompressedSize,
                    localOffset: localOffset
                ))
            }

            guard outOffset <= UInt64(UInt32.max) else {
                throw IPAPersonalizerError.zip64Unsupported
            }
            let centralDirectoryOffset = UInt32(outOffset)

            var centralDirectory = Data()
            for record in written {
                let entry = record.entry
                guard entry.name.count <= Int(UInt16.max),
                      entry.extra.count <= Int(UInt16.max),
                      entry.comment.count <= Int(UInt16.max) else {
                    throw IPAPersonalizerError.unsupported("Tên mục, trường mở rộng hoặc chú thích quá dài: \(entry.nameString)")
                }
                appendU32(&centralDirectory, 0x02014B50)
                appendU16(&centralDirectory, entry.versionMadeBy)
                appendU16(&centralDirectory, entry.versionNeeded)
                appendU16(&centralDirectory, record.centralFlags)
                appendU16(&centralDirectory, record.method)
                appendU16(&centralDirectory, entry.modTime)
                appendU16(&centralDirectory, entry.modDate)
                appendU32(&centralDirectory, record.crc)
                appendU32(&centralDirectory, record.compressedSize)
                appendU32(&centralDirectory, record.uncompressedSize)
                appendU16(&centralDirectory, UInt16(entry.name.count))
                appendU16(&centralDirectory, UInt16(entry.extra.count))
                appendU16(&centralDirectory, UInt16(entry.comment.count))
                appendU16(&centralDirectory, 0)
                appendU16(&centralDirectory, entry.internalAttributes)
                appendU32(&centralDirectory, entry.externalAttributes)
                appendU32(&centralDirectory, record.localOffset)
                centralDirectory.append(entry.name)
                centralDirectory.append(entry.extra)
                centralDirectory.append(entry.comment)
            }
            guard centralDirectory.count <= Int(UInt32.max) else {
                throw IPAPersonalizerError.zip64Unsupported
            }
            try outHandle.write(contentsOf: centralDirectory)
            outOffset += UInt64(centralDirectory.count)

            guard written.count <= Int(UInt16.max) else {
                throw IPAPersonalizerError.zip64Unsupported
            }
            let comment = archive.archiveComment
            guard comment.count <= Int(UInt16.max) else {
                throw IPAPersonalizerError.unsupported("Chú thích ZIP quá dài")
            }
            var eocd = Data()
            appendU32(&eocd, 0x06054B50)
            appendU16(&eocd, 0)
            appendU16(&eocd, 0)
            appendU16(&eocd, UInt16(written.count))
            appendU16(&eocd, UInt16(written.count))
            appendU32(&eocd, UInt32(centralDirectory.count))
            appendU32(&eocd, centralDirectoryOffset)
            appendU16(&eocd, UInt16(comment.count))
            eocd.append(comment)
            try outHandle.write(contentsOf: eocd)

            try outHandle.close()
            try replaceOutput(tempURL: tempURL, outputURL: outputURL)
            log("Đã ghi lại ZIP: \(written.count)  mục")
        } catch {
            try? outHandle.close()
            try? FileManager.default.removeItem(at: tempURL)
            throw error
        }
    }

    // MARK: - Central directory parsing

    private static func parseCentralDirectory(handle: FileHandle, fileSize: UInt64) throws -> (entries: [Entry], comment: Data, centralDirectoryOffset: UInt64) {
        let tailLength = Int(min(fileSize, 65557))
        try seek(handle, fileSize - UInt64(tailLength), what: "EOCD")
        let tail = [UInt8](try readExact(handle, count: tailLength, what: "EOCD"))
        var eocdPosition: Int?
        if tail.count >= 22 {
            var p = tail.count - 22
            while p >= 0 {
                if u32(tail, p) == 0x06054B50 {
                    let commentLength = Int(u16(tail, p + 20))
                    if p + 22 + commentLength == tail.count {
                        eocdPosition = p
                        break
                    }
                }
                p -= 1
            }
        }
        guard let pos = eocdPosition else {
            throw IPAPersonalizerError.invalidZIP("Không tìm thấy bản ghi EOCD hợp lệ")
        }
        let diskNumber = u16(tail, pos + 4)
        let centralDirectoryDisk = u16(tail, pos + 6)
        let entriesOnDisk = u16(tail, pos + 8)
        let totalEntries = u16(tail, pos + 10)
        let centralDirectorySize = u32(tail, pos + 12)
        let centralDirectoryOffsetRaw = u32(tail, pos + 16)
        if diskNumber == 0xFFFF || centralDirectoryDisk == 0xFFFF || entriesOnDisk == 0xFFFF
            || totalEntries == 0xFFFF || centralDirectorySize == 0xFFFFFFFF || centralDirectoryOffsetRaw == 0xFFFFFFFF {
            throw IPAPersonalizerError.zip64Unsupported
        }
        if diskNumber != 0 || centralDirectoryDisk != 0 || entriesOnDisk != totalEntries {
            throw IPAPersonalizerError.invalidZIP("Không hỗ trợ ZIP nhiều phần")
        }
        let eocdOffset = fileSize - UInt64(tailLength) + UInt64(pos)
        guard UInt64(centralDirectoryOffsetRaw) + UInt64(centralDirectorySize) <= eocdOffset else {
            throw IPAPersonalizerError.invalidZIP("Thư mục trung tâm vượt giới hạn")
        }
        guard centralDirectorySize <= 128 * 1024 * 1024 else {
            throw IPAPersonalizerError.unsupported("Thư mục trung tâm quá lớn (\(centralDirectorySize) byte）")
        }
        let archiveComment = Data(tail[(pos + 22)..<tail.count])

        try seek(handle, UInt64(centralDirectoryOffsetRaw), what: "thư mục trung tâm")
        let cd = [UInt8](try readExact(handle, count: Int(centralDirectorySize), what: "thư mục trung tâm"))

        var entries: [Entry] = []
        entries.reserveCapacity(Int(totalEntries))
        var seenNames = Set<Data>()
        var offset = 0
        for _ in 0..<Int(totalEntries) {
            guard offset + 46 <= cd.count else {
                throw IPAPersonalizerError.invalidZIP("Mục thư mục trung tâm bị cắt ngắn")
            }
            guard u32(cd, offset) == 0x02014B50 else {
                throw IPAPersonalizerError.invalidZIP("Chữ ký mục thư mục trung tâm sai")
            }
            let versionMadeBy = u16(cd, offset + 4)
            let versionNeeded = u16(cd, offset + 6)
            let flags = u16(cd, offset + 8)
            let method = u16(cd, offset + 10)
            let modTime = u16(cd, offset + 12)
            let modDate = u16(cd, offset + 14)
            let crc = u32(cd, offset + 16)
            let compressedSize = u32(cd, offset + 20)
            let uncompressedSize = u32(cd, offset + 24)
            let nameLength = Int(u16(cd, offset + 28))
            let extraLength = Int(u16(cd, offset + 30))
            let commentLength = Int(u16(cd, offset + 32))
            let diskStart = u16(cd, offset + 34)
            let internalAttributes = u16(cd, offset + 36)
            let externalAttributes = u32(cd, offset + 38)
            let localHeaderOffset = u32(cd, offset + 42)

            if compressedSize == 0xFFFFFFFF || uncompressedSize == 0xFFFFFFFF
                || localHeaderOffset == 0xFFFFFFFF || diskStart == 0xFFFF {
                throw IPAPersonalizerError.zip64Unsupported
            }
            if diskStart != 0 {
                throw IPAPersonalizerError.invalidZIP("Không hỗ trợ ZIP nhiều phần")
            }
            let entryEnd = offset + 46 + nameLength + extraLength + commentLength
            guard entryEnd <= cd.count else {
                throw IPAPersonalizerError.invalidZIP("Độ dài mục thư mục trung tâm vượt giới hạn")
            }
            let name = Data(cd[(offset + 46)..<(offset + 46 + nameLength)])
            let extra = Data(cd[(offset + 46 + nameLength)..<(offset + 46 + nameLength + extraLength)])
            let comment = Data(cd[(offset + 46 + nameLength + extraLength)..<entryEnd])
            offset = entryEnd

            if hasZip64Extra(extra) {
                throw IPAPersonalizerError.zip64Unsupported
            }
            let nameString = String(decoding: name, as: UTF8.self)
            if flags & 0x0001 != 0 {
                throw IPAPersonalizerError.unsupported("Không hỗ trợ mục ZIP đã mã hoá: \(nameString)")
            }
            try validateName(name, nameString: nameString)
            guard seenNames.insert(name).inserted else {
                throw IPAPersonalizerError.duplicateEntry(nameString)
            }
            entries.append(Entry(
                name: name,
                nameString: nameString,
                versionMadeBy: versionMadeBy,
                versionNeeded: versionNeeded,
                flags: flags,
                method: method,
                modTime: modTime,
                modDate: modDate,
                crc32: crc,
                compressedSize: compressedSize,
                uncompressedSize: uncompressedSize,
                extra: extra,
                comment: comment,
                internalAttributes: internalAttributes,
                externalAttributes: externalAttributes,
                localHeaderOffset: localHeaderOffset
            ))
        }
        guard offset == cd.count else {
            throw IPAPersonalizerError.invalidZIP("Độ dài thư mục trung tâm và các mục không khớp")
        }
        return (entries, archiveComment, UInt64(centralDirectoryOffsetRaw))
    }

    private static func validateName(_ name: Data, nameString: String) throws {
        let bytes = [UInt8](name)
        guard !bytes.isEmpty else {
            throw IPAPersonalizerError.invalidZIP("Tên mục trống")
        }
        if bytes.contains(0) {
            throw IPAPersonalizerError.unsafePath(nameString)
        }
        if bytes[0] == 0x2F || bytes[0] == 0x5C {
            throw IPAPersonalizerError.unsafePath(nameString)
        }
        if bytes.count >= 2, bytes[1] == 0x3A,
           ((bytes[0] >= 65 && bytes[0] <= 90) || (bytes[0] >= 97 && bytes[0] <= 122)) {
            throw IPAPersonalizerError.unsafePath(nameString)
        }
        let parts = nameString.split(whereSeparator: { $0 == "/" || $0 == "\\" }).map(String.init)
        for part in parts where part == ".." {
            throw IPAPersonalizerError.unsafePath(nameString)
        }
    }

    private static func hasZip64Extra(_ extra: Data) -> Bool {
        let bytes = [UInt8](extra)
        var p = 0
        while p + 4 <= bytes.count {
            let fieldID = u16(bytes, p)
            let fieldLength = Int(u16(bytes, p + 2))
            if fieldID == 0x0001 { return true }
            if p + 4 + fieldLength > bytes.count { break }
            p += 4 + fieldLength
        }
        return false
    }

    private static func decode(entry: Entry, compressed: Data) throws -> Data {
        let expected = Int(entry.uncompressedSize)
        let result: Data
        switch entry.method {
        case 0:
            guard compressed.count == expected else {
                throw IPAPersonalizerError.invalidZIP("Độ dài mục stored không khớp: \(entry.nameString)")
            }
            result = compressed
        case 8:
            if expected == 0 {
                result = Data()
            } else {
                guard !compressed.isEmpty else {
                    throw IPAPersonalizerError.invalidZIP("Dữ liệu mục deflate trống: \(entry.nameString)")
                }
                var buffer = [UInt8](repeating: 0, count: expected)
                let written: Int = compressed.withUnsafeBytes { raw in
                    let source = raw.bindMemory(to: UInt8.self)
                    return buffer.withUnsafeMutableBufferPointer { destination in
                        compression_decode_buffer(
                            destination.baseAddress!,
                            expected,
                            source.baseAddress!,
                            compressed.count,
                            nil,
                            COMPRESSION_ZLIB
                        )
                    }
                }
                guard written == expected else {
                    throw IPAPersonalizerError.invalidZIP("Giải nén deflate thất bại: \(entry.nameString)")
                }
                result = Data(buffer)
            }
        default:
            throw IPAPersonalizerError.unsupported("mục \(entry.nameString) dùng phương thức nén không được hỗ trợ \(entry.method)")
        }
        guard CRC32.checksum(result) == entry.crc32 else {
            throw IPAPersonalizerError.invalidZIP("Kiểm tra CRC thất bại: \(entry.nameString)")
        }
        return result
    }

    // MARK: - Low-level helpers

    private static func seek(_ handle: FileHandle, _ offset: UInt64, what: String) throws {
        do {
            try handle.seek(toOffset: offset)
        } catch {
            throw IPAPersonalizerError.ioFailed("Định vị \(what) thất bại: \(error.localizedDescription)")
        }
    }

    private static func readExact(_ handle: FileHandle, count: Int, what: String) throws -> Data {
        if count <= 0 { return Data() }
        var out = Data()
        out.reserveCapacity(count)
        while out.count < count {
            let chunk: Data?
            do {
                chunk = try handle.read(upToCount: count - out.count)
            } catch {
                throw IPAPersonalizerError.ioFailed("Đọc \(what) thất bại: \(error.localizedDescription)")
            }
            guard let c = chunk, !c.isEmpty else {
                throw IPAPersonalizerError.invalidZIP("Đọc \(what) khi đến cuối tệp sớm")
            }
            out.append(c)
        }
        return out
    }

    private static func makeTempURL(for outputURL: URL) throws -> URL {
        let fm = FileManager.default
        let directory = outputURL.deletingLastPathComponent()
        do {
            try fm.createDirectory(at: directory, withIntermediateDirectories: true)
        } catch {
            throw IPAPersonalizerError.ioFailed("Không tạo được thư mục đầu ra \(directory.path)：\(error.localizedDescription)")
        }
        let tempURL = directory.appendingPathComponent(".\(outputURL.lastPathComponent).\(UUID().uuidString).tmp")
        guard fm.createFile(atPath: tempURL.path, contents: nil) else {
            throw IPAPersonalizerError.ioFailed("Không tạo được tệp tạm \(tempURL.path)")
        }
        return tempURL
    }

    private static func replaceOutput(tempURL: URL, outputURL: URL) throws {
        let fm = FileManager.default
        do {
            if fm.fileExists(atPath: outputURL.path) {
                try fm.removeItem(at: outputURL)
            }
            try fm.moveItem(at: tempURL, to: outputURL)
        } catch {
            try? fm.removeItem(at: tempURL)
            throw IPAPersonalizerError.ioFailed("Không ghi được tệp đầu ra \(outputURL.path)：\(error.localizedDescription)")
        }
    }

    private static func u16(_ bytes: [UInt8], _ offset: Int) -> UInt16 {
        UInt16(bytes[offset]) | (UInt16(bytes[offset + 1]) << 8)
    }

    private static func u32(_ bytes: [UInt8], _ offset: Int) -> UInt32 {
        UInt32(bytes[offset])
            | (UInt32(bytes[offset + 1]) << 8)
            | (UInt32(bytes[offset + 2]) << 16)
            | (UInt32(bytes[offset + 3]) << 24)
    }
}

enum CRC32 {
    private static let table: [UInt32] = {
        var values = [UInt32](repeating: 0, count: 256)
        for i in 0..<256 {
            var c = UInt32(i)
            for _ in 0..<8 {
                c = (c & 1) != 0 ? (0xEDB88320 ^ (c >> 1)) : (c >> 1)
            }
            values[i] = c
        }
        return values
    }()

    static func checksum(_ data: Data) -> UInt32 {
        var c: UInt32 = 0xFFFFFFFF
        let t = CRC32.table
        for byte in data {
            c = t[Int((c ^ UInt32(byte)) & 0xFF)] ^ (c >> 8)
        }
        return c ^ 0xFFFFFFFF
    }
}

private func appendU16(_ data: inout Data, _ value: UInt16) {
    data.append(UInt8(value & 0xFF))
    data.append(UInt8((value >> 8) & 0xFF))
}

private func appendU32(_ data: inout Data, _ value: UInt32) {
    data.append(UInt8(value & 0xFF))
    data.append(UInt8((value >> 8) & 0xFF))
    data.append(UInt8((value >> 16) & 0xFF))
    data.append(UInt8((value >> 24) & 0xFF))
}
