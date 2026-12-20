import Foundation

struct SINFProcessOutcome {
    let data: Data
    let modified: Bool
}

struct SINFDecrypted {
    let clear: [UInt8]
    let user: [UInt8]
    let key: [UInt8]
    let name: String
    let iviv: [UInt8]
    let trailerLength: Int
}

struct SINFAtom {
    var type: String
    var payload: [UInt8]
}

enum SINFAtomCodec {
    /// Vị trí atom trong clear (sau magic "itun"); name atom cuối của mẫu bị cắt bởi 8 byte 0 ở đuôi.
    struct InnerAtom {
        let type: String
        let payloadOffset: Int
        let payloadLength: Int
        let declaredPayloadLength: Int
        let truncated: Bool
    }

    static func beU32(_ bytes: [UInt8], _ offset: Int) -> Int {
        (Int(bytes[offset]) << 24) | (Int(bytes[offset + 1]) << 16) | (Int(bytes[offset + 2]) << 8) | Int(bytes[offset + 3])
    }

    static func typeString(_ bytes: [UInt8], _ offset: Int) -> String {
        String(decoding: bytes[offset..<(offset + 4)], as: UTF8.self)
    }

    static func parse(_ bytes: [UInt8]) throws -> [SINFAtom] {
        var atoms: [SINFAtom] = []
        var offset = 0
        while offset < bytes.count {
            guard offset + 8 <= bytes.count else {
                throw IPAPersonalizerError.sinfMalformed("Phần đầu atom bị cắt ngắn (offset  \(offset)）")
            }
            let size = beU32(bytes, offset)
            let type = typeString(bytes, offset + 4)
            guard size >= 8, offset + size <= bytes.count else {
                throw IPAPersonalizerError.sinfMalformed("atom \(type) kích thước không hợp lệ (offset  \(offset), kích thước  \(size)）")
            }
            atoms.append(SINFAtom(type: type, payload: Array(bytes[(offset + 8)..<(offset + size)])))
            offset += size
        }
        return atoms
    }

    static func serialize(_ atoms: [SINFAtom]) throws -> [UInt8] {
        var out: [UInt8] = []
        for atom in atoms {
            let typeBytes = Array(atom.type.utf8)
            guard typeBytes.count == 4 else {
                throw IPAPersonalizerError.sinfMalformed("Loại atom không phải 4 byte: \(atom.type)")
            }
            let size = atom.payload.count + 8
            guard size <= Int(UInt32.max) else {
                throw IPAPersonalizerError.sinfMalformed("atom quá lớn")
            }
            let s = UInt32(size)
            out.append(UInt8((s >> 24) & 0xFF))
            out.append(UInt8((s >> 16) & 0xFF))
            out.append(UInt8((s >> 8) & 0xFF))
            out.append(UInt8(s & 0xFF))
            out.append(contentsOf: typeBytes)
            out.append(contentsOf: atom.payload)
        }
        return out
    }

    static func parseInner(_ clear: [UInt8]) throws -> [InnerAtom] {
        guard clear.count >= 4, Array(clear[0..<4]) == Array("itun".utf8) else {
            throw IPAPersonalizerError.sinfNotC1F2
        }
        var atoms: [InnerAtom] = []
        var offset = 4
        while offset < clear.count {
            guard offset + 8 <= clear.count else {
                if clear[offset...].allSatisfy({ $0 == 0 }) { break }
                throw IPAPersonalizerError.sinfMalformed("Phần đầu atom bên trong bị cắt ngắn (offset  \(offset)）")
            }
            let size = beU32(clear, offset)
            let type = typeString(clear, offset + 4)
            guard size >= 8 else {
                throw IPAPersonalizerError.sinfMalformed("atom bên trong \(type) kích thước không hợp lệ (offset  \(offset), kích thước  \(size)）")
            }
            let payloadOffset = offset + 8
            let declaredPayload = size - 8
            if payloadOffset + declaredPayload <= clear.count {
                atoms.append(InnerAtom(type: type, payloadOffset: payloadOffset, payloadLength: declaredPayload, declaredPayloadLength: declaredPayload, truncated: false))
                offset = payloadOffset + declaredPayload
            } else if payloadOffset <= clear.count && type == "name" {
                // 8 byte 0 ở đuôi priv của mẫu bị tách khỏi bản mã, khiến độ dài khai báo của name atom dài hơn phần dùng được trong bản mã 8 byte.
                atoms.append(InnerAtom(type: type, payloadOffset: payloadOffset, payloadLength: clear.count - payloadOffset, declaredPayloadLength: declaredPayload, truncated: true))
                offset = clear.count
            } else {
                throw IPAPersonalizerError.sinfMalformed("atom bên trong \(type) vượt giới hạn (offset  \(offset)）")
            }
        }
        return atoms
    }
}

enum SINFProcessor {
    static let targetUser: [UInt8] = [0xE3, 0xCF, 0xAE, 0x50]
    static let targetKey: [UInt8] = [0x00, 0x00, 0x00, 0x02]
    static let targetBuyer = "Anonymous"

    private struct Parsed {
        let rootChildren: [SINFAtom]
        let schiIndex: Int
        let schiAtoms: [SINFAtom]
        let userIndex: Int
        let keyIndex: Int
        let ivivIndex: Int
        let nameIndex: Int
        let privIndex: Int
    }

    /// Phân tích và giải mã SINF; kiểm tra bố cục bản rõ c1f2. Khi thất bại sẽ ném lỗi dễ đọc.
    static func decrypt(sinfData: Data, credentialHex: String) throws -> SINFDecrypted {
        let parsed = try parseStructure([UInt8](sinfData))
        return try decrypt(parsed: parsed, credentialHex: credentialHex)
    }

    static func process(sinfData: Data, credentialHex: String, log: (String) -> Void) throws -> SINFProcessOutcome {
        let originalBytes = [UInt8](sinfData)
        let parsed = try parseStructure(originalBytes)
        let decrypted = try decrypt(parsed: parsed, credentialHex: credentialHex)
        let clear = decrypted.clear
        let innerAtoms = try SINFAtomCodec.parseInner(clear)

        let outerNamePayload = parsed.schiAtoms[parsed.nameIndex].payload
        let outerNameC = cString(outerNamePayload)
        let outerUser = parsed.schiAtoms[parsed.userIndex].payload
        let outerKey = parsed.schiAtoms[parsed.keyIndex].payload
        let targetNameBytes = Array(targetBuyer.utf8)
        let outerIsTarget = outerUser == targetUser && outerKey == targetKey && outerNameC == targetNameBytes

        var innerIsTarget = true
        for atom in innerAtoms {
            let payload = Array(clear[atom.payloadOffset..<(atom.payloadOffset + atom.payloadLength)])
            if atom.type == "name" {
                if cString(payload) != targetNameBytes { innerIsTarget = false }
            } else if atom.type == "user" || atom.type == "key " {
                // Phần 4 byte là selector; key 16 byte là work key, phải giữ lại.
                if atom.payloadLength == 4 {
                    let wanted = atom.type == "user" ? targetUser : targetKey
                    if payload != wanted { innerIsTarget = false }
                }
            }
        }

        if outerIsTarget && innerIsTarget {
            log("selector/name lớp ngoài đã là giá trị đích, kiểm tra giải mã đạt, bỏ qua sửa đổi")
            return SINFProcessOutcome(data: sinfData, modified: false)
        }

        let credential = try credentialBytes(credentialHex)
        let credKey = Data(SINFKeybagCrypto.xorCredential(credential))
        let iviv = parsed.schiAtoms[parsed.ivivIndex].payload
        guard iviv.count == 16 else {
            throw IPAPersonalizerError.sinfMalformed("Độ dài iviv không phải 16 byte (\(iviv.count)）")
        }

        // Dựng lại clear: giữ thứ tự gốc, work key/iviv/tmpr/righ/vers, chỉ đổi selector user/key và name.
        var newClear: [UInt8] = Array("itun".utf8)
        for atom in innerAtoms {
            let oldPayload = Array(clear[atom.payloadOffset..<(atom.payloadOffset + atom.payloadLength)])
            var newPayload = oldPayload
            if atom.type == "name" {
                newPayload = makeNamePayload(oldLength: oldPayload.count)
            } else if (atom.type == "user" || atom.type == "key "), oldPayload.count == 4 {
                newPayload = atom.type == "user" ? targetUser : targetKey
            }
            let atomType = Array(atom.type.utf8)
            guard atomType.count == 4 else {
                throw IPAPersonalizerError.sinfMalformed("Loại atom bên trong không hợp lệ: \(atom.type)")
            }
            // Giữ độ dài payload khai báo của atom gốc (gồm name bị cắt bởi 8 byte 0 ở đuôi), chỉ điều chỉnh khi độ dài thay đổi.
            let delta = newPayload.count - atom.payloadLength
            let declaredPayloadLength = max(atom.declaredPayloadLength + delta, newPayload.count)
            let size = UInt32(declaredPayloadLength + 8)
            newClear.append(UInt8((size >> 24) & 0xFF))
            newClear.append(UInt8((size >> 16) & 0xFF))
            newClear.append(UInt8((size >> 8) & 0xFF))
            newClear.append(UInt8(size & 0xFF))
            newClear.append(contentsOf: atomType)
            newClear.append(contentsOf: newPayload)
        }
        while newClear.count % 16 != 0 { newClear.append(0) }

        // IV mới dùng chuỗi C outer name mới + outer iviv gốc.
        let newIV = Array(try SINFKeybagCrypto.md5(Data(targetNameBytes + iviv)))
        let newCipherData = try SINFKeybagCrypto.aes128CBC(Data(newClear), key: credKey, iv: Data(newIV), encrypt: true)
        var newPriv = Array(newCipherData)
        if decrypted.trailerLength == 8 {
            newPriv.append(contentsOf: [UInt8](repeating: 0, count: 8))
        }

        var newSchiAtoms = parsed.schiAtoms
        newSchiAtoms[parsed.userIndex].payload = targetUser
        newSchiAtoms[parsed.keyIndex].payload = targetKey
        newSchiAtoms[parsed.nameIndex].payload = makeNamePayload(oldLength: outerNamePayload.count)
        newSchiAtoms[parsed.privIndex].payload = newPriv

        var newRootChildren = parsed.rootChildren
        newRootChildren[parsed.schiIndex].payload = try SINFAtomCodec.serialize(newSchiAtoms)
        let finalBytes = try SINFAtomCodec.serialize([SINFAtom(type: "sinf", payload: try SINFAtomCodec.serialize(newRootChildren))])
        let finalData = Data(finalBytes)

        // Tự kiểm tra: phân tích lại và giải mã bằng trường outer mới, bản rõ phải khớp từng byte.
        let checkParsed = try parseStructure(finalBytes)
        let checkDecrypted = try decrypt(parsed: checkParsed, credentialHex: credentialHex)
        guard checkDecrypted.clear == newClear else {
            throw IPAPersonalizerError.cryptoFailed("Bản rõ tự kiểm tra sau khi mã hoá lại priv không khớp")
        }
        guard checkParsed.schiAtoms[checkParsed.userIndex].payload == targetUser,
              checkParsed.schiAtoms[checkParsed.keyIndex].payload == targetKey,
              cString(checkParsed.schiAtoms[checkParsed.nameIndex].payload) == targetNameBytes else {
            throw IPAPersonalizerError.cryptoFailed("Tự kiểm tra selector sau khi cá nhân hoá lại thất bại")
        }
        log("Đã cập nhật selector thành user=e3cfae50 key=00000002 name=Anonymous, tự kiểm tra priv đạt")
        return SINFProcessOutcome(data: finalData, modified: true)
    }

    private static func parseStructure(_ bytes: [UInt8]) throws -> Parsed {
        let roots = try SINFAtomCodec.parse(bytes)
        guard roots.count == 1, roots[0].type == "sinf" else {
            throw IPAPersonalizerError.sinfMalformed("Thiếu atom gốc sinf")
        }
        let rootChildren = try SINFAtomCodec.parse(roots[0].payload)
        let schiIndices = rootChildren.indices.filter { rootChildren[$0].type == "schi" }
        guard schiIndices.count == 1 else {
            throw IPAPersonalizerError.sinfMalformed("Trong sinf phải có đúng một schi (thực tế  \(schiIndices.count)）")
        }
        let schiIndex = schiIndices[0]
        let schiAtoms = try SINFAtomCodec.parse(rootChildren[schiIndex].payload)
        func uniqueIndex(_ type: String) throws -> Int {
            let matches = schiAtoms.indices.filter { schiAtoms[$0].type == type }
            guard matches.count == 1 else {
                throw IPAPersonalizerError.sinfMalformed("Trong schi phải có đúng một  \(type) atom (thực tế  \(matches.count)）")
            }
            return matches[0]
        }
        return Parsed(
            rootChildren: rootChildren,
            schiIndex: schiIndex,
            schiAtoms: schiAtoms,
            userIndex: try uniqueIndex("user"),
            keyIndex: try uniqueIndex("key "),
            ivivIndex: try uniqueIndex("iviv"),
            nameIndex: try uniqueIndex("name"),
            privIndex: try uniqueIndex("priv")
        )
    }

    private static func decrypt(parsed: Parsed, credentialHex: String) throws -> SINFDecrypted {
        let user = parsed.schiAtoms[parsed.userIndex].payload
        let key = parsed.schiAtoms[parsed.keyIndex].payload
        let iviv = parsed.schiAtoms[parsed.ivivIndex].payload
        let namePayload = parsed.schiAtoms[parsed.nameIndex].payload
        let privPayload = parsed.schiAtoms[parsed.privIndex].payload
        guard iviv.count == 16 else {
            throw IPAPersonalizerError.sinfMalformed("Độ dài iviv không phải 16 byte (\(iviv.count)）")
        }
        guard user.count == 4, key.count == 4 else {
            throw IPAPersonalizerError.sinfMalformed("Độ dài selector user/key không phải 4 byte")
        }
        let credential = try credentialBytes(credentialHex)
        let credKey = Data(SINFKeybagCrypto.xorCredential(credential))
        let nameC = cString(namePayload)
        let iv = try SINFKeybagCrypto.md5(Data(nameC + iviv))
        let (cipher, trailer) = try splitPriv(privPayload)
        let clearData = try SINFKeybagCrypto.aes128CBC(cipher, key: credKey, iv: iv, encrypt: false)
        let clear = Array(clearData)
        guard clear.count >= 48,
              Array(clear[0..<4]) == Array("itun".utf8),
              Array(clear[20..<24]) == Array("key ".utf8),
              Array(clear[44..<48]) == Array("iviv".utf8) else {
            throw IPAPersonalizerError.sinfNotC1F2
        }
        return SINFDecrypted(
            clear: clear,
            user: user,
            key: key,
            name: String(decoding: nameC, as: UTF8.self),
            iviv: iviv,
            trailerLength: trailer
        )
    }

    private static func splitPriv(_ payload: [UInt8]) throws -> (cipher: Data, trailer: Int) {
        if payload.count > 0 && payload.count % 16 == 0 {
            return (Data(payload), 0)
        }
        if payload.count > 8 && (payload.count - 8) % 16 == 0 {
            guard payload.suffix(8).allSatisfy({ $0 == 0 }) else {
                throw IPAPersonalizerError.sinfMalformed("8 byte cuối của priv không phải đệm 0")
            }
            return (Data(payload.prefix(payload.count - 8)), 8)
        }
        throw IPAPersonalizerError.sinfMalformed("Độ dài priv không được hỗ trợ (\(payload.count) byte）")
    }

    private static func cString(_ bytes: [UInt8]) -> [UInt8] {
        if let zero = bytes.firstIndex(of: 0) { return Array(bytes[..<zero]) }
        return bytes
    }

    private static func makeNamePayload(oldLength: Int) -> [UInt8] {
        let name = Array(targetBuyer.utf8)
        if oldLength <= name.count { return name }
        return name + [UInt8](repeating: 0, count: oldLength - name.count)
    }

    static func credentialBytes(_ hex: String) throws -> Data {
        let chars = Array(hex.utf8)
        guard chars.count == 32 else {
            throw IPAPersonalizerError.cryptoFailed("credential phải là 32 ký tự thập lục phân")
        }
        func nibble(_ c: UInt8) -> UInt8? {
            switch c {
            case 48...57: return c - 48
            case 65...70: return c - 55
            case 97...102: return c - 87
            default: return nil
            }
        }
        var out: [UInt8] = []
        out.reserveCapacity(16)
        var i = 0
        while i < chars.count {
            guard let hi = nibble(chars[i]), let lo = nibble(chars[i + 1]) else {
                throw IPAPersonalizerError.cryptoFailed("credential chứa ký tự không phải thập lục phân")
            }
            out.append((hi << 4) | lo)
            i += 2
        }
        return Data(out)
    }
}
