import Foundation
#if canImport(CommonCrypto)
import CommonCrypto
#endif

/// MD5 / AES-128-CBC (không padding) dùng cho bản ghi priv của SINF c1f2.
enum SINFKeybagCrypto {
    static func md5(_ data: Data) throws -> Data {
        #if canImport(CommonCrypto)
        var digest = [UInt8](repeating: 0, count: Int(CC_MD5_DIGEST_LENGTH))
        data.withUnsafeBytes { raw in
            _ = CC_MD5(raw.baseAddress, CC_LONG(data.count), &digest)
        }
        return Data(digest)
        #else
        // shortcut: Nền tảng không phải Apple không có CommonCrypto; iOS 17 / kiểm thử host macOS đều dùng bản triển khai phía trên.
        throw IPAPersonalizerError.cryptoFailed("Nền tảng hiện tại thiếu CommonCrypto")
        #endif
    }

    static func aes128CBC(_ data: Data, key: Data, iv: Data, encrypt: Bool) throws -> Data {
        guard key.count == 16, iv.count == 16 else {
            throw IPAPersonalizerError.cryptoFailed("AES-128-CBC cần khoá 16 byte và IV 16 byte")
        }
        guard data.count % 16 == 0 else {
            throw IPAPersonalizerError.cryptoFailed("Chế độ AES-128-CBC không padding yêu cầu độ dài dữ liệu là bội số của 16 (hiện tại  \(data.count)）")
        }
        if data.isEmpty { return Data() }
        #if canImport(CommonCrypto)
        let byteCount = data.count
        var output = Data(count: byteCount)
        var moved = 0
        var status: CCCryptorStatus = 0
        key.withUnsafeBytes { keyRaw in
            iv.withUnsafeBytes { ivRaw in
                data.withUnsafeBytes { inRaw in
                    output.withUnsafeMutableBytes { outRaw in
                        // options truyền 0: CBC và không thêm padding (CCCrypt chỉ đệm khối khi có kCCOptionPKCS7Padding).
                        status = CCCrypt(
                            CCOperation(encrypt ? kCCEncrypt : kCCDecrypt),
                            CCAlgorithm(kCCAlgorithmAES),
                            CCOptions(0),
                            keyRaw.baseAddress,
                            key.count,
                            ivRaw.baseAddress,
                            inRaw.baseAddress,
                            byteCount,
                            outRaw.baseAddress,
                            byteCount,
                            &moved
                        )
                    }
                }
            }
        }
        guard status == kCCSuccess, moved == byteCount else {
            throw IPAPersonalizerError.cryptoFailed("CCCrypt trả trạng thái \(status)")
        }
        return output
        #else
        throw IPAPersonalizerError.cryptoFailed("Nền tảng hiện tại thiếu CommonCrypto")
        #endif
    }

    static func xorCredential(_ credential: Data) -> Data {
        Data(credential.map { $0 ^ 0x30 })
    }
}
