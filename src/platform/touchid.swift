// Touch ID unlock: the Secure Enclave half. A P-256 key made in the Secure
// Enclave (never leaves it; the blob this returns is usable only on this
// Mac's enclave) answers ECDH requests only after Touch ID with the
// fingerprints enrolled when it was made. Everything else (the ephemeral
// key, HKDF, wrapping the vault key) is done by the Zig side in wiped memory:
// the only secret that crosses this file is the 32-byte shared secret, copied
// straight into the caller's buffer.
import CryptoKit
import Foundation
import LocalAuthentication

/// 1 when this Mac has a Secure Enclave and (if require_biometry) Touch ID
/// with at least one finger enrolled.
@_cdecl("bwt_available")
public func bwt_available(_ requireBiometry: Int32) -> Int32 {
    if !SecureEnclave.isAvailable { return 0 }
    if requireBiometry == 0 { return 1 }
    var err: NSError?
    return LAContext().canEvaluatePolicy(.deviceOwnerAuthenticationWithBiometrics, error: &err) ? 1 : 0
}

/// A new enclave key. Writes its blob (blob_cap bytes at most) and its public
/// key (65 bytes, X9.63). require_biometry 0 is for the test harness only:
/// the key then answers without Touch ID. Returns 0, or -1 on failure.
@_cdecl("bwt_enroll")
public func bwt_enroll(_ requireBiometry: Int32, _ blob: UnsafeMutablePointer<UInt8>, _ blobCap: Int, _ blobLen: UnsafeMutablePointer<Int>,
                       _ pub: UnsafeMutablePointer<UInt8>) -> Int32 {
    var flags: SecAccessControlCreateFlags = [.privateKeyUsage]
    if requireBiometry != 0 { flags.insert(.biometryCurrentSet) }
    var cfErr: Unmanaged<CFError>?
    guard let ac = SecAccessControlCreateWithFlags(nil, kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly, flags, &cfErr) else { return -1 }
    guard let key = try? SecureEnclave.P256.KeyAgreement.PrivateKey(accessControl: ac) else { return -1 }
    let data = key.dataRepresentation
    let p = key.publicKey.x963Representation
    if data.count > blobCap || p.count != 65 { return -1 }
    data.copyBytes(to: blob, count: data.count)
    blobLen.pointee = data.count
    p.copyBytes(to: pub, count: 65)
    return 0
}

/// Results of bwt_agree.
let BWT_OK: Int32 = 0, BWT_CANCELED: Int32 = 1, BWT_LOCKOUT: Int32 = 2, BWT_INVALID: Int32 = 3, BWT_FAILED: Int32 = 4

/// ECDH of the enclave key in `blob` with the public key `peer` (65 bytes,
/// X9.63), after Touch ID with `reason` in the prompt; the 32-byte shared
/// secret goes to `out`. BWT_CANCELED: the user canceled or chose the
/// password; BWT_LOCKOUT: Touch ID is locked until the Mac's password is
/// entered; BWT_INVALID: the key is gone (fingerprints changed, another Mac,
/// a damaged blob); BWT_FAILED: anything else.
@_cdecl("bwt_agree")
public func bwt_agree(_ blob: UnsafePointer<UInt8>, _ blobLen: Int, _ peer: UnsafePointer<UInt8>, _ reason: UnsafePointer<CChar>,
                      _ out: UnsafeMutablePointer<UInt8>) -> Int32 {
    let ctx = LAContext()
    ctx.localizedReason = String(cString: reason)
    ctx.touchIDAuthenticationAllowableReuseDuration = 0
    let peerKey: P256.KeyAgreement.PublicKey
    do {
        peerKey = try P256.KeyAgreement.PublicKey(x963Representation: Data(bytes: peer, count: 65))
    } catch { return BWT_INVALID }
    do {
        let key = try SecureEnclave.P256.KeyAgreement.PrivateKey(dataRepresentation: Data(bytes: blob, count: blobLen), authenticationContext: ctx)
        let secret = try key.sharedSecretFromKeyAgreement(with: peerKey)
        let n = secret.withUnsafeBytes { raw -> Int in
            if raw.count != 32 { return 0 }
            out.update(from: raw.bindMemory(to: UInt8.self).baseAddress!, count: 32)
            return 32
        }
        return n == 32 ? BWT_OK : BWT_FAILED
    } catch let e as LAError {
        switch e.code {
        case .userCancel, .userFallback, .systemCancel, .appCancel: return BWT_CANCELED
        case .biometryLockout: return BWT_LOCKOUT
        case .biometryNotEnrolled, .biometryNotAvailable, .invalidContext: return BWT_INVALID
        default: return BWT_FAILED
        }
    } catch {
        let ns = error as NSError
        if ns.domain == LAErrorDomain {
            switch ns.code {
            case LAError.userCancel.rawValue, LAError.userFallback.rawValue, LAError.systemCancel.rawValue, LAError.appCancel.rawValue: return BWT_CANCELED
            case LAError.biometryLockout.rawValue: return BWT_LOCKOUT
            default: return BWT_FAILED
            }
        }
        // the enclave refused the blob: made with other fingerprints, on
        // another Mac, or damaged
        if ns.domain == NSOSStatusErrorDomain && (ns.code == Int(errSecItemNotFound) || ns.code == Int(errSecAuthFailed) || ns.code == -25293 || ns.code == Int(errSecDecode) || ns.code == Int(errSecParam)) {
            return BWT_INVALID
        }
        if error is CryptoKitError { return BWT_INVALID }
        return BWT_FAILED
    }
}
