// CryptoKit ML-DSA (iOS 26+) for Kotlin/Native. CryptoKit has no Objective-C headers, so this file exposes the
// operations Supreme needs as @objc classes; swiftc emits the Objective-C header that cinterop consumes.

import CryptoKit
import Foundation
import LocalAuthentication
import Security

/// Error domain and codes understood by the Kotlin side.
@objc public enum SignumMlDsaErrorCode: Int {
  /// User authentication was cancelled or failed.
  case unlockFailed = 1
  /// The OS, device, or parameter set does not support the requested operation.
  case unsupported = 2
  /// Anything else (invalid key blob, CryptoKit failure, ...).
  case failed = 3
  /// An imported key is invalid, e.g. its seed does not belong to the given public key.
  case invalidKey = 4
}

private let errorDomain = "at.asitplus.signum.supreme.mldsa"

private func mlDsaError(_ code: SignumMlDsaErrorCode, _ message: String, _ underlying: Error? = nil) -> NSError {
  var info: [String: Any] = [NSLocalizedDescriptionKey: message]
  if let underlying { info[NSUnderlyingErrorKey] = underlying as NSError }
  return NSError(domain: errorDomain, code: code.rawValue, userInfo: info)
}

/// LocalAuthentication and Security-framework authentication failures surface as these.
private func isAuthenticationFailure(_ error: Error) -> Bool {
  let ns = error as NSError
  if ns.domain == LAErrorDomain { return true }
  if ns.domain == NSOSStatusErrorDomain {
    return ns.code == Int(errSecUserCanceled) || ns.code == Int(errSecAuthFailed)
      || ns.code == Int(errSecInteractionNotAllowed)
  }
  if let underlying = ns.userInfo[NSUnderlyingErrorKey] as? Error { return isAuthenticationFailure(underlying) }
  return false
}

private func mapError(_ error: Error, _ operation: String) -> NSError {
  if isAuthenticationFailure(error) {
    return mlDsaError(.unlockFailed, "\(operation): user authentication failed or was cancelled", error)
  }
  return mlDsaError(.failed, "\(operation) failed: \(error)", error)
}

@objc public class SignumMlDsaKey: NSObject {
  /// Raw FIPS 204 public key.
  @objc public let publicKey: Data
  /// Secure Enclave `dataRepresentation`, or the software key's `integrityCheckedRepresentation`.
  @objc public let keyBlob: Data
  /// The 32-byte FIPS 204 seed (`seedRepresentation`) of a software key; `nil` for Secure Enclave keys.
  @objc public let seed: Data?

  init(publicKey: Data, keyBlob: Data, seed: Data?) {
    self.publicKey = publicKey
    self.keyBlob = keyBlob
    self.seed = seed
  }
}

@objc public class SignumMlDsaSignature: NSObject {
  @objc public let signature: Data
  /// Raw public key of the key that produced the signature (restored from the blob).
  @objc public let publicKey: Data

  init(signature: Data, publicKey: Data) {
    self.signature = signature
    self.publicKey = publicKey
  }
}

/// Parameter sets are passed as 65 or 87.
@objc public class SignumMlDsa: NSObject {

  /// Whether this OS supports the parameter set, and (if `secureEnclave`) whether a Secure Enclave is available.
  @objc public class func isSupported(_ parameterSet: Int, secureEnclave: Bool) -> Bool {
    guard parameterSet == 65 || parameterSet == 87 else { return false }
    if #available(iOS 26.0, macOS 26.0, *) {
      return !secureEnclave || SecureEnclave.isAvailable
    }
    return false
  }

  /// Whether CryptoKit loads `keyBlob` as a Secure Enclave key, which it refuses for software keys. Never prompts the user.
  @objc public class func isSecureEnclaveBacked(_ parameterSet: Int, keyBlob: Data) -> Bool {
    guard #available(iOS 26.0, macOS 26.0, *) else { return false }
    switch parameterSet {
    case 65: return (try? SecureEnclave.MLDSA65.PrivateKey(dataRepresentation: keyBlob)) != nil
    case 87: return (try? SecureEnclave.MLDSA87.PrivateKey(dataRepresentation: keyBlob)) != nil
    default: return false
    }
  }

  /// Generates a key. `accessControl` applies to Secure Enclave keys only.
  @objc public class func generate(
    _ parameterSet: Int, accessControl: SecAccessControl?, secureEnclave: Bool
  ) throws -> SignumMlDsaKey {
    guard isSupported(parameterSet, secureEnclave: secureEnclave) else {
      throw mlDsaError(.unsupported, "ML-DSA-\(parameterSet) (Secure Enclave: \(secureEnclave)) is not supported here")
    }
    guard #available(iOS 26.0, macOS 26.0, *) else { throw mlDsaError(.unsupported, "requires iOS 26") }
    do {
      switch (parameterSet, secureEnclave) {
      case (65, true):
        let key = try accessControl.map { try SecureEnclave.MLDSA65.PrivateKey(accessControl: $0) }
          ?? SecureEnclave.MLDSA65.PrivateKey()
        return SignumMlDsaKey(publicKey: key.publicKey.rawRepresentation, keyBlob: key.dataRepresentation, seed: nil)
      case (87, true):
        let key = try accessControl.map { try SecureEnclave.MLDSA87.PrivateKey(accessControl: $0) }
          ?? SecureEnclave.MLDSA87.PrivateKey()
        return SignumMlDsaKey(publicKey: key.publicKey.rawRepresentation, keyBlob: key.dataRepresentation, seed: nil)
      case (65, false):
        let key = try MLDSA65.PrivateKey()
        return SignumMlDsaKey(
          publicKey: key.publicKey.rawRepresentation, keyBlob: key.integrityCheckedRepresentation,
          seed: key.seedRepresentation)
      case (87, false):
        let key = try MLDSA87.PrivateKey()
        return SignumMlDsaKey(
          publicKey: key.publicKey.rawRepresentation, keyBlob: key.integrityCheckedRepresentation,
          seed: key.seedRepresentation)
      default:
        throw mlDsaError(.unsupported, "ML-DSA-\(parameterSet) is not supported")
      }
    } catch let error as NSError where error.domain == errorDomain {
      throw error
    } catch {
      throw mapError(error, "ML-DSA-\(parameterSet) key generation")
    }
  }

  /// Restores a software key from its 32-byte FIPS 204 seed. With `publicKey` (raw FIPS 204 encoding), CryptoKit checks
  /// that the seed generates it. An invalid seed or public key, or one that does not match, throws `invalidKey`.
  @objc public class func importSeed(_ parameterSet: Int, seed: Data, publicKey: Data?) throws -> SignumMlDsaKey {
    guard isSupported(parameterSet, secureEnclave: false) else {
      throw mlDsaError(.unsupported, "ML-DSA-\(parameterSet) is not supported here")
    }
    guard #available(iOS 26.0, macOS 26.0, *) else { throw mlDsaError(.unsupported, "requires iOS 26") }
    do {
      switch parameterSet {
      case 65:
        let key = try MLDSA65.PrivateKey(
          seedRepresentation: seed, publicKey: try publicKey.map { try MLDSA65.PublicKey(rawRepresentation: $0) })
        return SignumMlDsaKey(
          publicKey: key.publicKey.rawRepresentation, keyBlob: key.integrityCheckedRepresentation,
          seed: key.seedRepresentation)
      case 87:
        let key = try MLDSA87.PrivateKey(
          seedRepresentation: seed, publicKey: try publicKey.map { try MLDSA87.PublicKey(rawRepresentation: $0) })
        return SignumMlDsaKey(
          publicKey: key.publicKey.rawRepresentation, keyBlob: key.integrityCheckedRepresentation,
          seed: key.seedRepresentation)
      default:
        throw mlDsaError(.unsupported, "ML-DSA-\(parameterSet) is not supported")
      }
    } catch let error as NSError where error.domain == errorDomain {
      throw error
    } catch {
      throw mlDsaError(
        .invalidKey, "ML-DSA-\(parameterSet) key import: the seed or public key is invalid, or they do not match", error)
    }
  }

  /// Signs `message` (pure ML-DSA, empty context) with the key restored from `keyBlob`.
  /// A blob that does not load as a software key is a Secure Enclave key, for which `context` carries user authentication.
  @objc public class func sign(
    _ parameterSet: Int, keyBlob: Data, context: LAContext?, message: Data
  ) throws -> SignumMlDsaSignature {
    guard #available(iOS 26.0, macOS 26.0, *) else { throw mlDsaError(.unsupported, "requires iOS 26") }
    do {
      switch parameterSet {
      case 65:
        if let key = try? MLDSA65.PrivateKey(integrityCheckedRepresentation: keyBlob) {
          return SignumMlDsaSignature(signature: try key.signature(for: message), publicKey: key.publicKey.rawRepresentation)
        }
        let key = try SecureEnclave.MLDSA65.PrivateKey(dataRepresentation: keyBlob, authenticationContext: context)
        return SignumMlDsaSignature(signature: try key.signature(for: message), publicKey: key.publicKey.rawRepresentation)
      case 87:
        if let key = try? MLDSA87.PrivateKey(integrityCheckedRepresentation: keyBlob) {
          return SignumMlDsaSignature(signature: try key.signature(for: message), publicKey: key.publicKey.rawRepresentation)
        }
        let key = try SecureEnclave.MLDSA87.PrivateKey(dataRepresentation: keyBlob, authenticationContext: context)
        return SignumMlDsaSignature(signature: try key.signature(for: message), publicKey: key.publicKey.rawRepresentation)
      default:
        throw mlDsaError(.unsupported, "ML-DSA-\(parameterSet) is not supported")
      }
    } catch let error as NSError where error.domain == errorDomain {
      throw error
    } catch {
      throw mapError(error, "ML-DSA-\(parameterSet) signing")
    }
  }

  /// Verifies a pure ML-DSA signature with CryptoKit.
  @objc public class func verify(_ parameterSet: Int, publicKey: Data, message: Data, signature: Data) -> Bool {
    guard #available(iOS 26.0, macOS 26.0, *) else { return false }
    switch parameterSet {
    case 65: return (try? MLDSA65.PublicKey(rawRepresentation: publicKey))?.isValidSignature(signature, for: message) ?? false
    case 87: return (try? MLDSA87.PublicKey(rawRepresentation: publicKey))?.isValidSignature(signature, for: message) ?? false
    default: return false
    }
  }
}
