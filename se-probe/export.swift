// Tries to get the private key out of all four keys, the same way for each. Only Apple's CryptoKit, no Signum code.
// Software keys must come out, or the attempts are worthless. Enclave keys must not.
import CryptoKit
import Foundation

/// Attempt 1: CryptoKit's own export. Enclave keys have no export function, so all we can do is pass one off as a software key.
func exportWithCryptoKit(_ stored: Data, _ bits: Int) -> Bool {
  bits == 65 ? (try? MLDSA65.PrivateKey(integrityCheckedRepresentation: stored).seedRepresentation) != nil
             : (try? MLDSA87.PrivateKey(integrityCheckedRepresentation: stored).seedRepresentation) != nil
}

/// Attempt 2: an ML-DSA private key is made from a 32-byte seed. Is any 32-byte stretch of the stored key that seed?
func findSeed(_ stored: Data, _ publicKey: Data, _ bits: Int) -> Bool {
  (0...(stored.count - 32)).contains { i in
    let seed = stored[i..<(i + 32)]
    return bits == 65 ? (try? MLDSA65.PrivateKey(seedRepresentation: seed, publicKey: nil))?.publicKey.rawRepresentation == publicKey
                      : (try? MLDSA87.PrivateKey(seedRepresentation: seed, publicKey: nil))?.publicKey.rawRepresentation == publicKey
  }
}

/// Attempt 3: an expanded private key starts with the same 32 bytes as its public key (FIPS 204). Are they there without the public key?
func findExpandedKey(_ stored: Data, _ publicKey: Data) -> Bool {
  (0...(stored.count - 32)).contains { i in
    stored[i...].starts(with: publicKey.prefix(32)) && !stored[i...].starts(with: publicKey)
  }
}

var asExpected = true
for (name, bits, enclave) in [("mldsa65-software", 65, false), ("mldsa87-software", 87, false),
                              ("mldsa65-enclave", 65, true), ("mldsa87-enclave", 87, true)] {
  let stored = try Data(contentsOf: URL(fileURLWithPath: name + ".key"))
  let publicKey = try Data(contentsOf: URL(fileURLWithPath: name + ".pub"))
  let attempts = [exportWithCryptoKit(stored, bits), findSeed(stored, publicKey, bits), findExpandedKey(stored, publicKey)]
  let exported = attempts.contains(true)
  print(name, exported ? "PRIVATE KEY EXPORTED" : "export failed", "(CryptoKit, seed, expanded key: \(attempts))")
  if exported == enclave { asExpected = false }
}
print(asExpected ? "OK: software keys can be exported, enclave keys cannot" : "NOT OK")
exit(asExpected ? 0 : 1)
