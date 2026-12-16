// Signs a file with all four keys. Only Apple's CryptoKit, no Signum code. The enclave keys load as enclave keys.
import CryptoKit
import Foundation

func read(_ file: String) throws -> Data { try Data(contentsOf: URL(fileURLWithPath: file)) }
func write(_ signature: Data, _ name: String) throws {
  try signature.write(to: URL(fileURLWithPath: name + ".sig"))
  print("signed with", name)
}

let message = try read("message.txt")
try write(MLDSA65.PrivateKey(integrityCheckedRepresentation: read("mldsa65-software.key")).signature(for: message), "mldsa65-software")
try write(MLDSA87.PrivateKey(integrityCheckedRepresentation: read("mldsa87-software.key")).signature(for: message), "mldsa87-software")
try write(SecureEnclave.MLDSA65.PrivateKey(dataRepresentation: read("mldsa65-enclave.key")).signature(for: message), "mldsa65-enclave")
try write(SecureEnclave.MLDSA87.PrivateKey(dataRepresentation: read("mldsa87-enclave.key")).signature(for: message), "mldsa87-enclave")
