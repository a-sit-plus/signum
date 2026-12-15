// Creates (or deletes) four keys with Signum's own CryptoKit code, MlDsaSwift.swift, which is compiled into this tool.
// Checks that Signum's isSecureEnclaveBacked tells enclave and software keys apart.
// For each key: NAME.key is what Signum would store in the Keychain, NAME.pub the raw public key, NAME.pem the same for OpenSSL.
import Foundation

func pem(_ publicKey: Data, _ bits: Int) -> String {  // RFC 9881: fixed header, then the raw public key
  let header: [UInt8] = bits == 65
    ? [0x30, 0x82, 0x07, 0xb2, 0x30, 0x0b, 6, 9, 0x60, 0x86, 0x48, 1, 0x65, 3, 4, 3, 18, 3, 0x82, 0x07, 0xa1, 0]
    : [0x30, 0x82, 0x0a, 0x32, 0x30, 0x0b, 6, 9, 0x60, 0x86, 0x48, 1, 0x65, 3, 4, 3, 19, 3, 0x82, 0x0a, 0x21, 0]
  return "-----BEGIN PUBLIC KEY-----\n\((Data(header) + publicKey).base64EncodedString(options: .lineLength64Characters))\n-----END PUBLIC KEY-----\n"
}

@main struct Create {
  static func main() throws {
    for (name, bits, enclave) in [("mldsa65-software", 65, false), ("mldsa87-software", 87, false),
                                  ("mldsa65-enclave", 65, true), ("mldsa87-enclave", 87, true)] {
      switch CommandLine.arguments.last {
      case "create":
        let key = try SignumMlDsa.generate(bits, accessControl: nil, secureEnclave: enclave)
        guard SignumMlDsa.isSecureEnclaveBacked(bits, keyBlob: key.keyBlob) == enclave else { fatalError("\(name): isSecureEnclaveBacked is wrong") }
        try key.keyBlob.write(to: URL(fileURLWithPath: name + ".key"))
        try key.publicKey.write(to: URL(fileURLWithPath: name + ".pub"))
        try pem(key.publicKey, bits).write(toFile: name + ".pem", atomically: true, encoding: .utf8)
      case "delete":
        for end in [".key", ".pub", ".pem", ".sig"] { try? FileManager.default.removeItem(atPath: name + end) }
      default: fatalError("usage: create create|delete")
      }
      print(CommandLine.arguments.last!, name)
    }
  }
}
