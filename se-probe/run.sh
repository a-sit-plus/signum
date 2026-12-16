#!/bin/sh
# Shows that Signum's ML-DSA Secure Enclave keys are real: they sign, but cannot be exported in plaintext. Needs a Mac
# with macOS 26 and OpenSSL 3.5 or later. See "Proving Secure Enclave Backing" in DEVELOPMENT.md.
set -e
cd "$(dirname "$0")"
mkdir -p build

swiftc -parse-as-library ../supreme-mldsa/cinterop/MlDsaSwift/MlDsaSwift.swift create.swift -o build/create
swiftc sign.swift -o build/sign
swiftc export.swift -o build/export

cd build
echo "Signed by a key that cannot leave this Mac" > message.txt
./create create
./sign
for key in mldsa65-software mldsa87-software mldsa65-enclave mldsa87-enclave; do
  echo "OpenSSL, $key: $(openssl pkeyutl -verify -pubin -inkey $key.pem -rawin -in message.txt -sigfile $key.sig)"
done
./export || result=$?
./create delete
exit ${result:-0}
