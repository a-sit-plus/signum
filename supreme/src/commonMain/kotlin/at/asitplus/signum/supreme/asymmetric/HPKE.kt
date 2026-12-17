package at.asitplus.signum.supreme.asymmetric

import at.asitplus.catchingUnwrapped
import at.asitplus.signum.indispensable.SecretExposure
import at.asitplus.signum.UnsupportedCryptoException
import at.asitplus.signum.indispensable.ECCurve
import at.asitplus.signum.indispensable.agree.KeyAgreementPrivateValue
import at.asitplus.signum.indispensable.agree.KeyAgreementPublicValue
import at.asitplus.signum.indispensable.agree.keyAgreement
import at.asitplus.signum.indispensable.kdf.HKDF
import at.asitplus.signum.indispensable.misc.BitLength
import at.asitplus.signum.indispensable.misc.bytes
import at.asitplus.signum.indispensable.nativeDigest
import at.asitplus.signum.indispensable.requireBuiltIn
import at.asitplus.signum.indispensable.sign.EcdsaPrivateKey
import at.asitplus.signum.indispensable.sign.EcdsaPublicKey
import at.asitplus.signum.indispensable.sign.Signer
import at.asitplus.signum.indispensable.symmetric.*
import at.asitplus.signum.internals.xor
import at.asitplus.signum.supreme.agree.Ephemeral
import at.asitplus.signum.supreme.kdf.expandStep
import at.asitplus.signum.supreme.kdf.extractStep
import at.asitplus.signum.supreme.symmetric.Encryptor
import at.asitplus.signum.supreme.symmetric.decrypt
import com.ionspin.kotlin.bignum.integer.BigInteger
import com.ionspin.kotlin.bignum.integer.Sign
import kotlin.experimental.and

/** I2OSP (Integer To Octet String Primitive) for case len = 1 only */
@Suppress("NOTHING_TO_INLINE")
private inline fun i2ospForLen1(value: Byte): ByteArray = byteArrayOf(value)

/** I2OSP (Integer To Octet String Primitive) for case len = 1 only */
@Suppress("NOTHING_TO_INLINE")
private inline fun i2ospForLen1(value: Int): ByteArray {
    require (value in 0..0xff)
    return i2ospForLen1((value and 0xff).toByte())
}

/** I2OSP (Integer To Octet String Primitive) for case len = 2 only */
@Suppress("NOTHING_TO_INLINE")
private inline fun i2ospForLen2(value: Int): ByteArray {
    require(value in 0..0xffff)
    return byteArrayOf(((value shr 8) and 0xff).toByte(), (value and 0xff).toByte())
}

@Suppress("NOTHING_TO_INLINE")
private inline fun os2ip(value: ByteArray): BigInteger = BigInteger.fromByteArray(value, Sign.POSITIVE)

private fun concat(vararg datas: ByteArray): ByteArray {
    val totalSize = datas.sumOf { it.size }
    val result = ByteArray(totalSize)
    val _ = datas.fold(0, { offset, data ->
        data.copyInto(result, destinationOffset = offset)
        return@fold offset+data.size
    })
    return result
}

private interface SuiteKDFContext {
    val kdf: HPKE.KDF
    /** RFC 9180 suite_id */
    val suiteId: ByteArray
}

/** RFC 9180 HPKE */
class HPKE<SecretKey,PublicKey>(val kem: KEM<PublicKey,SecretKey>, override val kdf: KDF, val aead: AEAD): SuiteKDFContext {

    data class KeyPair<SecretKey, PublicKey>(
        /** secret key */
        val sk: SecretKey,
        /** public key */
        val pk: PublicKey)

    data class EncapResult(
        /** symmetric key (RFC 9180: shared_secret) */
        val sharedSecret: ByteArray,
        /** encapsulated key (RFC 9180: enc) */
        val encapsulatedSecret: ByteArray)

    data class SenderSetupResult(
        /** encapsulated key (RFC 9180: enc) */
        val encapsulatedSecret: ByteArray,
        /** sending context */
        val context: HPKE.Context.S
    )

    data class SealOneShotResult(
        /** encapsulated key (RFC 9180: enc) */
        val encapsulatedSecret: ByteArray,
        /** ciphertext (RFC 9180: ct) */
        val ciphertext: ByteArray
    )

    data class ExportOneShotSenderResult(
        /** encapsulated key (RFC 9180: enc) */
        val encapsulatedSecret: ByteArray,
        /** exported shared secret */
        val exported: ByteArray
    )


    class MessageLimitReachedError: Throwable()

    interface KDF {
        /** RFC 9180 kdf_id */
        val kdfId: Int

        /**
         * The output size of the [Extract] function in bytes.
         */
        val Nh: BitLength

        /**
         * Extract a pseudorandom key of fixed length [Nh] bytes from input keying material [ikm]
         * and an optional byte string [salt].
         */
        suspend fun Extract(salt: ByteArray?, ikm: ByteArray): ByteArray

        /**
         * Expand a pseudorandom key [prk] using optional string [info] into [L] bytes of output keying material.
         */
        suspend fun Expand(prk: ByteArray, info: ByteArray, L: BitLength): ByteArray

        companion object {
            /** bridges from HPKE KDF definition to signum's HKDF definition */
            private data class SignumHKDFProxy(override val kdfId: Int, private val hkdf: HKDF) : HPKE.KDF {
                override val Nh: BitLength
                    get() = BitLength.fromBytes(hkdf.outputLength)

                override suspend fun Expand(prk: ByteArray, info: ByteArray, L: BitLength) =
                    hkdf.expandStep(prk, info, L)

                override suspend fun Extract(salt: ByteArray?, ikm: ByteArray) =
                    hkdf.extractStep(salt, ikm)
            }

            /** well-known KDFs as referenced in RFC9180 section 7.2 */
            val HKDF_SHA256: HPKE.KDF = SignumHKDFProxy(kdfId = 0x0001, hkdf = HKDF.SHA256)
            val HKDF_SHA384: HPKE.KDF = SignumHKDFProxy(kdfId = 0x0002, hkdf = HKDF.SHA384)
            val HKDF_SHA512: HPKE.KDF = SignumHKDFProxy(kdfId = 0x0003, hkdf = HKDF.SHA512)
        }
    }
    interface KEM<PublicKey, SecretKey> {
        /** RFC 9180 kem_id */
        val kemId: Int
        /**
         * The length in bytes of a KEM shared secret produced by this KEM.
         */
        val Nsecret: BitLength

        /**
         * The length in bytes of an encapsulated key produced by this KEM.
         */
        val Nenc: BitLength

        /**
         * The length in bytes of an encoded public key for this KEM.
         */
        val Npk: BitLength

        /**
         * Randomized algorithm to generate a key pair (skX, pkX).
         */
        suspend fun GenerateKeyPair(): KeyPair<SecretKey, PublicKey>

        /**
         * Deterministic algorithm to derive a key pair (skX, pkX) from the byte string [ikm],
         * where ikm SHOULD have at least Nsk bytes of entropy.
         */
        suspend fun DeriveKeyPair(ikm: ByteArray): KeyPair<SecretKey, PublicKey>

        /**
         * Produce a byte string of length [Npk] encoding the public key [pkX].
         */
        fun SerializePublicKey(pkX: PublicKey): ByteArray

        /**
         * Parse a byte string of length [Npk] to recover a public key. This function can raise a DeserializeError
         * error upon [pkXm] deserialization failure.
         *
         * More lenient than RFC 9180 Section 7.1.1: the DHKEMs also accept a compressed point. [SerializePublicKey] and
         * [Encap] always produce the uncompressed encoding.
         */
        fun DeserializePublicKey(pkXm: ByteArray): PublicKey

        /**
         * Randomized algorithm to generate an ephemeral, fixed-length symmetric key (the KEM shared secret)
         * and a fixed-length encapsulation of that key that can be decapsulated by the holder of the private
         * key corresponding to pkR. This function can raise an EncapError on encapsulation failure.
         */
        suspend fun Encap(pkR: PublicKey, ikm: ByteArray? = null): EncapResult

        /**
         * Deterministic algorithm using the private key [skR] to recover the ephemeral symmetric key (the KEM
         * shared secret) from its encapsulated representation [enc]. This function can raise a DecapError on
         * decapsulation failure.
         */
        suspend fun Decap(enc: ByteArray, skR: SecretKey): ByteArray

        interface WithAuthEncapDecap<PublicKey, SecretKey> : KEM<PublicKey, SecretKey> {
            /**
             * Same as [Encap](), and the outputs encode an assurance that the KEM shared secret was generated
             * by the holder of the private key skS.
             */
            suspend fun AuthEncap(pkR: PublicKey, skS: SecretKey, ikm: ByteArray? = null): EncapResult
            /**
             * Same as [Decap](), and the recipient is assured that the KEM shared secret was generated by the
             * holder of the private key skS.
             */
            suspend fun AuthDecap(enc: ByteArray, skR: SecretKey, pkS: PublicKey): ByteArray
        }
        interface WithSerializablePrivateKey<PublicKey, SecretKey> : KEM<PublicKey, SecretKey> {
            /**
             * The length in bytes of an encoded private key for this KEM.
             */
            val Nsk: BitLength
            /**
             * Produce a byte string of length [Nsk] encoding the private key [skX].
             * @throws UnsupportedCryptoException if [skX] does not expose its private key, such as a key in a platform key store
             */
            fun SerializePrivateKey(skX: SecretKey): ByteArray
            /**
             * Parse a byte string of length [Nsk] to recover a private key.
             * @throws IllegalArgumentException if [skXm] is not [Nsk] long or does not encode a valid private key
             * (RFC 9180 DeserializeError)
             */
            fun DeserializePrivateKey(skXm: ByteArray): SecretKey
        }

        companion object {
            /** well-known KEMs as specified in RFC9180 section 7.1 */
            val DHKEM_P256_HKDF_SHA256 = DHKEM(0x0010, KDF.HKDF_SHA256, ECCurve.SECP_256_R_1)
            val DHKEM_P384_HKDF_SHA384 = DHKEM(0x0011, KDF.HKDF_SHA384, ECCurve.SECP_384_R_1)
            val DHKEM_P521_HKDF_SHA512 = DHKEM(0x0012, KDF.HKDF_SHA512, ECCurve.SECP_521_R_1)
            val DHKEM_X25519_HKDF_SHA256: DHKEM get() = throw UnsupportedCryptoException("X.25519 is unsupported for now")
            val DHKEM_X448_HKDF_SHA512: DHKEM get() = throw UnsupportedCryptoException("X.448 is unsupported for now")
        }
    }
    interface AEAD {
        /** RFC 9180 aead_id */
        val aeadId: Int
        /**
         * The length in bytes of a key for this algorithm.
         */
        val Nk: BitLength

        /**
         * The length in bytes of a nonce for this algorithm.
         */
        val Nn: BitLength

        /**
         * The length in bytes of the authentication tag for this algorithm.
         */
        val Nt: BitLength

        /**
         * Encrypt and authenticate plaintext [pt] with associated data aad using symmetric key [key] and nonce [nonce],
         * yielding ciphertext and tag `ct`. This function can raise a [MessageLimitReachedError] upon failure.
         */
        suspend fun Seal(key: ByteArray, nonce: ByteArray, aad: ByteArray?, pt: ByteArray): ByteArray
        /**
         * Decrypt ciphertext and tag [ct] using associated data [aad] with symmetric key [key] and nonce [nonce],
         * returning plaintext message `pt`. This function can raise an OpenError or [MessageLimitReachedError] upon
         * failure.
         */
        suspend fun Open(key: ByteArray, nonce: ByteArray, aad: ByteArray?, ct: ByteArray): ByteArray

        companion object {

            /** well-known AEADs as specified in RFC9180 section 7.3 */
            private data class SignumAEADProxy(
                override val aeadId: Int,
                private val alg: SymmetricEncryptionAlgorithm.AuthenticatedIntegrated<NonceTrait.Required>
            ) : HPKE.AEAD {
                override val Nk get() = alg.keySize
                override val Nn get() = alg.nonceSize
                override val Nt get() = alg.authTagSize

                override suspend fun Seal(key: ByteArray, nonce: ByteArray, aad: ByteArray?, pt: ByteArray): ByteArray {
                    val box =  Encryptor(alg, key, null, nonce, aad).encrypt(pt)
                    //val box = runBlocking { alg.keyFrom(key).encrypt(pt, aad) }
                    return box.encryptedData + box.authTag
                }

                override suspend fun Open(key: ByteArray, nonce: ByteArray, aad: ByteArray?, ct: ByteArray): ByteArray {
                    require(ct.size >= Nt.bytes.toInt())
                    val ciphertext = ct.copyOfRange(0, ct.size - Nt.bytes.toInt())
                    val tag = ct.copyOfRange(ct.size - Nt.bytes.toInt(), ct.size)
                    val box = alg.sealedBox.withNonce(nonce).from(ciphertext, tag)
                    return box.decrypt(alg.keyFrom(key), aad ?: byteArrayOf())
                }
            }
            val AES_128_GCM: AEAD = SignumAEADProxy(0x0001, SymmetricEncryptionAlgorithm.AES_128.GCM)
            val AES_256_GCM: AEAD = SignumAEADProxy(0x0002, SymmetricEncryptionAlgorithm.AES_256.GCM)
            val CHACHA20POLY1305: AEAD = SignumAEADProxy(0x0003, SymmetricEncryptionAlgorithm.ChaCha20Poly1305)
            val EXPORT_ONLY = object : AEAD {
                override val aeadId get() = 0xFFFF
                private val NOPE: Nothing get() = throw UnsupportedOperationException("EXPORT_ONLY AEAD may only be used for secret export")
                override val Nt get() = 0.bytes
                override val Nk get() = 0.bytes
                override val Nn get() = 0.bytes
                override suspend fun Open(key: ByteArray, nonce: ByteArray, aad: ByteArray?, ct: ByteArray) = NOPE
                override suspend fun Seal(key: ByteArray, nonce: ByteArray, aad: ByteArray?, pt: ByteArray) = NOPE
            }
        }
    }

    companion object {
        private suspend fun SuiteKDFContext.LabeledExtract(salt: ByteArray?, label: ByteArray, ikm: ByteArray): ByteArray {
            val labeled_ikm = concat("HPKE-v1".encodeToByteArray(), suiteId, label, ikm)
            return kdf.Extract(salt, labeled_ikm)
        }

        private suspend fun SuiteKDFContext.LabeledExpand(prk: ByteArray, label: ByteArray, info: ByteArray, L: BitLength): ByteArray {
            val labeled_info = concat(i2ospForLen2(L.bytes.toInt()), "HPKE-v1".encodeToByteArray(),
                suiteId, label,info)
            return kdf.Expand(prk, labeled_info, L)
        }
    }

    data class DHKEM(override val kemId: Int, override val kdf: HPKE.KDF, private val dhGroup: ECCurve) :
        KEM<KeyAgreementPublicValue.ECDH, KeyAgreementPrivateValue.ECDH>,
        KEM.WithAuthEncapDecap<KeyAgreementPublicValue.ECDH, KeyAgreementPrivateValue.ECDH>,
        KEM.WithSerializablePrivateKey<KeyAgreementPublicValue.ECDH, KeyAgreementPrivateValue.ECDH>,
        SuiteKDFContext
    {
        private val curve = dhGroup.requireBuiltIn()
        override val suiteId = concat("KEM".encodeToByteArray(), i2ospForLen2(kemId))
        private suspend fun DH(sk: KeyAgreementPrivateValue.ECDH, pk: KeyAgreementPublicValue.ECDH) =
              sk.keyAgreement(pk)

        override val Nsecret get() = dhGroup.nativeDigest.outputLength
        override val Nenc get() = Npk
        // uncompressed encoding 0x04 || x || y, each coordinate in whole bytes (133 for P-521, RFC 9180 Section 7.1)
        override val Npk get() = (2u * curve.coordinateLength.bytes + 1u).bytes
        override val Nsk get() = dhGroup.scalarLength

        /** Exports the generated key, so that [SerializePrivateKey] can encode it. A provider may keep its key to itself. */
        @OptIn(SecretExposure::class)
        override suspend fun GenerateKeyPair(): KeyPair<KeyAgreementPrivateValue.ECDH, KeyAgreementPublicValue.ECDH> {
            val generated = KeyAgreementPrivateValue.ECDH.Ephemeral(curve = dhGroup)
            val exported = catchingUnwrapped {
                (generated as? Signer.WithExportableKey)?.exportPrivateKey() as? KeyAgreementPrivateValue.ECDH
            }.getOrNull()
            return (exported ?: generated).let { KeyPair(it, it.publicValue) }
        }

        /** The sender's ephemeral key is used once and never serialized, so it stays where it was generated. */
        private suspend fun ephemeralKeyPair(ikm: ByteArray?) =
            if (ikm != null) DeriveKeyPair(ikm)
            else KeyAgreementPrivateValue.ECDH.Ephemeral(curve = dhGroup).let { KeyPair(it, it.publicValue) }

        override suspend fun DeriveKeyPair(ikm: ByteArray): KeyPair<KeyAgreementPrivateValue.ECDH, KeyAgreementPublicValue.ECDH> {
            val dkp_prk = LabeledExtract(byteArrayOf(), "dkp_prk".encodeToByteArray(), ikm)
            var sk = BigInteger.ZERO
            var counter = 0
            while (sk.isZero() || sk >= dhGroup.order) {
                if (counter > 255) throw RuntimeException("DeriveKeyPairError")
                val bytes = LabeledExpand(dkp_prk, "candidate".encodeToByteArray(), i2ospForLen1(counter), dhGroup.scalarLength)
                if (dhGroup == ECCurve.SECP_521_R_1) bytes[0] = bytes[0] and 0x01.toByte()
                sk = os2ip(bytes)
                counter += 1
            }
            val key = EcdsaPrivateKey.WithPublicKey(sk, curve)
            return KeyPair(key, key.publicValue)
        }

        override fun SerializePublicKey(pkX: KeyAgreementPublicValue.ECDH) = pkX.asPublicKey().toAnsiX963Encoded(useCompressed = false)
        override fun DeserializePublicKey(pkXm: ByteArray): KeyAgreementPublicValue.ECDH = EcdsaPublicKey.fromAnsiX963Bytes(curve, pkXm)
        @OptIn(SecretExposure::class)
        override fun SerializePrivateKey(skX: KeyAgreementPrivateValue.ECDH) =
            (skX as? EcdsaPrivateKey.WithPublicKey ?: throw UnsupportedCryptoException("This private key cannot be serialized"))
                .privateKeyBytes
        override fun DeserializePrivateKey(skXm: ByteArray): KeyAgreementPrivateValue.ECDH {
            require(skXm.size == Nsk.bytes.toInt()) { "DHKEM private key must be ${Nsk.bytes} bytes, is ${skXm.size}" }
            return EcdsaPrivateKey.WithPublicKey(BigInteger.fromByteArray(skXm, Sign.POSITIVE), curve)
        }

        private suspend fun ExtractAndExpand(dh: ByteArray, kem_context: ByteArray): ByteArray {
            val eae_prk = LabeledExtract(byteArrayOf(), "eae_prk".encodeToByteArray(), dh)
            val shared_secret = LabeledExpand(eae_prk, "shared_secret".encodeToByteArray(), kem_context, Nsecret)
            return shared_secret
        }

        override suspend fun Encap(pkR: KeyAgreementPublicValue.ECDH, ikm: ByteArray?): EncapResult {
            val (skE, pkE) = ephemeralKeyPair(ikm)
            val dh = DH(skE, pkR)
            val enc = SerializePublicKey(pkE)
            val pkRm = SerializePublicKey(pkR)
            val kem_context = concat(enc, pkRm)
            val shared_secret = ExtractAndExpand(dh, kem_context)
            return EncapResult(shared_secret, enc)
        }

        override suspend fun Decap(enc: ByteArray, skR: KeyAgreementPrivateValue.ECDH): ByteArray {
            val pkE = DeserializePublicKey(enc)
            val dh = DH(skR, pkE)
            val pkRm = SerializePublicKey(skR.publicValue)
            val kem_context = concat(enc, pkRm)
            val shared_secret = ExtractAndExpand(dh, kem_context)
            return shared_secret
        }

        override suspend fun AuthEncap(
            pkR: KeyAgreementPublicValue.ECDH,
            skS: KeyAgreementPrivateValue.ECDH,
            ikm: ByteArray?
        ): EncapResult {
            val (skE, pkE) = ephemeralKeyPair(ikm)
            val dh = concat(DH(skE, pkR), DH(skS, pkR))
            val enc = SerializePublicKey(pkE)
            val pkRm = SerializePublicKey(pkR)
            val pkSm = SerializePublicKey(skS.publicValue)
            val kem_context = concat(enc, pkRm, pkSm)
            val shared_secret = ExtractAndExpand(dh, kem_context)
            return EncapResult(shared_secret, enc)
        }

        override suspend fun AuthDecap(
            enc: ByteArray,
            skR: KeyAgreementPrivateValue.ECDH,
            pkS: KeyAgreementPublicValue.ECDH
        ): ByteArray {
            val pkE = DeserializePublicKey(enc)
            val dh = concat(DH(skR, pkE), DH(skR, pkS))
            val pkRm = SerializePublicKey(skR.publicValue)
            val pkSm = SerializePublicKey(pkS)
            val kem_context  = concat(enc, pkRm, pkSm)
            val shared_secret = ExtractAndExpand(dh, kem_context)
            return shared_secret
        }
    }

    override val suiteId = concat(
        "HPKE".encodeToByteArray(), i2ospForLen2(kem.kemId),
        i2ospForLen2(kdf.kdfId), i2ospForLen2(aead.aeadId))

    enum class Mode(
        /** RFC 9180: mode_id */
        val modeId: Byte)
    {
        /** Unauthenticated sender, no pre-shared secret (RFC 9180: mode_base) */
        BASE(0x00),
        /** Authentication using a pre-shared secret (RFC 9180: mode_psk) */
        PSK(0x01),
        /** Sender authentication using a KEM keypair (RFC 9180: mode_auth) */
        AUTH(0x02),
        /** Authentication using both pre-shared secret and KEM keypair (RFC 9180: mode_auth_psk) */
        AUTH_PSK(0x03);

        val mode get() = byteArrayOf(modeId)
    }

    private interface ContextSharedInterface {
        suspend fun Export(exporter_context: ByteArray, L: BitLength): ByteArray
    }

    /**
     * An HPKE encryption context (RFC 9180 Section 5.2). It is stateful: every message advances its sequence number.
     * It is **not thread-safe**. Concurrent `Seal` or `Open` calls on one context can reuse a nonce, so use a context
     * from one coroutine at a time.
     */
    class Context internal constructor(
        private val suite: HPKE<*, *>,
        private val key: ByteArray,
        private val base_nonce: ByteArray,
        private val exporter_secret: ByteArray,
    ) : ContextSharedInterface {
        private val seq = ByteArray(suite.aead.Nn.bytes.toInt()) { 0 }

        fun ComputeNonce() = this.base_nonce xor this.seq
        private fun IncrementSeq() {
            // Check before mutating: a context at the limit keeps its counter, so it can never wrap to a used nonce.
            if (seq.all { it == 0xff.toByte() }) throw MessageLimitReachedError()
            this.seq.indices.reversed().forEach { i ->
                val v = seq[i].toUByte()
                if (v != 0xff.toUByte()) {
                    seq[i] = (v+1u).toByte()
                    return@IncrementSeq
                }
                seq[i] = 0x00
            }
            throw MessageLimitReachedError()
        }

        /** Exports a secret of [L] bits from this context, bound to [exporter_context] (RFC 9180 Section 5.3). */
        override suspend fun Export(exporter_context: ByteArray, L: BitLength): ByteArray {
            return suite.LabeledExpand(exporter_secret, "sec".encodeToByteArray(), exporter_context, L)
        }
        /** Sender-side context */
        inner class S: ContextSharedInterface by this@Context {
            /**
             * Encrypts [pt] with associated data [aad] and increments the sequence number.
             * @throws MessageLimitReachedError once the sequence number is exhausted
             */
            suspend fun Seal(aad: ByteArray, pt: ByteArray): ByteArray {
                val ct = suite.aead.Seal(key, ComputeNonce(), aad, pt)
                IncrementSeq()
                return ct
            }
        }
        /** Receiver-side context */
        inner class R: ContextSharedInterface by this@Context {
            /**
             * Decrypts [ct] with associated data [aad] and increments the sequence number.
             * @throws MessageLimitReachedError once the sequence number is exhausted
             */
            suspend fun Open(aad: ByteArray, ct: ByteArray): ByteArray {
                val pt = suite.aead.Open(key, ComputeNonce(), aad, ct)
                IncrementSeq()
                return pt
            }
        }
    }

    /**
     * Suspending faux-constructor for [Context] (public API: `hpke.Context(mode, …)`). Runs the RFC
     * 9180 key schedule (VerifyPSKInputs + the suspending `LabeledExtract`/`LabeledExpand`) against
     * this suite, then hands the fully-derived key material to [Context]'s private constructor.
     * A member function rather than an `init` block, because the key schedule is suspending.
     */
    suspend fun Context(
        mode: Mode,
        shared_secret: ByteArray,
        info: ByteArray,
        psk: ByteArray,
        psk_id: ByteArray,
    ): Context {
        /** RFC9180 VerifyPSKInputs */
        require(psk.isEmpty() == psk_id.isEmpty()) { "Inconsistent PSK inputs" }
        when (mode) {
            Mode.BASE, Mode.AUTH -> require(psk.isEmpty()) { "PSK provided when not needed" }
            /** In the PSK and AuthPSK modes, the PSK MUST have at least 32 bytes of entropy */
            Mode.PSK, Mode.AUTH_PSK -> require(psk.size >= 32) { "The PSK MUST have at least 32 bytes of entropy" }
        }
        val psk_id_hash = LabeledExtract(byteArrayOf(), "psk_id_hash".encodeToByteArray(), psk_id)
        val info_hash = LabeledExtract(byteArrayOf(), "info_hash".encodeToByteArray(), info)
        val key_schedule_context = concat(mode.mode, psk_id_hash, info_hash)
        val secret = LabeledExtract(shared_secret, "secret".encodeToByteArray(), psk)
        val key = LabeledExpand(secret, "key".encodeToByteArray(), key_schedule_context, aead.Nk)
        val base_nonce = LabeledExpand(secret, "base_nonce".encodeToByteArray(), key_schedule_context, aead.Nn)
        val exporter_secret = LabeledExpand(secret, "exp".encodeToByteArray(), key_schedule_context, kdf.Nh)
        return Context(this, key, base_nonce, exporter_secret)
    }

    /**
     * Sets up a sending [Context] in [Mode.BASE] for the recipient's public key [pkR] and application [info].
     * Returns the encapsulated key and the context.
     */
    suspend fun SetupBaseS(pkR: PublicKey, info: ByteArray): SenderSetupResult {
        val (shared_secret, enc) = kem.Encap(pkR)
        return SenderSetupResult(enc, Context(Mode.BASE, shared_secret, info, byteArrayOf(), byteArrayOf()).S())
    }

    /**
     * Sets up a receiving [Context] in [Mode.BASE] from the encapsulated key [enc], the recipient's private key [skR] and application [info].
     * Returns the receiving context.
     */
    suspend fun SetupBaseR(enc: ByteArray, skR: SecretKey, info: ByteArray): Context.R {
        val shared_secret = kem.Decap(enc, skR)
        return Context(Mode.BASE, shared_secret, info, byteArrayOf(), byteArrayOf()).R()
    }

    /**
     * Sets up a sending [Context] in [Mode.PSK] for the recipient's public key [pkR] and application [info].
     * The pre-shared key [psk] and its identifier [psk_id] are mixed into the key schedule.
     * Returns the encapsulated key and the context.
     */
    suspend fun SetupPSKS(pkR: PublicKey, info: ByteArray, psk: ByteArray, psk_id: ByteArray): SenderSetupResult {
        val (shared_secret, enc) = kem.Encap(pkR)
        return SenderSetupResult(enc, Context(Mode.PSK, shared_secret, info, psk, psk_id).S())
    }

    /**
     * Sets up a receiving [Context] in [Mode.PSK] from the encapsulated key [enc], the recipient's private key [skR] and application [info].
     * The pre-shared key [psk] and its identifier [psk_id] are mixed into the key schedule.
     * Returns the receiving context.
     */
    suspend fun SetupPSKR(enc: ByteArray, skR: SecretKey, info: ByteArray, psk: ByteArray, psk_id: ByteArray): Context.R {
        val shared_secret = kem.Decap(enc, skR)
        return Context(Mode.PSK, shared_secret, info, psk, psk_id).R()
    }

    /**
     * Sets up a sending [Context] in [Mode.AUTH] for the recipient's public key [pkR] and application [info].
     * The sender authenticates with its private key [skS]; the KEM needs to support authenticated encapsulation ([KEM.WithAuthEncapDecap]).
     * Returns the encapsulated key and the context.
     */
    suspend fun SetupAuthS(pkR: PublicKey, info: ByteArray, skS: SecretKey): SenderSetupResult {
        require(kem is KEM.WithAuthEncapDecap) { "Authenticated encapsulation is not supported by $kem" }
        val (shared_secret, enc) = kem.AuthEncap(pkR, skS)
        return SenderSetupResult(enc, Context(Mode.AUTH, shared_secret, info, byteArrayOf(), byteArrayOf()).S())
    }

    /**
     * Sets up a receiving [Context] in [Mode.AUTH] from the encapsulated key [enc], the recipient's private key [skR] and application [info].
     * The sender is authenticated using its public key [pkS]; the KEM needs to support authenticated encapsulation ([KEM.WithAuthEncapDecap]).
     * Returns the receiving context.
     */
    suspend fun SetupAuthR(enc: ByteArray, skR: SecretKey, info: ByteArray, pkS: PublicKey): Context.R {
        require(kem is KEM.WithAuthEncapDecap) { "Authenticated encapsulation is not supported by $kem" }
        val shared_secret = kem.AuthDecap(enc, skR, pkS)
        return Context(Mode.AUTH, shared_secret, info, byteArrayOf(), byteArrayOf()).R()
    }

    /**
     * Sets up a sending [Context] in [Mode.AUTH_PSK] for the recipient's public key [pkR] and application [info].
     * The pre-shared key [psk] and its identifier [psk_id] are mixed into the key schedule.
     * The sender authenticates with its private key [skS]; the KEM needs to support authenticated encapsulation ([KEM.WithAuthEncapDecap]).
     * Returns the encapsulated key and the context.
     */
    suspend fun SetupAuthPSKS(pkR: PublicKey, info: ByteArray, psk: ByteArray, psk_id: ByteArray, skS: SecretKey): SenderSetupResult {
        require(kem is KEM.WithAuthEncapDecap) { "Authenticated encapsulation is not supported by $kem" }
        val (shared_secret, enc) = kem.AuthEncap(pkR, skS)
        return SenderSetupResult(enc, Context(Mode.AUTH_PSK, shared_secret, info, psk, psk_id).S())
    }

    /**
     * Sets up a receiving [Context] in [Mode.AUTH_PSK] from the encapsulated key [enc], the recipient's private key [skR] and application [info].
     * The pre-shared key [psk] and its identifier [psk_id] are mixed into the key schedule.
     * The sender is authenticated using its public key [pkS]; the KEM needs to support authenticated encapsulation ([KEM.WithAuthEncapDecap]).
     * Returns the receiving context.
     */
    suspend fun SetupAuthPSKR(enc: ByteArray, skR: SecretKey, info: ByteArray, psk: ByteArray, psk_id: ByteArray, pkS: PublicKey): Context.R {
        require(kem is KEM.WithAuthEncapDecap) { "Authenticated encapsulation is not supported by $kem" }
        val shared_secret = kem.AuthDecap(enc, skR, pkS)
        return Context(Mode.AUTH_PSK, shared_secret, info, psk, psk_id).R()
    }

    /**
     * One-shot encryption in [Mode.BASE]: sets up a sending context for [pkR] and [info], then encrypts [pt] with associated data [aad].
     * Returns the encapsulated key and the ciphertext.
     */
    suspend fun SealBase(pkR: PublicKey, info: ByteArray, aad: ByteArray, pt: ByteArray): SealOneShotResult {
        val (enc, ctx) = SetupBaseS(pkR, info)
        val ct = ctx.Seal(aad, pt)
        return SealOneShotResult(enc, ct)
    }

    /**
     * One-shot encryption in [Mode.PSK]: sets up a sending context for [pkR] and [info], then encrypts [pt] with associated data [aad].
     * The pre-shared key [psk] and its identifier [psk_id] are mixed into the key schedule.
     * Returns the encapsulated key and the ciphertext.
     */
    suspend fun SealPSK(pkR: PublicKey, info: ByteArray, aad: ByteArray, pt: ByteArray, psk: ByteArray, psk_id: ByteArray): SealOneShotResult {
        val (enc, ctx) = SetupPSKS(pkR, info, psk, psk_id)
        val ct = ctx.Seal(aad, pt)
        return SealOneShotResult(enc, ct)
    }

    /**
     * One-shot encryption in [Mode.AUTH]: sets up a sending context for [pkR] and [info], then encrypts [pt] with associated data [aad].
     * The sender authenticates with its private key [skS]; the KEM needs to support authenticated encapsulation ([KEM.WithAuthEncapDecap]).
     * Returns the encapsulated key and the ciphertext.
     */
    suspend fun SealAuth(pkR: PublicKey, info: ByteArray, aad: ByteArray, pt: ByteArray, skS: SecretKey): SealOneShotResult {
        val (enc, ctx) = SetupAuthS(pkR, info, skS)
        val ct = ctx.Seal(aad, pt)
        return SealOneShotResult(enc, ct)
    }

    /**
     * One-shot encryption in [Mode.AUTH_PSK]: sets up a sending context for [pkR] and [info], then encrypts [pt] with associated data [aad].
     * The pre-shared key [psk] and its identifier [psk_id] are mixed into the key schedule.
     * The sender authenticates with its private key [skS]; the KEM needs to support authenticated encapsulation ([KEM.WithAuthEncapDecap]).
     * Returns the encapsulated key and the ciphertext.
     */
    suspend fun SealAuthPSK(pkR: PublicKey, info: ByteArray, aad: ByteArray, pt: ByteArray, psk: ByteArray, psk_id: ByteArray, skS: SecretKey): SealOneShotResult {
        val (enc, ctx) = SetupAuthPSKS(pkR, info, psk, psk_id, skS)
        val ct = ctx.Seal(aad, pt)
        return SealOneShotResult(enc, ct)
    }

    /**
     * One-shot decryption in [Mode.BASE]: sets up a receiving context from [enc], [skR] and [info], then decrypts [ct] with associated data [aad].
     * Returns the plaintext.
     */
    suspend fun OpenBase(enc: ByteArray, skR: SecretKey, info: ByteArray, aad: ByteArray, ct: ByteArray): ByteArray {
        val ctx = SetupBaseR(enc, skR, info)
        return ctx.Open(aad, ct)
    }

    /**
     * One-shot decryption in [Mode.PSK]: sets up a receiving context from [enc], [skR] and [info], then decrypts [ct] with associated data [aad].
     * The pre-shared key [psk] and its identifier [psk_id] are mixed into the key schedule.
     * Returns the plaintext.
     */
    suspend  fun OpenPSK(enc: ByteArray, skR: SecretKey, info: ByteArray, aad: ByteArray, ct: ByteArray, psk: ByteArray, psk_id: ByteArray): ByteArray {
        val ctx = SetupPSKR(enc, skR, info, psk, psk_id)
        return ctx.Open(aad, ct)
    }

    /**
     * One-shot decryption in [Mode.AUTH]: sets up a receiving context from [enc], [skR] and [info], then decrypts [ct] with associated data [aad].
     * The sender is authenticated using its public key [pkS]; the KEM needs to support authenticated encapsulation ([KEM.WithAuthEncapDecap]).
     * Returns the plaintext.
     */
    suspend fun OpenAuth(enc: ByteArray, skR: SecretKey, info: ByteArray, aad: ByteArray, ct: ByteArray, pkS: PublicKey): ByteArray {
        val ctx = SetupAuthR(enc, skR, info, pkS)
        return ctx.Open(aad, ct)
    }

    /**
     * One-shot decryption in [Mode.AUTH_PSK]: sets up a receiving context from [enc], [skR] and [info], then decrypts [ct] with associated data [aad].
     * The pre-shared key [psk] and its identifier [psk_id] are mixed into the key schedule.
     * The sender is authenticated using its public key [pkS]; the KEM needs to support authenticated encapsulation ([KEM.WithAuthEncapDecap]).
     * Returns the plaintext.
     */
    suspend  fun OpenAuthPSK(enc: ByteArray, skR: SecretKey, info: ByteArray, aad: ByteArray, ct: ByteArray, psk: ByteArray, psk_id: ByteArray, pkS: PublicKey): ByteArray {
        val ctx = SetupAuthPSKR(enc, skR, info, psk, psk_id, pkS)
        return ctx.Open(aad, ct)
    }

    /**
     * One-shot secret export (sender side) in [Mode.BASE]: sets up a sending context for [pkR] and [info], then exports [L] bits of secret for [exporter_context].
     * Returns the encapsulated key and the exported secret.
     */
    suspend  fun SendExportBase(pkR: PublicKey, info: ByteArray, exporter_context: ByteArray, L: BitLength): ExportOneShotSenderResult {
        val (enc, ctx) = SetupBaseS(pkR, info)
        val exported = ctx.Export(exporter_context, L)
        return ExportOneShotSenderResult(enc, exported)
    }

    /**
     * One-shot secret export (sender side) in [Mode.PSK]: sets up a sending context for [pkR] and [info], then exports [L] bits of secret for [exporter_context].
     * The pre-shared key [psk] and its identifier [psk_id] are mixed into the key schedule.
     * Returns the encapsulated key and the exported secret.
     */
    suspend  fun SendExportPSK(pkR: PublicKey, info: ByteArray, exporter_context: ByteArray, L: BitLength, psk: ByteArray, psk_id: ByteArray): ExportOneShotSenderResult {
        val (enc, ctx) = SetupPSKS(pkR, info, psk, psk_id)
        val exported = ctx.Export(exporter_context, L)
        return ExportOneShotSenderResult(enc, exported)
    }

    /**
     * One-shot secret export (sender side) in [Mode.AUTH]: sets up a sending context for [pkR] and [info], then exports [L] bits of secret for [exporter_context].
     * The sender authenticates with its private key [skS]; the KEM needs to support authenticated encapsulation ([KEM.WithAuthEncapDecap]).
     * Returns the encapsulated key and the exported secret.
     */
    suspend  fun SendExportAuth(pkR: PublicKey, info: ByteArray, exporter_context: ByteArray, L: BitLength, skS: SecretKey): ExportOneShotSenderResult {
        val (enc, ctx) = SetupAuthS(pkR, info, skS)
        val exported = ctx.Export(exporter_context, L)
        return ExportOneShotSenderResult(enc, exported)
    }

    /**
     * One-shot secret export (sender side) in [Mode.AUTH_PSK]: sets up a sending context for [pkR] and [info], then exports [L] bits of secret for [exporter_context].
     * The pre-shared key [psk] and its identifier [psk_id] are mixed into the key schedule.
     * The sender authenticates with its private key [skS]; the KEM needs to support authenticated encapsulation ([KEM.WithAuthEncapDecap]).
     * Returns the encapsulated key and the exported secret.
     */
    suspend fun SendExportAuthPSK(pkR: PublicKey, info: ByteArray, exporter_context: ByteArray, L: BitLength, psk: ByteArray, psk_id: ByteArray, skS: SecretKey): ExportOneShotSenderResult {
        val (enc, ctx) = SetupAuthPSKS(pkR, info, psk, psk_id, skS)
        val exported = ctx.Export(exporter_context, L)
        return ExportOneShotSenderResult(enc, exported)
    }

    /**
     * One-shot secret export (receiver side) in [Mode.BASE]: sets up a receiving context from [enc], [skR] and [info], then exports [L] bits of secret for [exporter_context].
     * Returns the exported secret.
     */
    suspend fun ReceiveExportBase(enc: ByteArray, skR: SecretKey, info: ByteArray, exporter_context: ByteArray, L: BitLength): ByteArray {
        val ctx = SetupBaseR(enc, skR, info)
        return ctx.Export(exporter_context, L)
    }

    /**
     * One-shot secret export (receiver side) in [Mode.PSK]: sets up a receiving context from [enc], [skR] and [info], then exports [L] bits of secret for [exporter_context].
     * The pre-shared key [psk] and its identifier [psk_id] are mixed into the key schedule.
     * Returns the exported secret.
     */
    suspend  fun ReceiveExportPSK(enc: ByteArray, skR: SecretKey, info: ByteArray, exporter_context: ByteArray, L: BitLength, psk: ByteArray, psk_id: ByteArray): ByteArray {
        val ctx = SetupPSKR(enc, skR, info, psk, psk_id)
        return ctx.Export(exporter_context, L)
    }

    /**
     * One-shot secret export (receiver side) in [Mode.AUTH]: sets up a receiving context from [enc], [skR] and [info], then exports [L] bits of secret for [exporter_context].
     * The sender is authenticated using its public key [pkS]; the KEM needs to support authenticated encapsulation ([KEM.WithAuthEncapDecap]).
     * Returns the exported secret.
     */
    suspend  fun ReceiveExportAuth(enc: ByteArray, skR: SecretKey, info: ByteArray, exporter_context: ByteArray, L: BitLength, pkS: PublicKey): ByteArray {
        val ctx = SetupAuthR(enc, skR, info, pkS)
        return ctx.Export(exporter_context, L)
    }

    /**
     * One-shot secret export (receiver side) in [Mode.AUTH_PSK]: sets up a receiving context from [enc], [skR] and [info], then exports [L] bits of secret for [exporter_context].
     * The pre-shared key [psk] and its identifier [psk_id] are mixed into the key schedule.
     * The sender is authenticated using its public key [pkS]; the KEM needs to support authenticated encapsulation ([KEM.WithAuthEncapDecap]).
     * Returns the exported secret.
     */
    suspend fun ReceiveExportAuthPSK(enc: ByteArray, skR: SecretKey, info: ByteArray, exporter_context: ByteArray, L: BitLength, psk: ByteArray, psk_id: ByteArray, pkS: PublicKey): ByteArray {
        val ctx = SetupAuthPSKR(enc, skR, info, psk, psk_id, pkS)
        return ctx.Export(exporter_context, L)
    }

}
