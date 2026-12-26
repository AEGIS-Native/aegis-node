package aegis.node.platform

import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import java.security.KeyPairGenerator
import java.security.KeyStore
import java.security.SecureRandom
import java.security.Security
import java.security.spec.ECGenParameterSpec

/** On-device check of the REAL AndroidExistingDeviceCrypto against a Keystore Ed25519 key made exactly as AndroidEnrollmentVault.initializeNew makes it.
 * Run on an emulator or phone with app_process (no APK, no Hub, no secret): it fails where the device key cannot be read or cannot sign.
 * It fails on the code before the getKey/getCertificate change (KeyStore.getEntry refuses the key on Android 13-15). The test key is removed. */
fun main() {
    fun say(s: String) { println("DEVICE_KEY_CHECK $s"); System.out.flush() }
    if (Security.getProvider("AndroidKeyStore") == null) // app_process has no app start-up, so no Keystore provider yet
        Class.forName("android.security.keystore2.AndroidKeyStoreProvider").getMethod("install").invoke(null)
    val alias = "aegis.node.v1.nod_" + ByteArray(8).also { SecureRandom().nextBytes(it) }.joinToString("") { "%02x".format(it) } + ".sign.check"
    val store = KeyStore.getInstance("AndroidKeyStore").apply { load(null) }
    var stage = "GENERATE"
    try {
        val generator = KeyPairGenerator.getInstance("EC", "AndroidKeyStore")
        generator.initialize(KeyGenParameterSpec.Builder(alias, KeyProperties.PURPOSE_SIGN)
            .setAlgorithmParameterSpec(ECGenParameterSpec("ed25519"))
            .setDigests(KeyProperties.DIGEST_NONE)
            .build())
        generator.generateKeyPair()
        val key = AndroidExistingDeviceCrypto(alias)
        stage = "SIGN"
        val challenge = ByteArray(32).also { SecureRandom().nextBytes(it) }
        val signature = key.signEd25519(challenge)
        check(signature.size == 64)
        stage = "PUBLIC_KEY"
        val pub = key.publicKey()
        check(pub.size == 32)
        stage = "SECOND_MESSAGE"
        val other = key.signEd25519(ByteArray(32).also { SecureRandom().nextBytes(it) })
        check(!other.contentEquals(signature)) // a signer that ignores its message is not a signer
        stage = "SAME_KEY"
        check(key.publicKey().contentEquals(pub))
        say("PASS sdk=" + android.os.Build.VERSION.SDK_INT + " signature=64 public=32")
    } catch (t: Throwable) {
        say("FAIL stage=$stage sdk=" + android.os.Build.VERSION.SDK_INT + " " + t.javaClass.name + ": " + t.message)
        throw t
    } finally {
        if (store.containsAlias(alias)) store.deleteEntry(alias)
    }
}
