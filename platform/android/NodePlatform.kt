package aegis.node.platform

import android.app.ActivityManager
import android.content.Context
import android.os.BatteryManager
import android.os.Build
import android.os.PowerManager
import java.security.KeyStore
import java.security.MessageDigest
import java.security.Signature

// Read actual Android OS signals once on demand. No service, wake lock,
// background permission request, polling, or inference of execution authority.
data class AndroidResourceSample(
    val observedAtMs: Long,
    val batteryPercent: Int,
    val charging: Boolean,
    val thermalSafe: Boolean,
    val powerSaveMode: Boolean,
    val availableMemoryBytes: Long,
    val lowMemory: Boolean
) {
    // Explicit installer limits only. Memory availability is advisory,
    // never an enforced limit or a CPU-time observation.
    fun permitsPowerThermal(
        minimumBatteryPercent: Int,
        requireCharging: Boolean,
        allowPowerSaveMode: Boolean,
        requiredFreeMemoryBytes: Long
    ): Boolean = minimumBatteryPercent in 0..100 &&
        requiredFreeMemoryBytes > 0 &&
        batteryPercent >= minimumBatteryPercent &&
        (!requireCharging || charging) &&
        thermalSafe && (!powerSaveMode || allowPowerSaveMode) &&
        !lowMemory && availableMemoryBytes >= requiredFreeMemoryBytes
}

object AndroidResources {
    fun read(context: Context): AndroidResourceSample? {
        if (Build.VERSION.SDK_INT < 29) return null
        return try {
            val now = System.currentTimeMillis()
            if (now !in 1..9007199254740991L) return null
            val power = context.getSystemService(PowerManager::class.java) ?: return null
            val battery = context.getSystemService(BatteryManager::class.java) ?: return null
            val activity = context.getSystemService(ActivityManager::class.java) ?: return null
            val percent = battery.getIntProperty(BatteryManager.BATTERY_PROPERTY_CAPACITY)
            if (percent !in 0..100) return null
            val thermal = when (power.currentThermalStatus) {
                PowerManager.THERMAL_STATUS_NONE, PowerManager.THERMAL_STATUS_LIGHT -> true
                PowerManager.THERMAL_STATUS_MODERATE, PowerManager.THERMAL_STATUS_SEVERE,
                PowerManager.THERMAL_STATUS_CRITICAL, PowerManager.THERMAL_STATUS_EMERGENCY,
                PowerManager.THERMAL_STATUS_SHUTDOWN -> false
                else -> return null
            }
            val mem = ActivityManager.MemoryInfo()
            activity.getMemoryInfo(mem)
            if (mem.availMem < 0 || mem.totalMem <= 0 || mem.availMem > mem.totalMem) return null
            AndroidResourceSample(now, percent, battery.isCharging, thermal,
                power.isPowerSaveMode, mem.availMem, mem.lowMemory)
        } catch (_: Exception) { null }
    }
}

// Read/sign with an existing AndroidKeyStore Ed25519 key ONLY if the device's
// installed provider supports the precise Hub algorithm. Android API 33's
// generic Ed25519 support does not guarantee AndroidKeyStore support.
// No key creation, software export, fallback algorithm or automatic enrollment.
class AndroidExistingDeviceCrypto(private val alias: String, private val soft: SoftDeviceKey? = null) {
    private fun entry(): KeyStore.PrivateKeyEntry {
        require(alias.isNotBlank() && alias.length <= 128)
        check(Build.VERSION.SDK_INT >= 33)
        val store = KeyStore.getInstance("AndroidKeyStore")
        store.load(null)
        return store.getEntry(alias, null) as? KeyStore.PrivateKeyEntry
            ?: throw IllegalStateException("Existing device key unavailable")
    }
    fun publicKey(): ByteArray {
        if (soft != null) return soft.pub.copyOf()
        val encoded = entry().certificate.publicKey.encoded
        // Exact RFC 8410 Ed25519 SubjectPublicKeyInfo header; no tail-only parse.
        val prefix = byteArrayOf(0x30,0x2a,0x30,0x05,0x06,0x03,0x2b,0x65,0x70,0x03,0x21,0x00)
        require(encoded.size == prefix.size + 32 && encoded.copyOfRange(0, prefix.size).contentEquals(prefix))
        return encoded.copyOfRange(prefix.size, encoded.size).also { require(it.any { b -> b.toInt() != 0 }) }
    }
    fun sha256(bytes: ByteArray): ByteArray = MessageDigest.getInstance("SHA-256").digest(bytes)
    fun signEd25519(canonicalBytes: ByteArray): ByteArray {
        require(canonicalBytes.size in 1..4096)
        if (soft != null) return soft.sign(canonicalBytes)
        val e = entry()
        val signature = Signature.getInstance("Ed25519")
        signature.initSign(e.privateKey)
        signature.update(canonicalBytes)
        val result = signature.sign()
        require(result.size == 64 && result.any { it.toInt() != 0 })
        // Check the resulting signature with the same entry's public key.
        val verifier = Signature.getInstance("Ed25519")
        verifier.initVerify(e.certificate.publicKey)
        verifier.update(canonicalBytes)
        require(verifier.verify(result))
        return result
    }
}

/** The software fallback key, opened from the sealed blob for one operation (see DevicePairing.sealSoftKey). The private key lives only in memory here. */
class SoftDeviceKey internal constructor(internal val pub: ByteArray, private val priv: java.security.PrivateKey) {
    fun sign(canonicalBytes: ByteArray): ByteArray {
        val signature = Signature.getInstance("Ed25519")
        signature.initSign(priv)
        signature.update(canonicalBytes)
        val result = signature.sign()
        require(result.size == 64 && result.any { it.toInt() != 0 })
        return result
    }
    companion object {
        internal fun of(pub: ByteArray, pkcs8: ByteArray): SoftDeviceKey {
            val priv = java.security.KeyFactory.getInstance("Ed25519").generatePrivate(java.security.spec.PKCS8EncodedKeySpec(pkcs8))
            return SoftDeviceKey(pub, priv)
        }
    }
}
