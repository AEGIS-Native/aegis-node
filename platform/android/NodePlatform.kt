package aegis.node.platform

import android.app.ActivityManager
import android.content.Context
import android.content.Intent
import android.content.IntentFilter
import android.os.BatteryManager
import android.os.Build
import android.os.PowerManager
import java.security.KeyStore
import java.security.MessageDigest
import java.security.Signature

// Candidate defaults from NE-13 T2; validated before use. OEM/OS stricter signals win.
internal data class ThermalLimits(val stopTenths: Int = 450, val resumeTenths: Int = 420, val stableMs: Long = 60_000) {
    fun valid() = stopTenths in 1..450 && resumeTenths in 0 until stopTenths && stableMs >= 60_000
}
enum class ThermalMode { NORMAL, REDUCED, STOP, UNAVAILABLE }
internal fun thermalMode(osStatus: Int?, batteryTenths: Int?, batteryOverheat: Boolean, limits: ThermalLimits): ThermalMode {
    if (!limits.valid()) return ThermalMode.UNAVAILABLE
    val status = osStatus?.takeIf { it in 0..6 }
    val temp = batteryTenths?.takeIf { it in -400..1000 }
    if (batteryOverheat || (status != null && status >= 3) || (temp != null && temp >= limits.stopTenths)) return ThermalMode.STOP
    if (status == null && temp == null) return ThermalMode.UNAVAILABLE
    return if (status == 2) ThermalMode.REDUCED else ThermalMode.NORMAL
}

/** Monotonic, sampled cooling evidence. A gap cannot count as observed stability. */
internal class ThermalRecovery(private val limits: ThermalLimits = ThermalLimits()) {
    // A new process must re-establish observed cooling evidence.
    private var stopped = true
    private var coolSince: Long? = null
    private var last: Long? = null
    fun invalidate() { stopped = true; coolSince = null; last = null }
    fun update(os: Int?, temp: Int?, overheat: Boolean, elapsedMs: Long): ThermalMode {
        val raw = thermalMode(os, temp, overheat, limits)
        val previous = last
        last = elapsedMs
        if (elapsedMs < 0 || (previous != null && elapsedMs < previous) || raw == ThermalMode.STOP || raw == ThermalMode.UNAVAILABLE) {
            stopped = true; coolSince = null
            return if (raw == ThermalMode.UNAVAILABLE) raw else ThermalMode.STOP
        }
        if (!stopped) return raw
        val validTemp = temp?.takeIf { it in -400..1000 }
        val cool = raw == ThermalMode.NORMAL && (validTemp == null || validTemp <= limits.resumeTenths)
        if (!cool) { coolSince = null; return ThermalMode.STOP }
        if (coolSince == null || previous == null || elapsedMs - previous > 2000) coolSince = elapsedMs
        if (elapsedMs - (coolSince ?: elapsedMs) < limits.stableMs) return ThermalMode.STOP
        stopped = false; coolSince = null
        return raw
    }
}

/** Independent protection: owner policy can only narrow permission.
 * A restart cannot clear the unplugged low-battery latch. */
internal class BatteryRecovery {
    private var low = true
    fun update(percent: Int?, charging: Boolean): Boolean {
        if (percent == null || percent !in 0..100) { low = true; return false }
        if (percent <= 20) low = true
        else if (percent >= 30) low = false
        return charging || !low
    }
}
/** Commit recovery state only for a complete resource observation.
 * A failed/aborted read must not carry earlier safe state into the next read.
 * Reuse the existing thermal and battery latches; no new timer or authority. */
internal class ResourceRecovery {
    private val thermal = ThermalRecovery()
    private val battery = BatteryRecovery()
    fun <T: Any> observe(read: (ThermalRecovery, BatteryRecovery) -> T?): T? {
        var complete = false
        try {
            val result = read(thermal, battery) ?: return null
            complete = true
            return result
        } finally {
            if (!complete) {
                thermal.invalidate()
                battery.update(null, false)
            }
        }
    }
}
internal const val NO_OWNER_BATTERY_LIMIT = -1
internal fun validOwnerBatteryLimit(percent: Int) = percent in NO_OWNER_BATTERY_LIMIT..100

// Read actual Android OS signals once on demand. No service, wake lock,
// background permission request, polling, or inference of execution authority.
data class AndroidResourceSample(
    val observedAtMs: Long,
    val batteryPercent: Int,
    val charging: Boolean,
    val thermalSafe: Boolean,
    val powerSaveMode: Boolean,
    val availableMemoryBytes: Long,
    val lowMemory: Boolean,
    val thermalMode: ThermalMode = if (thermalSafe) ThermalMode.NORMAL else ThermalMode.STOP,
    val thermalDuty: Int = if (thermalSafe) 100 else 0,
    val batterySafe: Boolean = charging || batteryPercent >= 30
) {
    // Explicit installer limits only. Memory availability is advisory,
    // never an enforced limit or a CPU-time observation.
    fun permitsPowerThermal(
        minimumBatteryPercent: Int,
        requireCharging: Boolean,
        allowPowerSaveMode: Boolean,
        requiredFreeMemoryBytes: Long
    ): Boolean = validOwnerBatteryLimit(minimumBatteryPercent) &&
        requiredFreeMemoryBytes > 0 &&
        batteryPercent in 0..100 && batterySafe && (charging || batteryPercent > 20) &&
        (minimumBatteryPercent == NO_OWNER_BATTERY_LIMIT || batteryPercent >= minimumBatteryPercent) &&
        (!requireCharging || charging) &&
        thermalSafe && (!powerSaveMode || allowPowerSaveMode) &&
        !lowMemory && availableMemoryBytes >= requiredFreeMemoryBytes
}

object AndroidResources {
    private val recovery = ResourceRecovery()
    @Synchronized fun read(context: Context): AndroidResourceSample? =
        recovery.observe { thermalRecovery, batteryRecovery ->
        try {
            val now = System.currentTimeMillis()
            if (now !in 1..9007199254740991L) return@observe null
            val power = context.getSystemService(PowerManager::class.java) ?: return@observe null
            val battery = context.getSystemService(BatteryManager::class.java) ?: return@observe null
            val activity = context.getSystemService(ActivityManager::class.java) ?: return@observe null
            val percent = battery.getIntProperty(BatteryManager.BATTERY_PROPERTY_CAPACITY)
            if (percent !in 0..100) return@observe null
            val charging = battery.isCharging
            val batterySafe = batteryRecovery.update(percent,charging)
            val osStatus = if (Build.VERSION.SDK_INT >= 29) runCatching { power.currentThermalStatus }.getOrNull() else null
            val batteryIntent = runCatching { context.registerReceiver(null, IntentFilter(Intent.ACTION_BATTERY_CHANGED)) }.getOrNull()
            val batteryTenths = batteryIntent?.takeIf { it.hasExtra(BatteryManager.EXTRA_TEMPERATURE) }
                ?.getIntExtra(BatteryManager.EXTRA_TEMPERATURE, Int.MIN_VALUE)
            val overheat = batteryIntent?.getIntExtra(BatteryManager.EXTRA_HEALTH, BatteryManager.BATTERY_HEALTH_UNKNOWN) == BatteryManager.BATTERY_HEALTH_OVERHEAT
            val mode = thermalRecovery.update(osStatus, batteryTenths, overheat, android.os.SystemClock.elapsedRealtime())
            val duty = when (mode) {
                ThermalMode.NORMAL -> 100
                ThermalMode.REDUCED -> if (batteryTenths != null && batteryTenths in 430..449) 25 else 50
                else -> 0
            }
            val thermal = duty > 0
            val mem = ActivityManager.MemoryInfo()
            activity.getMemoryInfo(mem)
            if (mem.availMem < 0 || mem.totalMem <= 0 || mem.availMem > mem.totalMem) return@observe null
            val saver = power.isPowerSaveMode
            val finished = System.currentTimeMillis()
            // Same existing 5s observation bound: a partial/late read may
            // not retain recovery evidence or supply a fresh positive sample.
            if (finished < now || finished - now >= 5000 || finished > 9007199254740991L) return@observe null
            AndroidResourceSample(now, percent, charging, thermal,
                saver, mem.availMem, mem.lowMemory, mode, duty, batterySafe)
        } catch (_: Exception) { null }
    }
}

// Read/sign with an existing AndroidKeyStore Ed25519 key ONLY if the device's
// installed provider supports the precise Hub algorithm. Android API 33's
// generic Ed25519 support does not guarantee AndroidKeyStore support.
// No key creation, software export, fallback algorithm or automatic enrollment.
class AndroidExistingDeviceCrypto(private val alias: String, private val soft: SoftDeviceKey? = null) {
    private class KeystoreKey(val privateKey: java.security.PrivateKey, val certificate: java.security.cert.Certificate)
    /** The Keystore key and its certificate, read SEPARATELY (getKey + getCertificate).
     * KeyStore.getEntry builds a KeyStore.PrivateKeyEntry, and that constructor refuses every Keystore Ed25519 key on Android 13, 14 and 15
     * ("private key algorithm does not match algorithm of public key in end entity certificate": the key says EdDSA, the certificate 1.3.101.112).
     * Measured call by call on the API 33/34/35 google_apis images (CLO 2026-12-11, clo/ci-ed25519-probe-20261211): generate, getKey,
     * getCertificate and sign all work; getEntry throws. It was the first of the two calls behind "-107 SIGNING_KEY" on the hardware path
     * (the second: the local verify in signEd25519). The software fallback cannot help there: those images have no Ed25519 provider at all. */
    private fun entry(): KeystoreKey {
        require(alias.isNotBlank() && alias.length <= 128)
        check(Build.VERSION.SDK_INT >= 33)
        val store = KeyStore.getInstance("AndroidKeyStore")
        store.load(null)
        val key = store.getKey(alias, null) as? java.security.PrivateKey
            ?: throw IllegalStateException("Existing device key unavailable")
        val certificate = store.getCertificate(alias)
            ?: throw IllegalStateException("Existing device key unavailable")
        return KeystoreKey(key, certificate)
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
    private fun signOnce(key: java.security.PrivateKey, canonicalBytes: ByteArray): ByteArray {
        val signature = Signature.getInstance("Ed25519")
        signature.initSign(key)
        signature.update(canonicalBytes)
        return signature.sign().also { require(it.size == 64 && it.any { b -> b.toInt() != 0 }) }
    }
    fun signEd25519(canonicalBytes: ByteArray): ByteArray {
        require(canonicalBytes.size in 1..4096)
        if (soft != null) return soft.sign(canonicalBytes)
        val e = entry()
        val result = signOnce(e.privateKey, canonicalBytes)
        // Local self-check, never an authority: the Hub verifies every signature against the registered public key and refuses a wrong one.
        // 1) Where the platform has an Ed25519 verifier for a certificate public key, it MUST accept the signature.
        // 2) Android 13-15 have none (measured: InvalidKeyException "No installed provider supports this key", and no Ed25519 in any provider but the
        //    Keystore signer). Only that exact absence takes the second check: Ed25519 is deterministic, so the same Keystore key must return the
        //    same 64 bytes for the same message. A verifier that exists and says false is a refusal, never this path.
        val verified: Boolean? = try {
            val verifier = Signature.getInstance("Ed25519")
            verifier.initVerify(e.certificate.publicKey)
            verifier.update(canonicalBytes)
            verifier.verify(result)
        } catch (_: java.security.NoSuchAlgorithmException) { null } catch (_: java.security.InvalidKeyException) { null }
        if (verified != null) require(verified)
        else require(MessageDigest.isEqual(result, signOnce(e.privateKey, canonicalBytes)))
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
