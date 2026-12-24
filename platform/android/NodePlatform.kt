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

// Candidate defaults from NE-13 T2; validated before use. OEM/OS stricter signals win. The three below `stableMs`: Founder 3571.
internal data class ThermalLimits(
    val stopTenths: Int = 450, val resumeTenths: Int = 420, val stableMs: Long = 60_000,
    /** At or under this at a start the phone is cool, and nobody waits. */
    val coolTenths: Int = 380,
    /** At a start between cool and `resumeTenths`: so much of steady readings. */
    val startMs: Long = 10_000,
    /** Heat that is younger than this is not forgotten by a restart. */
    val rememberMs: Long = 600_000
) {
    fun valid() = stopTenths in 1..450 && resumeTenths in 0 until stopTenths && stableMs >= 60_000 &&
        coolTenths in 0..resumeTenths && startMs in 10_000..stableMs && rememberMs >= 600_000
}
enum class ThermalMode { NORMAL, REDUCED, STOP, UNAVAILABLE }
internal fun thermalMode(osStatus: Int?, batteryTenths: Int?, batteryOverheat: Boolean, limits: ThermalLimits): ThermalMode {
    if (!limits.valid()) return ThermalMode.UNAVAILABLE
    val status = osStatus?.takeIf { it in 0..6 }
    val temp = batteryTenths?.takeIf { it in -400..1000 }
    if (batteryOverheat || (status != null && status >= 3) || (temp != null && temp >= limits.stopTenths)) return ThermalMode.STOP
    if (status == null && temp == null) return ThermalMode.UNAVAILABLE
    return if (heatShare(status, temp) < 100) ThermalMode.REDUCED else ThermalMode.NORMAL
}
/**
 * The share of time work may have while it is warm (NC-HEAT): by the battery full below 40.0 degrees, half from there, a quarter from 43.0.
 * Our choice, no source for phones was found. The system's own word 2 asks for a quarter; the stricter one counts. Stopping is `thermalMode`'s.
 */
internal fun heatShare(osStatus: Int?, batteryTenths: Int?): Int = minOf(
    if (osStatus == 2) 25 else 100,
    when { batteryTenths == null || batteryTenths < 400 -> 100; batteryTenths < 430 -> 50; else -> 25 }
)

/**
 * Whether the phone is cool enough to work. A phone that was hot is watched for a minute; one that was not starts at once
 * (Founder 3571: until version 6 everybody waited the minute). `heatBefore`: this phone was stopped by heat a short time ago, by another process.
 */
internal class ThermalRecovery(private val limits: ThermalLimits = ThermalLimits(), heatBefore: Boolean = false) {
    private var stopped = true
    /** So much coolness has to be seen; 0 = the next reading decides it. */
    private var need = if (heatBefore) limits.stableMs else 0L
    private var seen = 0L
    private var coolNow = false
    /** The last reading was a number at or under `resumeTenths`, and the system said no heat. */
    private var calm = false
    private var worked = false
    private var last: Long? = null
    /** The last reading was real heat. */
    var hot = false; private set
    /** Cool now, but not watched for long enough: what is still to be seen. It is not heat, and the owner is not told so. */
    val waitMs: Long get() = if (stopped && coolNow) (need - seen).coerceAtLeast(0) else 0
    /** Work of ours began. Beside it no long gap is taken for rest. */
    fun work() { worked = true }
    /** `elapsedMs`: the clock that runs on while the phone sleeps. */
    fun update(os: Int?, temp: Int?, overheat: Boolean, elapsedMs: Long): ThermalMode {
        val raw = thermalMode(os, temp, overheat, limits)
        val previous = last
        last = elapsedMs
        hot = raw == ThermalMode.STOP
        if (hot) return again(limits.stableMs)
        // No reading, or a clock that went back: no evidence. What was hot stays hot; for the others the next reading decides.
        if (raw == ThermalMode.UNAVAILABLE) { again(need); return raw }
        if (elapsedMs < 0 || (previous != null && elapsedMs < previous)) return again(need)
        if (!stopped) return raw
        val status = os?.takeIf { it in 0..6 }
        val t = temp?.takeIf { it in -400..1000 }
        // Real heat has to go away, down to `resumeTenths`. A phone that is only warm at a start works, at its smaller share.
        if (need >= limits.stableMs && (status == 2 || (t != null && t > limits.resumeTenths))) return again(limits.stableMs)
        if (need == 0L) {
            if (if (t == null) status == 0 else t <= limits.coolTenths && status != null) return go(raw)
            need = limits.startMs
        }
        // A phone that was calm before a gap and is calm after it, and did no work of ours between, was at rest: the gap counts whole, as in
        // sleep. Of any other long gap two seconds count; it is no proof for the rest and does not undo what was seen.
        val rests = t != null && status != null && status < 2
        if (coolNow && previous != null) seen += if (calm && rests && !worked) elapsedMs - previous else minOf(elapsedMs - previous, 2_000)
        coolNow = true; calm = rests; worked = false
        return if (seen < need) ThermalMode.STOP else go(raw)
    }
    private fun go(raw: ThermalMode): ThermalMode { stopped = false; need = 0; seen = 0; coolNow = false; return raw }
    private fun again(ms: Long): ThermalMode { stopped = true; need = ms; seen = 0; coolNow = false; calm = false; worked = false; return ThermalMode.STOP }
}
/** Heat as it was written down, by the clock on the wall and by the time since the phone started; either one is enough. A clock that was set back forgets nothing. */
internal fun heatIsYoung(wallAt: Long, sinceStartAt: Long, wall: Long, sinceStart: Long, limits: ThermalLimits = ThermalLimits()): Boolean =
    wallAt > 0 && (wall - wallAt < limits.rememberMs || sinceStart - sinceStartAt in 0 until limits.rememberMs)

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
    val batterySafe: Boolean = charging || batteryPercent >= 30,
    /** Cool now, and so long still to be watched. */
    val thermalWaitMs: Long = 0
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

internal fun onCharger(charging: Boolean, plugged: Int): Boolean = charging || plugged > 0

object AndroidResources {
    private var recovery: ThermalRecovery? = null
    private var heatNoted = 0L
    /** Heat is written down with its time, so that nobody gets round the wait by a restart. */
    private fun recovery(c: Context, wall: Long, sinceStart: Long): ThermalRecovery = recovery ?: c.getSharedPreferences("heat", Context.MODE_PRIVATE).let {
        ThermalRecovery(heatBefore = heatIsYoung(it.getLong("wall", 0), it.getLong("since_start", 0), wall, sinceStart))
    }.also { recovery = it }
    @Synchronized fun work() { recovery?.work() }
    private fun noteHeat(c: Context, wall: Long, sinceStart: Long) {
        if (heatNoted != 0L && sinceStart - heatNoted in 0 until 30_000) return
        if (c.getSharedPreferences("heat", Context.MODE_PRIVATE).edit().putLong("wall", wall).putLong("since_start", sinceStart).commit()) heatNoted = sinceStart
    }
    private val batteryRecovery = BatteryRecovery()
    @Synchronized fun read(context: Context): AndroidResourceSample? {
        return try {
            val now = System.currentTimeMillis()
            if (now !in 1..9007199254740991L) return null
            val power = context.getSystemService(PowerManager::class.java) ?: return null
            val battery = context.getSystemService(BatteryManager::class.java) ?: return null
            val activity = context.getSystemService(ActivityManager::class.java) ?: return null
            val percent = battery.getIntProperty(BatteryManager.BATTERY_PROPERTY_CAPACITY)
            if (percent !in 0..100) { batteryRecovery.update(null,false); return null }
            val batteryIntent = runCatching { context.registerReceiver(null, IntentFilter(Intent.ACTION_BATTERY_CHANGED)) }.getOrNull()
            // A phone that holds its charge at 80 percent is plugged in and "not charging" at the same time.
            // What the owner means by "on the charger" is the cable.
            val charging = onCharger(battery.isCharging, batteryIntent?.getIntExtra(BatteryManager.EXTRA_PLUGGED, 0) ?: 0)
            val batterySafe = batteryRecovery.update(percent,charging)
            val osStatus = if (Build.VERSION.SDK_INT >= 29) runCatching { power.currentThermalStatus }.getOrNull() else null
            val batteryTenths = batteryIntent?.takeIf { it.hasExtra(BatteryManager.EXTRA_TEMPERATURE) }
                ?.getIntExtra(BatteryManager.EXTRA_TEMPERATURE, Int.MIN_VALUE)
            val overheat = batteryIntent?.getIntExtra(BatteryManager.EXTRA_HEALTH, BatteryManager.BATTERY_HEALTH_UNKNOWN) == BatteryManager.BATTERY_HEALTH_OVERHEAT
            val sinceStart = android.os.SystemClock.elapsedRealtime()
            val heat = recovery(context, now, sinceStart)
            val mode = heat.update(osStatus, batteryTenths, overheat, sinceStart)
            if (heat.hot) noteHeat(context, now, sinceStart)
            val duty = when (mode) {
                ThermalMode.NORMAL -> 100
                ThermalMode.REDUCED -> heatShare(osStatus, batteryTenths?.takeIf { it in -400..1000 })
                else -> 0
            }
            val thermal = duty > 0
            val mem = ActivityManager.MemoryInfo()
            activity.getMemoryInfo(mem)
            if (mem.availMem < 0 || mem.totalMem <= 0 || mem.availMem > mem.totalMem) return null
            AndroidResourceSample(now, percent, charging, thermal,
                power.isPowerSaveMode, mem.availMem, mem.lowMemory, mode, duty, batterySafe, heat.waitMs)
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
