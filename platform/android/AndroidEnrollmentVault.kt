package aegis.node.platform

import android.content.Context
import android.os.Build
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import android.system.Os
import android.system.OsConstants
import java.io.File
import java.io.FileOutputStream
import java.io.RandomAccessFile
import java.security.KeyPairGenerator
import java.security.MessageDigest
import java.security.KeyStore
import java.security.SecureRandom
import java.security.spec.ECGenParameterSpec
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec

/** Private, non-backed-up, single enrollment slot. No UI entry point.
 * The trusted host must invoke creation only after explicit owner consent;
 * an interrupted creation remains occupied and requires reconciliation.
 * This does not validate a Hub response or create execution permission. */
internal class AndroidEnrollmentVault(context: Context, private val nodeId: String) {
    init { require(nodeId.matches(Regex("nod_[0-9a-f]{16}"))) }
    private val dir = File(context.noBackupFilesDir, "aegis-enrollment-v1")
    private val marker = File(dir, "initialized")
    private val intent = File(dir, "enrollment.intent")
    private val state = File(dir, "binding")
    private val next = File(dir, "binding.next")
    private val agentState = File(dir, "agent_credential")
    private val agentNext = File(dir, "agent_credential.next")
    private val pairedState = File(dir, "paired_bundle")
    private val pairedNext = File(dir, "paired_bundle.next")
    private val softKey = File(dir, "device_key_sw")
    private val lock = File(dir, "lock")
    private val keyAlias = "aegis.node.v1.$nodeId.sign"
    private val sealAlias = "aegis.node.v1.$nodeId.seal"
    private val aad = "aegis-enrollment/v1|$nodeId".toByteArray(Charsets.UTF_8)
    private val agentAad = "aegis-agent-credential/v1|$nodeId".toByteArray(Charsets.UTF_8)
    private val pairedAad = "aegis-paired-bundle/v1|$nodeId".toByteArray(Charsets.UTF_8)

    private fun store(): KeyStore = KeyStore.getInstance("AndroidKeyStore").apply { load(null) }
    private fun syncDir() {
        val fd = Os.open(dir.absolutePath, OsConstants.O_RDONLY or OsConstants.O_NOFOLLOW, 0)
        try {
            // Verify the actual opened descriptor; no ABI-specific O_DIRECTORY literal.
            check(OsConstants.S_ISDIR(Os.fstat(fd).st_mode))
            Os.fsync(fd)
        } finally { Os.close(fd) }
    }
    private fun <T> locked(block: () -> T): T {
        check(dir.isDirectory || dir.mkdir())
        // One app-private process lock plus an OS file lock across processes.
        synchronized(processLock) {
            RandomAccessFile(lock, "rw").use { f ->
                // The update's own process reads the key too, for a moment: wait for it instead of ending a turn.
                val last = System.nanoTime() + 2_000_000_000L
                while (true) {
                    f.channel.tryLock()?.use { return block() }
                    if (System.nanoTime() >= last) break
                    Thread.sleep(50)
                }
                error("Enrollment slot busy")
            }
        }
    }

    /** Explicit fresh initialization, never a restart/retry fallback.
     * Android 13+ device/provider support must be tested on device.
     * Do not delete a partially created key or silently rotate it. */
    fun initializeNew(): ByteArray = enrollmentStage(EnrollmentStage.SLOT_ACCESS) { locked {
        val ks = enrollmentStage(EnrollmentStage.KEYSTORE_OPEN) { store() }
        enrollmentStage(EnrollmentStage.SLOT_PRECONDITION) {
            check(!marker.exists() && !intent.exists() && !state.exists() && !next.exists())
            check(!ks.containsAlias(keyAlias) && !ks.containsAlias(sealAlias))
        }
        enrollmentStage(EnrollmentStage.MARKER_PUBLISH) {
            check(marker.createNewFile())
            FileOutputStream(marker).use { it.fd.sync() }
            syncDir()
        }
        // The seal key first: it works on every supported Android and also seals the software fallback key.
        enrollmentStage(EnrollmentStage.SEAL_KEY) {
        val seal = KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, "AndroidKeyStore")
        seal.init(KeyGenParameterSpec.Builder(sealAlias,
            KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT)
            .setKeySize(256)
            .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
            .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
            .setRandomizedEncryptionRequired(true).build())
        seal.generateKey()
        }
        // 1) the hardware Keystore Ed25519 key (Android 13+ AND a KeyMint that supports it); 2) else the software key sealed by the Keystore AES key (Founder 2799).
        // The Hub sees the same Ed25519 public key either way. A failed Keystore attempt leaves no alias behind.
        try {
            check(Build.VERSION.SDK_INT >= 33)
            val generator = KeyPairGenerator.getInstance("EC", "AndroidKeyStore")
            generator.initialize(KeyGenParameterSpec.Builder(keyAlias, KeyProperties.PURPOSE_SIGN)
                .setAlgorithmParameterSpec(ECGenParameterSpec("ed25519"))
                .setDigests(KeyProperties.DIGEST_NONE)
                .build())
            generator.generateKeyPair()
            val key = AndroidExistingDeviceCrypto(keyAlias)
            val challenge = ByteArray(32).also { SecureRandom().nextBytes(it) }
            key.signEd25519(challenge)
            return@locked key.publicKey()
        } catch (_: Exception) {
            enrollmentStage(EnrollmentStage.KEY_CLEANUP) { if (ks.containsAlias(keyAlias)) ks.deleteEntry(keyAlias) }
        }
        if (Build.VERSION.SDK_INT < 33) throw EnrollmentFailure(EnrollmentStage.SDK_UNSUPPORTED)
        try {
            val pair = KeyPairGenerator.getInstance("Ed25519").generateKeyPair()
            val spki = pair.public.encoded
            val prefix = byteArrayOf(0x30,0x2a,0x30,0x05,0x06,0x03,0x2b,0x65,0x70,0x03,0x21,0x00)
            check(spki.size == prefix.size + 32 && spki.copyOfRange(0, prefix.size).contentEquals(prefix))
            val pub = spki.copyOfRange(prefix.size, spki.size)
            val blob = DevicePairing.sealSoftKey(sealingKey(), nodeId, pub, pair.private.encoded)
            val tmp = File(dir, "device_key_sw.tmp")
            FileOutputStream(tmp).use { f -> f.write(blob); f.fd.sync() }
            DevicePairing.atomicMoveReplace(tmp, softKey)
            syncDir()
            val key = deviceCrypto()
            key.signEd25519(ByteArray(32).also { SecureRandom().nextBytes(it) }) // prove the opened key signs before it is used
            key.publicKey()
        } catch (e: EnrollmentFailure) { throw e } catch (_: Exception) { throw EnrollmentFailure(EnrollmentStage.SIGNING_KEY) }
    } }

    /** The device signer for this slot: the sealed software key when that file exists, else the Keystore key. */
    private fun deviceCrypto(): AndroidExistingDeviceCrypto =
        if (softKey.isFile) {
            val (pub, pkcs8) = DevicePairing.openSoftKey(sealingKey(), nodeId, softKey.readBytes())
            AndroidExistingDeviceCrypto(keyAlias, SoftDeviceKey.of(pub, pkcs8))
        } else AndroidExistingDeviceCrypto(keyAlias)

    /** Which key mode this slot uses, for the failure text and diagnostics: "SOFTWARE_SEALED" or "KEYSTORE". */
    fun keyMode(): String = locked { if (softKey.isFile) "SOFTWARE_SEALED" else "KEYSTORE" }

    // The signer must belong to this exact vault, never a caller-selected alias.
    fun existingCrypto(): AndroidExistingDeviceCrypto = locked {
        check(marker.isFile)
        sealingKey()
        deviceCrypto().also { it.publicKey() }
    }

    /** Returns the device's 32-byte Ed25519 public key, initializing the
     * AndroidKeyStore keypair once if not yet created. */
    fun ensureDevicePublicKey(): ByteArray {
        // A second Connect after an aborted first attempt (Founder 2793): the SAME unpaired device key is reused; only a half-made or unusable slot with NOTHING paired in it is reset once.
        // A sealed paired bundle or a legacy node/agent record is never touched here (Connect refuses before this, ALREADY_PAIRED).
        return try {
            val hasMarker = locked { marker.isFile }
            if (hasMarker) existingCrypto().publicKey() else initializeNew()
        } catch (e: Exception) {
            if (!resetUnpairedSlot()) throw e
            initializeNew()
        }
    }

    /** Removes a slot that holds NO committed pairing (no paired bundle, no legacy node or agent record): marker, intent, stale .next files and the two keystore aliases.
     * Returns false and changes nothing when anything is committed. */
    internal fun resetUnpairedSlot(): Boolean = locked {
        if (!DevicePairing.slotHoldsNoPairing(pairedState, state, agentState)) return@locked false
        val ks = store()
        if (ks.containsAlias(keyAlias)) ks.deleteEntry(keyAlias)
        if (ks.containsAlias(sealAlias)) ks.deleteEntry(sealAlias)
        for (f in listOf(intent, next, agentNext, pairedNext, softKey, marker)) if (f.exists()) check(f.delete())
        syncDir()
        true
    }

    /** Ends a pairing that the Hub itself has ended (DevicePairing.hubKnowsThisPhone == false), so that Connect works
     * again without clearing the app's data. The sealed keys and the device key are destroyed; the next pairing gets a
     * new device id and key. The old CPU ledger holds no key and is kept aside under the old device id. */
    fun retireDisconnected() = locked {
        val ks = store()
        // The sealed records go first: a crash after this leaves an unpaired slot, which Connect already resets.
        for (f in listOf(pairedState, pairedNext, state, next, agentState, agentNext)) if (f.exists()) check(f.delete())
        syncDir()
        if (ks.containsAlias(keyAlias)) ks.deleteEntry(keyAlias)
        if (ks.containsAlias(sealAlias)) ks.deleteEntry(sealAlias)
        val ledger = cpuStoreDir()
        if (ledger.exists()) check(ledger.renameTo(File(dir, "cpu-device-v1.ended-$nodeId")))
        for (f in listOf(intent, softKey, marker, File(dir, "meta.json"), File(dir, "pending_pairing.json"), File(dir, "node_id"))) if (f.exists()) check(f.delete())
        syncDir()
    }

    private fun sealingKey(): SecretKey {
        check(marker.isFile)
        return store().getKey(sealAlias, null) as? SecretKey
            ?: error("Enrollment sealing key unavailable")
    }

    /** Reserve exact public intent durably BEFORE any Connect mutation.
     * Never remove this marker after failure or interruption. */
    fun reserveEnrollment(tag: ByteArray) = locked {
        require(tag.size == 32 && tag.any { it.toInt() != 0 })
        check(marker.isFile && !intent.exists() && !state.exists() && !next.exists())
        sealingKey()
        deviceCrypto().publicKey()
        check(intent.createNewFile())
        FileOutputStream(intent).use { f -> f.write(tag); f.fd.sync() }
        syncDir()
    }
    private fun intentTag(): ByteArray {
        check(intent.isFile && intent.length() == 32L)
        return intent.readBytes().also { check(it.size == 32 && it.any { b -> b.toInt() != 0 }) }
    }

    /** Called only by a trusted adapter after the existing Rust
     * accept_fresh_enrollment validator has accepted the authenticated
     * response. The opaque bytes contain binding AND bearer together.
     * No raw response, secret, or encrypted bytes are logged. */
    fun storeValidatedNew(tag: ByteArray, record: ByteArray) = locked {
        require(tag.size == 32 && MessageDigest.isEqual(tag, intentTag()))
        require(record.size in 1..16384)
        check(!state.exists() && !next.exists())
        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
        cipher.init(Cipher.ENCRYPT_MODE, sealingKey())
        cipher.updateAAD(aad)
        cipher.updateAAD(tag)
        val encrypted = cipher.doFinal(record)
        val iv = cipher.iv
        check(iv.size == 12)
        check(next.createNewFile())
        FileOutputStream(next).use { f ->
            f.write(byteArrayOf(1))
            f.write(iv)
            f.write(encrypted)
            f.fd.sync()
        }
        check(!state.exists())
        Os.rename(next.absolutePath, state.absolutePath)
        syncDir()
    }

    /** Existing sealed record only; no new key or auto-enrollment.
     * The caller must revalidate the binding, current local key, Hub status
     * and owner consent before using the record for any operation. */
    fun readExisting(): ByteArray = locked {
        check(!pairedNext.exists() && !next.exists() && !agentNext.exists())
        if (pairedState.isFile) {
            val (nodeBytes, agentBytes) = readPairedBundleLocked()
            agentBytes.fill(0)
            return@locked nodeBytes
        }
        check(state.isFile && state.length() in 30L..16413L)
        val bytes = state.readBytes()
        check(bytes[0].toInt() == 1)
        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
        cipher.init(Cipher.DECRYPT_MODE, sealingKey(), GCMParameterSpec(128, bytes.copyOfRange(1, 13)))
        cipher.updateAAD(aad)
        cipher.updateAAD(intentTag())
        cipher.doFinal(bytes, 13, bytes.size - 13).also { require(it.size in 1..16384) }
    }

    fun hasExistingNode(): Boolean = locked {
        DevicePairing.hasAtomicOrLegacyPair(
            pairedState, pairedNext, state, next, agentState, agentNext, marker, intent
        ).first
    }

    fun hasAgentCredential(): Boolean = locked {
        DevicePairing.hasAtomicOrLegacyPair(
            pairedState, pairedNext, state, next, agentState, agentNext, marker, intent
        ).second
    }

    // Return the original canonical path only. Rust owns creation (0700).
    // Never mkdirs with the platform umask or alter existing permissions here.
    fun cpuStoreDir(): File = File(dir, "cpu-device-v1")

    private external fun archiveFailedMarker(path: ByteArray, node: ByteArray, now: Long): Int
    /** Explicit stopped-owner trial repair, never an automatic reset.
     * The caller verified the existing Hub binding and the owner confirmed
     * the known failed-start history. The native helper holds the original
     * flock, checks exact contents and preserves the inode in place. */
    fun archiveKnownFailedInitMarker(verifiedNode: String): Int = locked {
        check(verifiedNode.matches(Regex("nod_[0-9a-f]{16}")))
        archiveFailedMarker(cpuStoreDir().absolutePath.toByteArray(Charsets.UTF_8),
            verifiedNode.toByteArray(Charsets.UTF_8),System.currentTimeMillis())
    }
    /** Permission-only repair, NOT a reset. Called only by the explicit
     * stopped-owner action after authenticated status recovery. A nonempty
     * namespace (even lock-only), unknown permissions or absent directory
     * is never altered. Keep the inode, identity, and all files unchanged. */
    fun repairEmptyCpuDirectoryPermissions(): Boolean = locked {
        val root=cpuStoreDir()
        val before=Os.lstat(root.absolutePath)
        check(OsConstants.S_ISDIR(before.st_mode) && before.st_uid==android.os.Process.myUid())
        val fd=Os.open(root.absolutePath,OsConstants.O_RDONLY or OsConstants.O_NOFOLLOW,0)
        try {
            val pinned=Os.fstat(fd)
            check(OsConstants.S_ISDIR(pinned.st_mode) && pinned.st_uid==before.st_uid &&
                pinned.st_dev==before.st_dev && pinned.st_ino==before.st_ino)
            check(root.list()?.isEmpty()==true)
            // Only restrict this exact existing empty directory; no file,
            // allocation, credential or receipt is created/deleted/moved.
            if ((pinned.st_mode and 511)!=448) Os.fchmod(fd,448) // 0700
            val after=Os.fstat(fd);val named=Os.lstat(root.absolutePath)
            check((after.st_mode and 511)==448 && after.st_uid==before.st_uid &&
                named.st_dev==after.st_dev && named.st_ino==after.st_ino &&
                root.list()?.isEmpty()==true)
            Os.fsync(fd);syncDir();true
        } finally { Os.close(fd) }
    }

    /** Seal the independent STANDARD agent credential in noBackupFilesDir via AndroidKeyStore AES-GCM.
     * Never written to logs, SharedPreferences, or backups. */
    fun storeAgentCredential(record: ByteArray) = locked {
        require(record.size in 1..16384)
        check(state.isFile && !agentState.exists() && !agentNext.exists())
        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
        cipher.init(Cipher.ENCRYPT_MODE, sealingKey())
        cipher.updateAAD(agentAad)
        cipher.updateAAD(intentTag())
        val encrypted = cipher.doFinal(record)
        val iv = cipher.iv
        check(iv.size == 12)
        check(agentNext.createNewFile())
        FileOutputStream(agentNext).use { f ->
            f.write(byteArrayOf(1))
            f.write(iv)
            f.write(encrypted)
            f.fd.sync()
        }
        check(!agentState.exists())
        Os.rename(agentNext.absolutePath, agentState.absolutePath)
        syncDir()
    }

    fun readAgentCredential(): ByteArray = locked {
        check(!pairedNext.exists() && !next.exists() && !agentNext.exists())
        if (pairedState.isFile) {
            val (nodeBytes, agentBytes) = readPairedBundleLocked()
            nodeBytes.fill(0)
            return@locked agentBytes
        }
        check(agentState.isFile && agentState.length() in 30L..16413L)
        val bytes = agentState.readBytes()
        check(bytes[0].toInt() == 1)
        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
        cipher.init(Cipher.DECRYPT_MODE, sealingKey(), GCMParameterSpec(128, bytes.copyOfRange(1, 13)))
        cipher.updateAAD(agentAad)
        cipher.updateAAD(intentTag())
        cipher.doFinal(bytes, 13, bytes.size - 13).also { require(it.size in 1..16384) }
    }

    private fun readPairedBundleLocked(): Pair<ByteArray, ByteArray> {
        check(!pairedNext.exists() && pairedState.isFile && pairedState.length() in 38L..32820L)
        val bytes = pairedState.readBytes()
        check(bytes[0].toInt() == 1)
        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
        cipher.init(Cipher.DECRYPT_MODE, sealingKey(), GCMParameterSpec(128, bytes.copyOfRange(1, 13)))
        cipher.updateAAD(pairedAad)
        cipher.updateAAD(intentTag())
        val plain = cipher.doFinal(bytes, 13, bytes.size - 13)
        return try {
            DevicePairing.decodePairedBundle(plain)
        } finally {
            plain.fill(0)
        }
    }

    /** Crash-atomic paired storage: seals BOTH node and agent records into ONE
     * encrypted bundle and commits via a single POSIX rename + dir fsync.
     * Never deletes existing valid legacy enrollment. */
    fun storePairedCredentials(tag: ByteArray, nodeRecord: ByteArray, agentRecord: ByteArray) = locked {
        require(tag.size == 32 && tag.any { it.toInt() != 0 })
        require(nodeRecord.size in 1..16384 && agentRecord.size in 1..16384)
        check(
            marker.isFile &&
                !state.exists() && !next.exists() &&
                !agentState.exists() && !agentNext.exists() &&
                !pairedState.exists()
        )
        DevicePairing.clearAbandonedAttempt(pairedState, pairedNext, state, agentState, intent, tag) // D1: a crashed earlier attempt leaves nothing sealed: its leftovers do not block this one
        val key = sealingKey()
        deviceCrypto().publicKey()

        val plain = DevicePairing.encodePairedBundle(nodeRecord, agentRecord)
        val encrypted: ByteArray
        val iv: ByteArray
        try {
            val cipher = Cipher.getInstance("AES/GCM/NoPadding")
            cipher.init(Cipher.ENCRYPT_MODE, key)
            cipher.updateAAD(pairedAad)
            cipher.updateAAD(tag)
            encrypted = cipher.doFinal(plain)
            iv = cipher.iv
            check(iv.size == 12)
        } finally {
            plain.fill(0)
        }

        if (!intent.exists()) {
            check(intent.createNewFile())
            FileOutputStream(intent).use { f -> f.write(tag); f.fd.sync() }
        } else {
            check(MessageDigest.isEqual(tag, intentTag()))
        }

        try {
            check(pairedNext.createNewFile())
            FileOutputStream(pairedNext).use { f ->
                f.write(byteArrayOf(1)); f.write(iv); f.write(encrypted); f.fd.sync()
            }
            check(!pairedState.exists())
            Os.rename(pairedNext.absolutePath, pairedState.absolutePath)
            syncDir()
        } catch (t: Throwable) {
            if (pairedNext.exists()) pairedNext.delete()
            throw t
        }
    }

    companion object {
        private val processLock = Any()

        fun loadOrCreateNodeId(context: Context): String {
            val dir = File(context.noBackupFilesDir, "aegis-enrollment-v1")
            if (!dir.isDirectory) check(dir.mkdirs())
            val file = File(dir, "node_id")
            if (file.isFile) {
                val existing = file.readText(Charsets.UTF_8).trim()
                if (existing.matches(Regex("nod_[0-9a-f]{16}"))) return existing
            }
            val bytes = ByteArray(8)
            SecureRandom().nextBytes(bytes)
            val generated = "nod_" + bytes.joinToString("") { "%02x".format(it) }
            file.writeText(generated, Charsets.UTF_8)
            return generated
        }
    }
}
