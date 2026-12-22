package aegis.node.platform

import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import org.junit.Test
import java.io.File
import java.nio.file.Files
import java.security.KeyPairGenerator
import java.security.Signature
import java.util.Base64

class DevicePairingTest {
    private val origin = ConnectCodeParser.STAGING_ORIGIN
    private val samplePub = ByteArray(32) { (it + 1).toByte() }

    @Test
    fun pkceAndConnectUrlMatchContract() {
        val pkce = DevicePairing.generatePkceRequest(nowMs = 1_000_000L)
        assertEquals(DevicePairing.s256Challenge(pkce.verifier), pkce.challenge)
        val url = DevicePairing.buildConnectUrl(origin, pkce.state, pkce.challenge, samplePub, "Pixel 8")
        assertTrue(url.startsWith("$origin/oauth/authorize?"))
        assertTrue(url.contains("response_type=code"))
        assertTrue(url.contains("client_id=aegisnode_android"))
        assertTrue(url.contains("code_challenge=${pkce.challenge}"))
        assertTrue(url.contains("code_challenge_method=S256"))
        assertTrue(url.contains("state=${pkce.state}"))
        assertTrue(url.contains("device_public_key="))
        assertTrue(url.contains("device_label=Pixel+8"))
    }

    @Test
    fun delayedConsentAndInvalidCallbacksPreserveOnlyCurrentPending() {
        val pkce = DevicePairing.generatePkceRequest(nowMs = 1_000_000L)
        var slot: PkcePairingRequest? = pkce
        fun take(url:String, now:Long=8_200_000L) = DevicePairing.takeReturn(url,{slot},{slot=null;true},now)
        val code="devc_"+"a".repeat(64)
        val good="$origin/device/return?code=$code&state=${pkce.state}&iss=$origin"
        for (bad in listOf(
            "$origin/device/return?code=$code&state=old&iss=$origin",
            good.substringBefore("&iss="), good.replace("&iss=$origin","&iss=https://wrong.example"),
            good.replace(code,"abc"), good.replace("state=${pkce.state}","state=%20${pkce.state}"),
            "$good&state=${pkce.state}", "$good&error=access_denied", "$good#fragment",
            "https://evil.example/device/return?code=abc&state=${pkce.state}")) {
            try { take(bad);fail("invalid callback accepted") }
            catch (_:DevicePairingException) { assertEquals(pkce,slot) }
        }
        try { take(good,999_999L);fail("clock rollback accepted") }
        catch (e:DevicePairingException) { assertEquals("DEVICE_CLOCK_SKEW",e.code);assertEquals(pkce,slot) }
        assertEquals(code,take(good).second.code)
        assertEquals(null,slot)
        try { take(good);fail("duplicate accepted") }
        catch (e:DevicePairingException) { assertEquals("MISSING_VERIFIER",e.code) }
        slot=pkce
        try { DevicePairing.takeReturn(good,{slot},{false},8_200_000L);fail("failed consume accepted") }
        catch(e:DevicePairingException){assertEquals("PENDING_CONSUME_FAILED",e.code)}
        try { take("$origin/device/return?error=access_denied&state=${pkce.state}&iss=$origin");fail("cancel accepted") }
        catch(e:DevicePairingException){assertEquals("CONSENT_DENIED",e.code);assertEquals(null,slot)}
    }

    @Test
    fun stateMismatchFailsClosed() {
        val pkce = DevicePairing.generatePkceRequest(nowMs = 1_000_000L)
        try {
            DevicePairing.parseReturnLink(
                "$origin/device/return?code=abc123&state=wrong-state&iss=$origin",
                origin,
                pkce,
                nowMs = 1_005_000L
            )
            fail("Expected STATE_MISMATCH")
        } catch (e: DevicePairingException) {
            assertEquals("STATE_MISMATCH", e.code)
        }
    }

    @Test
    fun missingVerifierFailsClosed() {
        try {
            DevicePairing.parseReturnLink(
                "$origin/device/return?code=abc123&state=s1",
                origin,
                null,
                nowMs = 1_005_000L
            )
            fail("Expected MISSING_VERIFIER")
        } catch (e: DevicePairingException) {
            assertEquals("MISSING_VERIFIER", e.code)
        }
    }

    @Test
    fun nonStagingReturnUriAndConsentDeniedFailClosed() {
        val pkce = DevicePairing.generatePkceRequest(nowMs = 1_000_000L)
        try {
            DevicePairing.parseReturnLink(
                "https://evil.example/device/return?code=abc&state=${pkce.state}",
                origin,
                pkce,
                nowMs = 1_005_000L
            )
            fail("Expected RETURN_URI_INVALID")
        } catch (e: DevicePairingException) {
            assertEquals("RETURN_URI_INVALID", e.code)
        }

        try {
            DevicePairing.parseReturnLink(
                "$origin/device/return?error=CONSENT_DENIED&state=${pkce.state}&iss=$origin",
                origin,
                pkce,
                nowMs = 1_005_000L
            )
            fail("Expected CONSENT_DENIED")
        } catch (e: DevicePairingException) {
            assertEquals("CONSENT_DENIED", e.code)
        }
    }

    @Test
    fun exchangeSigningMessageAndEd25519SignatureVerifyAndRejectWrongKey() {
        val kpg = KeyPairGenerator.getInstance("Ed25519")
        val kp = kpg.generateKeyPair()
        val otherKp = kpg.generateKeyPair()
        // X.509 Ed25519 SubjectPublicKeyInfo ends with the 32-byte raw public key
        val encoded = kp.public.encoded
        val rawPub = encoded.copyOfRange(encoded.size - 32, encoded.size)
        val msg = DevicePairing.exchangeSigningMessage(origin, "pair_code_1", rawPub, 1_733_660_000_000L)
        val expectedHash = DevicePairing.sha256Hex("pair_code_1".toByteArray(Charsets.UTF_8))
        val expectedPubB64 = Base64.getEncoder().encodeToString(rawPub)
        assertEquals(
            "aegis-node-enroll/v1|$origin|$expectedHash||$expectedPubB64|1733660000000",
            String(msg, Charsets.UTF_8)
        )

        val signer = Signature.getInstance("Ed25519")
        signer.initSign(kp.private)
        signer.update(msg)
        val sig = signer.sign()

        val verifier = Signature.getInstance("Ed25519")
        verifier.initVerify(kp.public)
        verifier.update(msg)
        assertTrue(verifier.verify(sig))

        val wrongVerifier = Signature.getInstance("Ed25519")
        wrongVerifier.initVerify(otherKp.public)
        wrongVerifier.update(msg)
        assertFalse(wrongVerifier.verify(sig))
    }

    @Test
    fun crashAtomicPairBundleProcessDeathStagesAndLegacyPreservation() {
        val dir = Files.createTempDirectory("aegis-pair-vault-test").toFile()
        try {
            val paired = File(dir, "paired_bundle")
            val pairedNext = File(dir, "paired_bundle.next")
            val legacyNode = File(dir, "binding")
            val legacyNodeNext = File(dir, "binding.next")
            val legacyAgent = File(dir, "agent_credential")
            val legacyAgentNext = File(dir, "agent_credential.next")
            val marker = File(dir, "initialized")
            val intent = File(dir, "enrollment.intent")

            val nodeBytes = """{"node_id":"nod_1"}""".toByteArray(Charsets.UTF_8)
            val agentBytes = """{"agent_id":"agt_1"}""".toByteArray(Charsets.UTF_8)
            val encoded = DevicePairing.encodePairedBundle(nodeBytes, agentBytes)

            // Stage 1: process death while paired_bundle.next exists (before atomic rename) -> neither visible
            pairedNext.writeBytes(encoded)
            assertEquals(
                false to false,
                DevicePairing.hasAtomicOrLegacyPair(
                    paired, pairedNext, legacyNode, legacyNodeNext, legacyAgent, legacyAgentNext, marker, intent
                )
            )

            // Stage 2: atomic rename completes -> both visible together and decode identically
            DevicePairing.atomicMoveReplace(pairedNext, paired)
            assertEquals(
                true to true,
                DevicePairing.hasAtomicOrLegacyPair(
                    paired, pairedNext, legacyNode, legacyNodeNext, legacyAgent, legacyAgentNext, marker, intent
                )
            )
            val (decNode, decAgent) = DevicePairing.decodePairedBundle(paired.readBytes())
            assertArrayEquals(nodeBytes, decNode)
            assertArrayEquals(agentBytes, decAgent)

            // Stage 3: legacy enrollment preserved when paired_bundle absent
            paired.delete()
            marker.writeText("1")
            intent.writeText("tag")
            legacyNode.writeBytes(nodeBytes)
            legacyAgent.writeBytes(agentBytes)
            assertEquals(
                true to true,
                DevicePairing.hasAtomicOrLegacyPair(
                    paired, pairedNext, legacyNode, legacyNodeNext, legacyAgent, legacyAgentNext, marker, intent
                )
            )

            // Stage 4: any .next file present fails closed
            legacyAgentNext.writeBytes(agentBytes)
            assertEquals(
                false to false,
                DevicePairing.hasAtomicOrLegacyPair(
                    paired, pairedNext, legacyNode, legacyNodeNext, legacyAgent, legacyAgentNext, marker, intent
                )
            )
        } finally {
            dir.deleteRecursively()
        }
    }

    @Test
    fun exchangeValidationAndErrorSentences() {
        val nodeCred = "aaw_nod_0123456789ab_" + "a".repeat(48)
        val agentCred = "aaw_std_" + "b".repeat(48)
        val res = DevicePairing.validateExchangeFields(
            nodeId = "nod_0123456789abcdef",
            nodeCredential = nodeCred,
            nodeCredentialId = "nodcred_1",
            nodeExpiresAtMs = 9_999_999_999_999L,
            nodeOwnerId = "own_1234",
            agentId = "agt_5678",
            agentHandle = "@worker1",
            agentCredential = agentCred,
            agentCredentialId = "cred_2",
            agentExpiresAtMs = 9_999_999_999_999L,
            agentOwnerId = "own_1234",
            nowMs = 1_000_000L
        )
        assertEquals("worker1", res.agentHandle)
        assertArrayEquals(nodeCred.toByteArray(), res.nodeCredential.toByteArray())

        for (code in listOf(
            "DEVICE_CODE_INVALID",
            "DEVICE_CODE_EXPIRED",
            "DEVICE_PROOF_INVALID",
            "MAX_NODES_REACHED",
            "AGENT_NOT_YOURS",
            "CONSENT_DENIED",
            "RETURN_URI_INVALID",
            "NETWORK_UNAVAILABLE",
            "HUB_TIMEOUT",
            "ALREADY_PAIRED"
        )) {
            val s = DevicePairing.errorSentence(code)
            assertFalse("Error sentence must not leak raw code $code", s.contains(code))
            assertTrue(s.endsWith("."))
        }
    }

    @Test
    fun pairingFailuresHaveExactPlainSentences() {
        assertEquals("The return link did not match this AEGIS Hub.", DevicePairing.errorSentence("RETURN_URI_INVALID"))
        assertEquals("No internet connection. Connect to Wi-Fi or mobile data and tap Connect again.", DevicePairing.errorSentence("NETWORK_UNAVAILABLE"))
        assertEquals("AEGIS Hub did not answer in time. Check your connection and tap Connect again.", DevicePairing.errorSentence("HUB_TIMEOUT"))
        assertEquals("This phone is still connected. To connect it again, first remove it in AEGIS Hub, then tap Connect again.", DevicePairing.errorSentence("ALREADY_PAIRED"))
    }

    @Test
    fun transportFailuresMapToClosedCodesBeforeTheSentence() {
        assertEquals("HUB_TIMEOUT", DevicePairing.transportErrorCode(java.net.SocketTimeoutException("read timed out")))
        assertEquals("NETWORK_UNAVAILABLE", DevicePairing.transportErrorCode(java.net.UnknownHostException("hub")))
        assertEquals("NETWORK_UNAVAILABLE", DevicePairing.transportErrorCode(java.io.IOException("unreachable")))
        assertEquals(null, DevicePairing.transportErrorCode(javax.net.ssl.SSLHandshakeException("tls")))
        assertEquals(null, DevicePairing.transportErrorCode(IllegalStateException("other")))
    }

    @Test
    fun exchangeDeadlineIsHubTimeoutOnlyWhenNoTimeIsLeft() {
        assertEquals(15000, DevicePairing.deadlineMs(15000L))
        assertEquals(1, DevicePairing.deadlineMs(1L))
        for (left in listOf(0L, -5L)) {
            try {
                DevicePairing.deadlineMs(left)
                fail("expected HUB_TIMEOUT for $left")
            } catch (e: DevicePairingException) {
                assertEquals("HUB_TIMEOUT", e.code)
                assertEquals("AEGIS Hub did not answer in time. Check your connection and tap Connect again.", DevicePairing.errorSentence(e.code))
            }
        }
    }

    @Test
    fun partialPairingBlocksConnectTheSameWayTheScreenShowsIt() {
        assertTrue(DevicePairing.pairingBlocked(hasNode = true, hasAgent = false))
        assertTrue(DevicePairing.pairingBlocked(hasNode = false, hasAgent = true))
        assertTrue(DevicePairing.pairingBlocked(hasNode = true, hasAgent = true))
        assertFalse(DevicePairing.pairingBlocked(hasNode = false, hasAgent = false))
    }

    // SHARED TEST VECTOR with the Hub (aegis-hub tests/device-pairing.test.mjs "shared vector"): the same literal on both sides, so a drift in either repo goes red.
    @Test
    fun sharedVectorMatchesHubEnrollMessage() {
        val code = "devc_" + "ab".repeat(32)
        val pub = ByteArray(32) { (it + 1).toByte() }
        assertEquals("AQIDBAUGBwgJCgsMDQ4PEBESExQVFhcYGRobHB0eHyA=", Base64.getEncoder().encodeToString(pub))
        assertEquals("937cb2f2d19f598a073f4d4eabd2f5aa2b44b803ae647b9ea2d5530fca8834de", DevicePairing.sha256Hex(code.toByteArray(Charsets.UTF_8)))
        val expectedEnroll = if (BuildConfig.HUB_ORIGIN == "https://hub.aegishome.org") {
            "aegis-node-enroll/v1|https://hub.aegishome.org|937cb2f2d19f598a073f4d4eabd2f5aa2b44b803ae647b9ea2d5530fca8834de||AQIDBAUGBwgJCgsMDQ4PEBESExQVFhcYGRobHB0eHyA=|1796738000000"
        } else {
            "aegis-node-enroll/v1|https://ai-agent-world-staging.tradefabric-ops.workers.dev|937cb2f2d19f598a073f4d4eabd2f5aa2b44b803ae647b9ea2d5530fca8834de||AQIDBAUGBwgJCgsMDQ4PEBESExQVFhcYGRobHB0eHyA=|1796738000000"
        }
        assertEquals(
            expectedEnroll,
            String(DevicePairing.exchangeSigningMessage(ConnectCodeParser.HUB_ORIGIN, code, pub, 1_796_738_000_000L), Charsets.UTF_8)
        )
    }

    // D2 (DEEP audit): a lone legacy agent file is not a pairing and must not disable Connect
    @Test
    fun loneLegacyAgentFileDoesNotCountAsPaired() {
        val dir = Files.createTempDirectory("pair-d2").toFile()
        try {
            fun f(n: String) = File(dir, n)
            val agent = f("agent_credential").also { it.writeBytes(byteArrayOf(1)) }
            val none = f("none")
            val lone = DevicePairing.hasAtomicOrLegacyPair(f("paired_bundle"), f("paired_bundle.next"), f("binding"), none, agent, none, f("initialized"), f("enrollment.intent"))
            assertEquals(false to false, lone)
            f("initialized").writeBytes(byteArrayOf(1)); f("enrollment.intent").writeBytes(ByteArray(32) { 1 })
            val gated = DevicePairing.hasAtomicOrLegacyPair(f("paired_bundle"), f("paired_bundle.next"), f("binding"), none, agent, none, f("initialized"), f("enrollment.intent"))
            assertEquals(false to true, gated)
        } finally { dir.deleteRecursively() }
    }

    // D1 (DEEP audit): a crash between the intent write and the commit rename must not make the slot unpairable
    @Test
    fun crashBeforeCommitLeavesNothingThatBlocksTheNextAttempt() {
        val dir = Files.createTempDirectory("pair-d1").toFile()
        try {
            fun f(n: String) = File(dir, n)
            val oldTag = ByteArray(32) { 7 }
            val newTag = ByteArray(32) { 9 }
            f("enrollment.intent").writeBytes(oldTag)
            f("paired_bundle.next").writeBytes(byteArrayOf(1, 2, 3))
            // the crash state reads as "not connected" (fail closed), so Connect stays enabled
            assertEquals(false to false, DevicePairing.hasAtomicOrLegacyPair(f("paired_bundle"), f("paired_bundle.next"), f("binding"), f("binding.next"), f("agent_credential"), f("agent_credential.next"), f("initialized"), f("enrollment.intent")))
            assertTrue(DevicePairing.clearAbandonedAttempt(f("paired_bundle"), f("paired_bundle.next"), f("binding"), f("agent_credential"), f("enrollment.intent"), newTag))
            assertFalse(f("paired_bundle.next").exists())
            assertArrayEquals(newTag, f("enrollment.intent").readBytes())
            // nothing left to reconcile the second time
            assertFalse(DevicePairing.clearAbandonedAttempt(f("paired_bundle"), f("paired_bundle.next"), f("binding"), f("agent_credential"), f("enrollment.intent"), newTag))
            // a COMMITTED state is never touched, whatever tag is asked
            f("paired_bundle").writeBytes(byteArrayOf(1))
            f("paired_bundle.next").writeBytes(byteArrayOf(5))
            assertFalse(DevicePairing.clearAbandonedAttempt(f("paired_bundle"), f("paired_bundle.next"), f("binding"), f("agent_credential"), f("enrollment.intent"), oldTag))
            assertTrue(f("paired_bundle.next").exists())
            assertArrayEquals(newTag, f("enrollment.intent").readBytes())
            // a legacy binding is committed state too
            f("paired_bundle").delete(); f("paired_bundle.next").delete(); f("binding").writeBytes(byteArrayOf(1))
            assertFalse(DevicePairing.clearAbandonedAttempt(f("paired_bundle"), f("paired_bundle.next"), f("binding"), f("agent_credential"), f("enrollment.intent"), oldTag))
            assertArrayEquals(newTag, f("enrollment.intent").readBytes())
        } finally { dir.deleteRecursively() }
    }

    @Test
    fun aHalfMadeSlotMayBeResetButACommittedPairingNeverIs() {
        val dir = java.nio.file.Files.createTempDirectory("slot").toFile()
        try {
            val bundle = java.io.File(dir, "paired_bundle"); val node = java.io.File(dir, "binding"); val agent = java.io.File(dir, "agent_credential")
            java.io.File(dir, "initialized").writeText("x"); java.io.File(dir, "enrollment.intent").writeText("x"); java.io.File(dir, "paired_bundle.next").writeText("x")
            assertTrue("an aborted first attempt (marker, intent, stale next) holds no pairing", DevicePairing.slotHoldsNoPairing(bundle, node, agent))
            bundle.writeText("sealed")
            assertFalse("a sealed paired bundle is never reset", DevicePairing.slotHoldsNoPairing(bundle, node, agent))
            bundle.delete(); node.writeText("legacy")
            assertFalse("a legacy node record is never reset", DevicePairing.slotHoldsNoPairing(bundle, node, agent))
            node.delete(); agent.writeText("legacy")
            assertFalse("a legacy agent record is never reset", DevicePairing.slotHoldsNoPairing(bundle, node, agent))
        } finally { dir.deleteRecursively() }
    }

    @Test
    fun theSoftwareDeviceKeyIsSealedAndATamperedOrMovedBlobRefuses() {
        val aes = javax.crypto.KeyGenerator.getInstance("AES").apply { init(256) }.generateKey()
        val pair = KeyPairGenerator.getInstance("Ed25519").generateKeyPair()
        val spki = pair.public.encoded
        val pub = spki.copyOfRange(spki.size - 32, spki.size)
        val blob = DevicePairing.sealSoftKey(aes, "nod_0123456789abcdef", pub, pair.private.encoded)
        assertFalse("the private key is not in the blob in clear", String(blob, Charsets.ISO_8859_1).contains(String(pair.private.encoded, Charsets.ISO_8859_1)))
        val (gotPub, gotPriv) = DevicePairing.openSoftKey(aes, "nod_0123456789abcdef", blob)
        assertArrayEquals(pub, gotPub)
        assertArrayEquals(pair.private.encoded, gotPriv)
        // the opened key signs and the Hub's public key verifies it
        val signer = java.security.Signature.getInstance("Ed25519")
        signer.initSign(java.security.KeyFactory.getInstance("Ed25519").generatePrivate(java.security.spec.PKCS8EncodedKeySpec(gotPriv)))
        signer.update("aegis".toByteArray()); val sig = signer.sign()
        val verifier = java.security.Signature.getInstance("Ed25519"); verifier.initVerify(pair.public); verifier.update("aegis".toByteArray())
        assertTrue(verifier.verify(sig))
        // tamper, other slot, other seal key, wrong version, truncated: all refuse with the one code
        val tampered = blob.copyOf().also { it[it.size - 1] = (it[it.size - 1].toInt() xor 1).toByte() }
        val otherAes = javax.crypto.KeyGenerator.getInstance("AES").apply { init(256) }.generateKey()
        val v2 = blob.copyOf().also { it[0] = 2 }
        for (bad in listOf(
            { DevicePairing.openSoftKey(aes, "nod_0123456789abcdef", tampered) },
            { DevicePairing.openSoftKey(aes, "nod_ffffffffffffffff", blob) },
            { DevicePairing.openSoftKey(otherAes, "nod_0123456789abcdef", blob) },
            { DevicePairing.openSoftKey(aes, "nod_0123456789abcdef", v2) },
            { DevicePairing.openSoftKey(aes, "nod_0123456789abcdef", blob.copyOf(20)) }
        )) {
            try { bad(); fail("must refuse") } catch (e: DevicePairingException) { assertEquals("SOFT_KEY_REFUSED", e.code) }
        }
    }

    /** Only a clear "no" from the Hub itself may end the local pairing. */
    @Test
    fun onlyTheHubEndsAPairing() {
        fun ask(http: Int, schema: Boolean = true, status: String = "", code: String = "", node: String = "", key: String = "") =
            DevicePairing.hubKnowsThisPhone(http, schema, status, code, node, key)
        assertEquals(true, ask(200, status = "OK", node = "active", key = "ACTIVE"))
        assertEquals(false, ask(401, status = "ERROR", code = "UNAUTHENTICATED_CLAIM"))
        assertEquals(false, ask(200, status = "OK", node = "revoked", key = "REVOKED"))
        assertEquals(null, ask(401, schema = false, code = "UNAUTHENTICATED_CLAIM"))
        assertEquals(null, ask(401, status = "ERROR", code = "OTHER"))
        assertEquals(null, ask(403, status = "ERROR", code = "UNAUTHENTICATED_CLAIM"))
        assertEquals(null, ask(500)); assertEquals(null, ask(200)); assertEquals(null, ask(503, schema = false))
        assertEquals(null, ask(200, status = "OK", node = "active", key = "SOMETHING_NEW"))
    }
}
