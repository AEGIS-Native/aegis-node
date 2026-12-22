package aegis.node.platform

internal data class ConnectCodePair(
    val nodeConnectCode: String,
    val agentConnectCode: String
)

internal data class RedeemedAgentCredential(
    val credential: String,
    val credentialId: String,
    val agentId: String,
    val ownerId: String,
    val credentialMode: String,
    val status: String,
    val expiresAtMs: Long
)

/** Pure Kotlin validation for the active flavor's Hub origin (single BuildConfig source),
 * independent NODE & STANDARD agent Connect codes (decision 28952), and Hub agent redeem responses. */
internal object ConnectCodeParser {
    val HUB_ORIGIN: String = BuildConfig.HUB_ORIGIN
    // Kept as a flavor-bound alias so all existing callers enforce the active flavor's single origin.
    val STAGING_ORIGIN: String = HUB_ORIGIN
    private val CONNECT_CODE_REGEX = Regex("^aaw_cc_[0-9a-f]{8}_[0-9a-f]{32}$")
    private val AGENT_CREDENTIAL_REGEX = Regex("^aaw_[a-z0-9]+_[0-9a-f]{48}$")

    fun requireStagingOrigin(origin: String): String = requireOrigin(origin, HUB_ORIGIN)

    fun requireOrigin(origin: String, expected: String = HUB_ORIGIN): String {
        val trimmed = origin.trim()
        require(trimmed == expected) { "Only configured Hub origin is allowed" }
        return trimmed
    }

    fun isValidConnectCode(raw: String): Boolean =
        CONNECT_CODE_REGEX.matches(raw.trim())

    fun parseConnectCodePair(nodeCodeRaw: String, agentCodeRaw: String): ConnectCodePair {
        val nodeCode = nodeCodeRaw.trim()
        val agentCode = agentCodeRaw.trim()
        require(CONNECT_CODE_REGEX.matches(nodeCode)) { "Invalid NODE Connect code format" }
        require(CONNECT_CODE_REGEX.matches(agentCode)) { "Invalid STANDARD agent Connect code format" }
        require(nodeCode != agentCode) {
            "NODE and STANDARD agent Connect codes must be two independent credentials"
        }
        return ConnectCodePair(nodeConnectCode = nodeCode, agentConnectCode = agentCode)
    }

    fun validateAgentRedeemFields(
        ok: Boolean,
        credential: String,
        credentialMode: String,
        agentId: String,
        expectedAgentId: String,
        status: String,
        credentialId: String,
        ownerId: String,
        expiresAtMs: Long
    ): RedeemedAgentCredential {
        require(ok) { "Agent Connect code redeem failed" }
        require(
            AGENT_CREDENTIAL_REGEX.matches(credential) ||
                (credential.startsWith("aaw_") && credential.length >= 20)
        ) { "Malformed agent credential" }
        require(credentialMode == "STANDARD") {
            "Only STANDARD agent credentials are permitted (got $credentialMode)"
        }
        require(agentId == expectedAgentId && agentId.startsWith("agt_")) {
            "Agent credential does not match enrolled agent"
        }
        require(status == "ACTIVE") { "Agent credential is not ACTIVE" }
        require(credentialId.isNotEmpty() && ownerId.startsWith("own_") && expiresAtMs > 0L) {
            "Invalid agent credential metadata"
        }
        return RedeemedAgentCredential(
            credential = credential,
            credentialId = credentialId,
            agentId = agentId,
            ownerId = ownerId,
            credentialMode = credentialMode,
            status = status,
            expiresAtMs = expiresAtMs
        )
    }
}
