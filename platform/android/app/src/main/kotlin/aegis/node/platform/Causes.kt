package aegis.node.platform

/** Why the node was started. Every start names its cause; the log repeats these words. */
internal enum class StartCause(val words: String) {
    TAPPED_START("you tapped Start"),
    AFTER_RESTART("started after a restart"),
    AFTER_UPDATE("started after an update"),
    BY_ALARM("Android had ended the app; its alarm brought it back"),
    NEW_SETTINGS("started again with new settings"),
    NEW_WORDS("started again under the new words")
}

/** Why the node was stopped. Every stop names its cause; the log repeats these words. */
internal enum class StopCause(val words: String) {
    TAPPED_STOP("you tapped Stop"),
    SETTINGS_CHANGED("you saved new settings"),
    NEW_WORDS("you pressed Start under the new words")
}
