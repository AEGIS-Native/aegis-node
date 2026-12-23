package aegis.node.platform

/** Why the node was started. Every start names its cause; the log repeats these words. */
internal enum class StartCause(val words: String) {
    TAPPED_START("you tapped Start"),
    AFTER_RESTART("started after a restart"),
    AFTER_UPDATE("started after an update"),
    NEW_SETTINGS("started again with new settings")
}

/** Why the node was stopped. Every stop names its cause; the log repeats these words. */
internal enum class StopCause(val words: String) {
    TAPPED_STOP("you tapped Stop"),
    SETTINGS_CHANGED("you saved new settings")
}
