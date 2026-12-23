package aegis.node.platform

/** Every color of the screens, once, by what it is for and not by how it looks: a new look changes this file alone.
 * Two names may hold one value today (a card and the words on a button are both white); they are two names because they will not stay one.
 * The shield draws with its own colors (AegisShieldStageView), a line of the engine's log with its level's (NodeTerminalLevel). */
internal object Palette {
    // the bar on top, the same on every step
    const val BAR = "#1D2644"
    const val BAR_TEXT = "#FFFFFF"
    const val BAR_SUB = "#C7CEEF"
    const val LAMP_ON = "#A8E7D1"
    const val LAMP_OFF = "#94A3B8"
    const val LAMP_WAIT = "#FDE68A"
    const val LAMP_BLOCKED = "#FCA5A5"

    // the page, a card on it, a chip on either
    const val PAGE = "#F4F7FC"
    const val CARD = "#FFFFFF"
    const val CARD_LINE = "#C7D5EF"
    const val CHIP = "#EEF2F7"

    // words, from the loudest to the quietest
    const val HEADLINE = "#0F1F3D"
    const val TEXT = "#132238"
    const val LABEL = "#233653"
    const val SUB = "#4C5C77"
    const val NOTE = "#556781"
    const val ACCENT = "#2C43A8"
    const val ACCENT_SOFT = "#E9EFFF"
    const val LINK = "#2B59C3"

    // the one button of a screen: to go on, and to stop
    const val PRIMARY = "#4B5AE8"
    const val ON_PRIMARY = "#FFFFFF"
    const val STOP = "#FEE2E2"
    const val STOP_TEXT = "#DC2626"

    // the state of the engine as a chip
    const val WORK = "#DCE8FF"
    const val WORK_TEXT = "#1B368F"
    const val DONE = "#E6F6EC"
    const val DONE_TEXT = "#176B3A"
    const val BLOCKED = "#FDECEC"
    const val BLOCKED_TEXT = "#A62626"

    // the night behind the shield, from the top down, and the light in it
    const val NIGHT_TOP = "#030814"
    const val NIGHT_MIDDLE = "#050D20"
    const val NIGHT = "#030713"
    const val NIGHT_LIGHT = "#1C66E0"

    // where the shield stands, and the engine's log
    const val STAGE_TOP = "#0B1426"
    const val STAGE_BOTTOM = "#132445"
    const val TERMINAL = "#0D1628"
    const val TERMINAL_TEXT = "#E2E8F0"
    const val TERMINAL_DIM = "#64748B"

    /** Ground and words of the chip that names a state. */
    fun chipOf(state: NodeUiState): Pair<String, String> = when (state) {
        NodeUiState.OFF, NodeUiState.PAUSED -> CHIP to SUB
        NodeUiState.WAITING -> ACCENT_SOFT to ACCENT
        NodeUiState.CHECKING, NodeUiState.RUNNING -> WORK to WORK_TEXT
        NodeUiState.SUBMITTED -> DONE to DONE_TEXT
        NodeUiState.BLOCKED -> BLOCKED to BLOCKED_TEXT
    }
}
