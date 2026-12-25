package aegis.node.platform

/** Every color of the screens, once, by what it is for and not by how it looks: a new look changes this file alone.
 * The values are those of the approved drawing (dec:50789). Two names may hold one value; they are two because they need not stay one.
 * The shield draws with its own colors (AegisShieldStageView), a line of the engine's log with its level's (NodeTerminalLevel). */
internal object Palette {
    // the bar on top, the same on every step
    const val BAR_TEXT = "#F5F9FF"
    const val BAR_SUB = "#C8D8EE"
    const val LAMP_ON = "#58C4A8"
    const val LAMP_OFF = "#5F7799"
    const val LAMP_CHECK = "#E0A06A"

    // a panel, its edge, the thin line between two things, a chip
    const val CARD = "#0A1630"
    const val CARD_LINE = "#233655"
    const val HAIRLINE = "#15233C"
    const val CHIP = "#0F2747"

    // words, from the loudest to the quietest
    const val HEADLINE = "#F5F9FF"
    const val TEXT = "#F5F9FF"
    const val LABEL = "#C8D8EE"
    const val SUB = "#C8D8EE"
    const val NOTE = "#90A8C8"
    const val ACCENT = "#8AD0FF"
    const val ACCENT_SOFT = "#0F2747"
    const val LINK = "#8AD0FF"

    // the one button of a screen: to go on, and to stop
    const val PRIMARY = "#FFFFFF"
    const val PRIMARY_LOW = "#D7E8FF"
    const val ON_PRIMARY = "#06122C"
    const val STOP = "#061027"
    const val STOP_LINE = "#31608F"
    const val STOP_TEXT = "#F5F9FF"

    // the state of the engine as a chip
    const val WORK = "#123A78"
    const val WORK_TEXT = "#F5F9FF"
    const val DONE = "#0D2A2C"
    const val DONE_TEXT = "#58C4A8"
    const val BLOCKED = "#2A1D14"
    const val BLOCKED_TEXT = "#E0A06A"

    // the night behind the shield, from the top down, and the light in it
    const val NIGHT_TOP = "#030814"
    const val NIGHT_MIDDLE = "#050D20"
    const val NIGHT = "#030713"
    const val NIGHT_LIGHT = "#1C66E0"

    // the engine's log, and what a slider and a switch are made of
    const val TERMINAL = "#04080F"
    const val TERM_WORK = "#38BDF8"
    const val TERM_MATCH = "#34D399"
    const val TERM_HUB = "#FBBF24"
    const val TERM_THERM = "#A78BFA"
    const val TERM_NODE = "#93C5FD"
    const val TERM_DEV = "#F472B6"
    const val PRESSED = "#664EA8FF"
    const val PRESSED_EDGE = "#8AD0FF"
    const val TERMINAL_TEXT = "#C8D8EE"
    const val TERMINAL_DIM = "#90A8C8"
    const val CONTROL = "#4EA8FF"
    const val CONTROL_LOW = "#1D4270"

    /** Ground and words of the chip that names a state. */
    fun chipOf(state: NodeUiState): Pair<String, String> = when (state) {
        NodeUiState.OFF, NodeUiState.PAUSED -> CHIP to SUB
        NodeUiState.WAITING -> ACCENT_SOFT to ACCENT
        NodeUiState.CHECKING, NodeUiState.RUNNING -> WORK to WORK_TEXT
        NodeUiState.SUBMITTED -> DONE to DONE_TEXT
        NodeUiState.BLOCKED -> BLOCKED to BLOCKED_TEXT
    }
}
