package com.ritwick.sudostamp

/**
 * How an approval request gets noticed. Pure, so the JVM tests pin it; the platform calls are in
 * [AgentService]. Only the alert changes here: whether a request reaches the person never does.
 */
object ApprovalAlert {
    /** Android freezes a channel's sound and vibration at creation, so the loud one is a new id. */
    const val CHANNEL = "sudostamp-approval-v2"

    /** Where a request that was already seen waits: low importance, no sound, no vibration. */
    const val CHANNEL_QUIET = "sudostamp-approval-quiet"

    /** The first channel (one ding): deleted when [CHANNEL] is created. */
    const val OLD_CHANNEL = "sudostamp-approval"

    /** Wait, buzz, pause, buzz, pause, buzz (ms): hard to sleep through in a pocket. */
    val VIBRATION = longArrayOf(0, 600, 300, 600, 300, 600)

    enum class Tone { ALARM, RINGTONE, NOTIFICATION }

    /** The default alarm tone if the phone has one, else the ringtone, else the notification sound. */
    fun tone(alarm: Boolean, ringtone: Boolean): Tone = when {
        alarm -> Tone.ALARM
        ringtone -> Tone.RINGTONE
        else -> Tone.NOTIFICATION
    }

    enum class Ring {
        /** Sound and vibration repeat until the notification is cancelled. */
        INSISTENT,
        /** The approval screen is showing it: stay in the shade, make no noise. */
        QUIET,
        /** Resolved: nothing to post. */
        NONE,
    }

    fun ring(pending: Boolean, onScreen: Boolean): Ring = when {
        !pending -> Ring.NONE
        onScreen -> Ring.QUIET
        else -> Ring.INSISTENT
    }

    /** A call-style prompt over the lock screen: a sudo request only, and only with the permission.
     *  A secret is never shown over the lock screen, so it only rings. */
    fun fullScreen(secret: Boolean, canUse: Boolean): Boolean = !secret && canUse

    /** The channel a post goes to. Quiet is a channel of its own: re-posting an insistent one with
     *  FLAG_ONLY_ALERT_ONCE may not end a sound that is already looping (the platform clears the
     *  loop only when the update has no valid sound), whereas a channel without a sound does. */
    fun channel(ring: Ring): String = if (ring == Ring.QUIET) CHANNEL_QUIET else CHANNEL

    /** Only an insistent post carries FLAG_INSISTENT. */
    fun insistent(ring: Ring): Boolean = ring == Ring.INSISTENT

    /**
     * Stop the ringing for a request the approval screen shows? Not on a locked phone just because
     * the screen came up (a full-screen launch in a pocket must not silence it): there only a
     * deliberate act does, Approve opening the prompt. Unlocked, looking at it is enough.
     */
    fun quietNow(shownIsPending: Boolean, locked: Boolean, promptOpenForIt: Boolean): Boolean =
        shownIsPending && (!locked || promptOpenForIt)

    /** What a launch of the approval screen grants. */
    data class Grant(
        /** The fingerprint prompt opens by itself (only a tap on the notification). */
        val tapped: Boolean,
        /** The request may show over the lock screen ([LockScreen.overKeyguard]). */
        val notified: Boolean,
    )

    /** A full-screen launch shows that one request and waits for a deliberate tap on Approve: it
     *  can be a pocket waking the phone, and a prompt nobody meant to open gets cancelled when the
     *  screen goes off, which would deny the request. */
    fun grant(fullScreen: Boolean): Grant = Grant(tapped = !fullScreen, notified = true)

    enum class PromptStart { NOW, UNLOCK_FIRST }

    /** Nothing is signed while the keyguard is up: a key use started over it fails in the Keystore
     *  ("operation pruned") and the request would be denied. Ask for the screen lock first. */
    fun promptStart(keyguardUp: Boolean): PromptStart = if (keyguardUp) PromptStart.UNLOCK_FIRST else PromptStart.NOW
}
