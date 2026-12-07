package com.ritwick.sudostamp

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertTrue
import org.junit.Test

/** How an approval request gets noticed: channel, tone, vibration, ringing, full screen. All pure. */
class ApprovalAlertTest {

    @Test
    fun `the approval channel is v2 and the old one is the one deleted`() {
        assertEquals("sudostamp-approval-v2", ApprovalAlert.CHANNEL)
        assertEquals("sudostamp-approval", ApprovalAlert.OLD_CHANNEL)
        assertNotEquals(ApprovalAlert.CHANNEL, ApprovalAlert.OLD_CHANNEL)
        assertEquals(ApprovalAlert.CHANNEL, AgentService.CHANNEL_APPROVAL)
    }

    @Test
    fun `the vibration is long and strong, starting with a pause`() {
        val v = ApprovalAlert.VIBRATION
        assertTrue(v.size >= 4)
        assertEquals("a pattern starts with the delay", 0L, v[0])
        assertTrue("at least 1.5 s of buzzing", v.filterIndexed { i, _ -> i % 2 == 1 }.sum() >= 1_500)
        assertTrue(v.all { it >= 0 })
    }

    @Test
    fun `the tone is the alarm, then the ringtone, then the notification sound`() {
        assertEquals(ApprovalAlert.Tone.ALARM, ApprovalAlert.tone(alarm = true, ringtone = true))
        assertEquals(ApprovalAlert.Tone.ALARM, ApprovalAlert.tone(alarm = true, ringtone = false))
        assertEquals(ApprovalAlert.Tone.RINGTONE, ApprovalAlert.tone(alarm = false, ringtone = true))
        assertEquals(ApprovalAlert.Tone.NOTIFICATION, ApprovalAlert.tone(alarm = false, ringtone = false))
    }

    @Test
    fun `a pending request not on screen rings until answered`() {
        assertEquals(ApprovalAlert.Ring.INSISTENT, ApprovalAlert.ring(pending = true, onScreen = false))
    }

    @Test
    fun `a request already on screen is quiet`() {
        assertEquals(ApprovalAlert.Ring.QUIET, ApprovalAlert.ring(pending = true, onScreen = true))
    }

    @Test
    fun `a resolved request is not posted again`() {
        assertEquals(ApprovalAlert.Ring.NONE, ApprovalAlert.ring(pending = false, onScreen = false))
        assertEquals(ApprovalAlert.Ring.NONE, ApprovalAlert.ring(pending = false, onScreen = true))
    }

    @Test
    fun `a sudo request goes full screen when the permission is there`() {
        assertTrue(ApprovalAlert.fullScreen(secret = false, canUse = true))
    }

    @Test
    fun `a secret request never goes full screen`() {
        assertFalse(ApprovalAlert.fullScreen(secret = true, canUse = true))
        assertFalse(ApprovalAlert.fullScreen(secret = true, canUse = false))
    }

    @Test
    fun `without the permission nothing goes full screen`() {
        assertFalse(ApprovalAlert.fullScreen(secret = false, canUse = false))
    }

    @Test
    fun `quiet has its own channel and is the only ring that uses it`() {
        assertEquals("sudostamp-approval-quiet", ApprovalAlert.CHANNEL_QUIET)
        assertEquals(ApprovalAlert.CHANNEL_QUIET, ApprovalAlert.channel(ApprovalAlert.Ring.QUIET))
        assertEquals(ApprovalAlert.CHANNEL, ApprovalAlert.channel(ApprovalAlert.Ring.INSISTENT))
        assertNotEquals(ApprovalAlert.CHANNEL, ApprovalAlert.CHANNEL_QUIET)
        assertNotEquals(ApprovalAlert.OLD_CHANNEL, ApprovalAlert.CHANNEL_QUIET)
    }

    @Test
    fun `only an insistent post is flagged insistent`() {
        assertTrue(ApprovalAlert.insistent(ApprovalAlert.Ring.INSISTENT))
        assertFalse(ApprovalAlert.insistent(ApprovalAlert.Ring.QUIET))
        assertFalse(ApprovalAlert.insistent(ApprovalAlert.Ring.NONE))
    }

    @Test
    fun `unlocked, seeing the request quiets it`() {
        assertTrue(ApprovalAlert.quietNow(shownIsPending = true, locked = false, promptOpenForIt = false))
    }

    @Test
    fun `locked, the screen coming up does not quiet it, Approve does`() {
        assertFalse(ApprovalAlert.quietNow(shownIsPending = true, locked = true, promptOpenForIt = false))
        assertTrue(ApprovalAlert.quietNow(shownIsPending = true, locked = true, promptOpenForIt = true))
    }

    @Test
    fun `a request that is not pending is never quieted`() {
        assertFalse(ApprovalAlert.quietNow(shownIsPending = false, locked = false, promptOpenForIt = true))
    }

    @Test
    fun `a full-screen launch never opens the prompt by itself, a tap does`() {
        assertEquals(ApprovalAlert.Grant(tapped = false, notified = true), ApprovalAlert.grant(fullScreen = true))
        assertEquals(ApprovalAlert.Grant(tapped = true, notified = true), ApprovalAlert.grant(fullScreen = false))
    }

    @Test
    fun `with the keyguard up the screen lock comes before the prompt`() {
        assertEquals(ApprovalAlert.PromptStart.UNLOCK_FIRST, ApprovalAlert.promptStart(keyguardUp = true))
    }

    @Test
    fun `with the keyguard down the prompt starts`() {
        assertEquals(ApprovalAlert.PromptStart.NOW, ApprovalAlert.promptStart(keyguardUp = false))
    }
}
