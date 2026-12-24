package com.ritwick.sudostamp

import android.Manifest
import android.app.Activity
import android.app.AlertDialog
import android.app.KeyguardManager
import android.app.NotificationManager
import android.content.ClipData
import android.content.ClipDescription
import android.content.ClipboardManager
import android.content.Context
import android.content.Intent
import android.content.pm.PackageManager
import android.hardware.biometrics.BiometricManager
import android.hardware.biometrics.BiometricPrompt
import android.net.Uri
import android.net.nsd.NsdManager
import android.net.nsd.NsdServiceInfo
import android.os.Build
import android.os.Bundle
import android.os.CancellationSignal
import android.os.Handler
import android.os.Looper
import android.os.PersistableBundle
import android.os.PowerManager
import android.os.SystemClock
import android.provider.Settings
import android.util.Log
import android.view.Gravity
import android.view.HapticFeedbackConstants
import android.view.View
import android.view.ViewGroup
import android.view.WindowInsets
import android.window.OnBackInvokedCallback
import android.window.OnBackInvokedDispatcher
import android.view.animation.DecelerateInterpolator
import android.widget.FrameLayout
import android.widget.LinearLayout
import android.widget.ScrollView
import android.widget.TextView
import android.widget.Toast
import com.ritwick.sudostamp.Ui.Kind
import com.ritwick.sudostamp.Ui.Type
import com.ritwick.sudostamp.HistoryScreen.build as historyBuild
import com.ritwick.sudostamp.Ui.button
import com.ritwick.sudostamp.Ui.card
import com.ritwick.sudostamp.Ui.checkRow
import com.ritwick.sudostamp.Ui.column
import com.ritwick.sudostamp.Ui.divider
import com.ritwick.sudostamp.Ui.dp
import com.ritwick.sudostamp.Ui.dpf
import com.ritwick.sudostamp.Ui.field
import com.ritwick.sudostamp.Ui.icon
import com.ritwick.sudostamp.Ui.matchWrap
import com.ritwick.sudostamp.Ui.pill
import com.ritwick.sudostamp.Ui.row
import com.ritwick.sudostamp.Ui.text
import com.ritwick.sudostamp.Ui.wrap

/**
 * Four screens: setup (or onboarding, before any computer is paired), pairing, the approval,
 * and a brief result.
 *
 * THE NOTIFICATION IS THE INTERFACE. Approval starts from the notification, so the setup screen
 * has one job -- get the public key onto the host, once -- and otherwise reports, honestly,
 * whether this phone can approve anything right now: listener bound, notifications allowed,
 * battery unrestricted, key still valid. Every one of those has failed silently at some point.
 *
 * Still uses the PLATFORM BiometricPrompt, not androidx.biometric, which keeps the dependency
 * list genuinely empty -- a real property for an app in an approval path.
 *
 * An approval is the one thing this screen does on its own, and it ends by CLOSING the app
 * (see renderResult): once the TEE has signed, the signature is already on its way to the host
 * and there is nothing left to look at. The service keeps listening; this screen has no reason
 * to stay up.
 */
class MainActivity : Activity() {

    companion object {
        private const val TAG = "SudoStamp"

        /** What the user runs on the computer: the single-file installer from the latest
         *  release (scripts/bundle-host.sh), no clone needed -- VERIFIED before it runs as root.
         *  The release's package files can be replaced after publishing; a replaced installer
         *  fails this signature check. The signer line is keys/allowed_signers, carried here in
         *  the signed APK (scripts/release-check.sh keeps the two identical). On Arch,
         *  `sudo sudostamp setup` from the AUR package does the same. */
        private const val RELEASES = "https://gitlab.com/ritwick7/sudostamp/-/releases/permalink/latest/downloads"
        private const val SIGNERS = "sudostamp-release namespaces=\"sudostamp-release\" ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAILytyVXX+Jze6AVLpKTLjHbktDqympGfBq9NPEAhwW4Y"
        private const val SETUP_COMMAND =
            "curl -fsSLO $RELEASES/sudostamp-setup.sh\n" +
                "curl -fsSLO $RELEASES/sudostamp-setup.sh.sig\n" +
                "echo '$SIGNERS' > sudostamp.signers\n" +
                "ssh-keygen -Y verify -f sudostamp.signers -I sudostamp-release -n sudostamp-release " +
                "-s sudostamp-setup.sh.sig < sudostamp-setup.sh && sudo bash sudostamp-setup.sh"
        private const val REQ_NOTIFICATIONS = 7

        /** How long the "Approved" result stays up before the app closes itself. Instant
         *  closing reads as a crash, so the success must be visible first. */
        private const val APPROVAL_FLASH_MS = 750L

        /** A denial or expiry stays a little longer, then returns to setup (no close: the
         *  user may want to look at what just happened). */
        private const val REFUSAL_FLASH_MS = 1_400L
    }

    private enum class Screen { SETUP, APPROVAL, RESULT, PAIRING, QR_CONFIRM, HISTORY, LOCKED }

    /** A computer's pairing code, scanned and opened here, waiting for the person to confirm, and
     *  when it came (elapsedRealtime). It lives as long as the code does: two minutes. */
    private var pendingLink: QrLink.Link? = null
    private var linkAt = 0L

    /** The scanned code still waiting for its tap, if it is still fresh; a stale one is dropped. */
    private fun liveLink(): QrLink.Link? {
        if (pendingLink != null && SystemClock.elapsedRealtime() - linkAt >= Pairing.CODE_TTL_MS) pendingLink = null
        return pendingLink
    }

    /** Whether the last pairing started from a scanned code: what "try again" means differs. */
    private var lastQr = false

    /** The request the approval screen is showing, so it is drawn once, not on every sync. */
    private var shownRequest = -1L

    /** The request whose notification was told to stop ringing, so it is told once. */
    private var quietedRequest = -1L

    /** The pairing state last drawn, so the screen redraws only when it changes. */
    private var shownPairing: PairingSession.View? = null

    /** While pairing: this phone advertised on the LAN as _sudostamp._tcp, so the computer
     *  can find it without being told the address. Only while the pairing screen is armed. */
    private var nsdListener: NsdManager.RegistrationListener? = null

    /** Back on the pairing screen cancels pairing instead of leaving the app. The platform
     *  callback (API 33+), not AndroidX: below that, Back finishes the activity, and
     *  onDestroy disarms. */
    private var backCallback: OnBackInvokedCallback? = null

    /** Back from a screen that has somewhere to go: pairing is cancelled, history closes, a
     *  scanned code is let go. */
    private fun onBackFromSubScreen() {
        when (screen) {
            Screen.HISTORY -> render()
            Screen.QR_CONFIRM -> { pendingLink = null; render() }
            else -> cancelPairing()
        }
    }

    // Lint wants OnBackPressedDispatcher, which is AndroidX. With enableOnBackInvokedCallback the
    // platform never calls this on API 33+ (interceptBack's callback does that job); on 30-32,
    // which have no OnBackInvokedCallback, this IS the back path.
    @android.annotation.SuppressLint("GestureBackNavigation")
    @Suppress("OVERRIDE_DEPRECATION", "DEPRECATION")
    override fun onBackPressed() {
        // Below API 33 there is no OnBackInvokedCallback: the platform calls this instead.
        if (screen == Screen.HISTORY || screen == Screen.PAIRING || screen == Screen.QR_CONFIRM) onBackFromSubScreen()
        else super.onBackPressed()
    }

    private fun interceptBack(on: Boolean) {
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.TIRAMISU) return
        val cb = backCallback
        if (on && cb == null) {
            backCallback = OnBackInvokedCallback { onBackFromSubScreen() }.also {
                onBackInvokedDispatcher.registerOnBackInvokedCallback(OnBackInvokedDispatcher.PRIORITY_DEFAULT, it)
            }
        } else if (!on && cb != null) {
            onBackInvokedDispatcher.unregisterOnBackInvokedCallback(cb)
            backCallback = null
        }
    }

    /** What the setup screen depends on. Re-rendered only when this changes, so the
     *  animated mark does not restart on every unrelated event. */
    private data class SetupState(
        val hosts: List<Host>,
        val invalidated: Set<String>,
        val canNotify: Boolean,
        val batteryOptimized: Boolean,
        val listening: Boolean,
        val address: String,
        val dnd: Dnd,
        /** Android 14+ lets the user take the full-screen prompt away; false only then. */
        val fullScreen: Boolean,
        /** The user turned the approval channel's sound off or lowered its importance. */
        val channelQuiet: Boolean,
        val biometric: Int,
        /** Away mode: when it ends ([Away.NEVER] until resumed), or [Away.OFF] when not away. */
        val away: Long,
    )

    private var screen = Screen.SETUP

    /** The history last drawn, so the list redraws only when an entry arrives. */
    private var shownHistory: List<HistoryEntry>? = null

    /** The setup state last drawn. A toggle in system Settings while we were away (the
     *  notification grant, the battery exemption) or the listener coming up is picked up
     *  on the next sync instead of leaving a stale screen. */
    private var shownSetup: SetupState? = null

    /** The request the open biometric prompt is for, and the handle that takes it down.
     *  Both null when no prompt is open. */
    private var promptFor: Approval? = null
    private var promptCancel: CancellationSignal? = null

    /** Registered with the service while started; identity-checked on unregister. */
    private val onServiceChange: () -> Unit = { runOnUiThread { sync() } }

    /** Main-looper handler for the deferred close after an approval. A field (rather than
     *  View.postDelayed) so an incoming request can CANCEL the close before it fires. */
    private val ui = Handler(Looper.getMainLooper())

    /** Drives the approval screen's "N s left" once a second. Separate from [ui] so
     *  cancelling a pending close never stops the countdown, and vice versa. */
    private val tick = Handler(Looper.getMainLooper())

    /** True while the activity is resumed; a biometric prompt may only be raised from a
     *  resumed activity. Raising one while paused (split-screen, launch transition) fails
     *  instantly and would deny a request that should have waited for the user. */
    private var resumed = false

    /** Whether the notification permission has been asked for in this process; after
     *  that, a second refusal means the system will not ask again. */
    private var askedNotifications = false

    /** The request whose notification the user tapped ([AgentService.EXTRA_REQUEST]). Only
     *  that request gets the fingerprint prompt raised automatically; any other request --
     *  one that arrives while the app is already open, or right behind an approval -- waits
     *  for a tap on Approve. Raising the prompt for whatever is pending let a request timed
     *  to land just after a real one read as "sudo asked twice". */
    private var tappedRequest = -1L

    /** Computers whose key a fingerprint change destroyed. Checked on resume, not on every
     *  sync: each check opens a Keystore operation (see [Keys.state]). */
    private var invalidated: Set<String> = emptySet()

    /** The request this activity was opened for from its notification, kept until it resolves
     *  (unlike [tappedRequest], which is spent when its prompt opens). It is the only thing
     *  that lets the approval screen show over a lock screen: see [LockScreen]. */
    private var notifiedRequest = -1L

    private fun takeRequest(i: Intent?) {
        // A link (a scanned code, or anything a web page sends) never names a request: only our
        // own notification does. The activity is BROWSABLE now; its extras are not to be trusted.
        if (i?.action == Intent.ACTION_VIEW) return
        val id = i?.getLongExtra(AgentService.EXTRA_REQUEST, -1L) ?: -1L
        if (id >= 0) {
            // A full-screen launch grants the lock-screen rule but not the automatic prompt.
            val grant = ApprovalAlert.grant(i!!.getBooleanExtra(AgentService.EXTRA_FULL_SCREEN, false))
            if (grant.tapped) tappedRequest = id
            if (grant.notified) notifiedRequest = id
        }
    }

    /**
     * A computer's pairing code, opened as a link (the camera hands it over; see [QrLink]).
     * Returns true when there is one to confirm. A link that is not a valid code says so and is
     * otherwise ignored. Taken once: the intent is replaced, so recreating the activity does not
     * ask again.
     */
    private fun takeLink(i: Intent?): Boolean {
        if (i?.action != Intent.ACTION_VIEW) return false
        val u = i.data
        setIntent(Intent(this, MainActivity::class.java))
        val link = u?.let { QrLink.parse(it.scheme, it.host, it.path, it.fragment, runCatching { it.getQueryParameter("k") }.getOrNull()) }
        if (link == null) {
            toast(getString(R.string.pair_qr_bad_link))
            return false
        }
        pendingLink = link
        linkAt = SystemClock.elapsedRealtime()
        // A pairing that was open is over: the person is now pairing by this code. Left armed,
        // it would sit there with no screen, discoverable, until it timed out.
        if (AgentService.pairing.armed()) {
            AgentService.pairing.disarm()
            AgentService.discardAbandoned(this)
            stopAdvertising()
        }
        return true
    }

    override fun onNewIntent(intent: Intent) {
        super.onNewIntent(intent)
        if (takeLink(intent)) {
            // A request being approved comes first; the code waits until it is done (render()
            // shows it then). A result flash about to close the app must not take the code along.
            if (AgentService.currentRequest()?.isResolved != false) {
                ui.removeCallbacksAndMessages(null)
                renderQrConfirm()
            }
            return
        }
        takeRequest(intent)
        // The request this tap is for, drawn NOW: an instance that was stopped behind the lock
        // screen still holds whatever it showed last (setup, say), and must never be what the
        // lock screen reveals when this launch is allowed over it.
        AgentService.currentRequest()?.takeIf { !it.isResolved && it.id == notifiedRequest }?.let { renderApproval(it) }
        // A tap on a second request's notification while the app is already up: without a
        // sync, nothing would notice the new tapped id until some other event arrived.
        if (resumed) sync()
    }

    private fun deviceLocked(): Boolean = getSystemService(KeyguardManager::class.java).isDeviceLocked

    /** The lock screen is up. Differs from [deviceLocked]: a trust agent (Smart Lock) or the lock
     *  grace period leave the device "unlocked" while the keyguard still shows, which is exactly a
     *  phone waking in a pocket. What may be DRAWN follows [deviceLocked]; whether the person has
     *  really looked at the phone (to stop the ringing) follows this. */
    private fun keyguardUp(): Boolean = getSystemService(KeyguardManager::class.java).isKeyguardLocked

    /** True while this activity is allowed to be drawn over the lock screen (see [show]). */
    private var overKeyguard = false

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        takeRequest(intent)
        // FIRST, before anything can fail: the manifest lets the system start this activity over
        // the lock screen, so withdraw that unless this launch is a notification tap for a
        // request that is still waiting. (show() decides again for every screen it draws.)
        val pending = AgentService.currentRequest()?.takeIf { !it.isResolved && it.id == notifiedRequest }
        // Never for a secret request: a secret is not typed on a locked phone (show() agrees).
        val overLock = pending?.takeIf { it.secret == null }
        setOverKeyguard(LockScreen.overKeyguard(true, overLock?.id ?: -1L, notifiedRequest, overLock != null))
        AgentService.ensureChannels(this)
        // Start the listener as soon as the app opens. A phone-side agent that is not
        // listening is indistinguishable from a broken setup, so never make this a tap.
        Hosts.reconcile(this)
        if (Hosts.all(this).isNotEmpty()) {
            runCatching { startForegroundService(Intent(this, AgentService::class.java)) }
        }

        // POST_NOTIFICATIONS is a RUNTIME permission from Android 13. Declaring it in the
        // manifest is not enough -- without the grant the system silently suppresses every
        // notification from this app, which means the approval prompt never appears and the
        // biometric can never be reached.
        if (!canNotify()) requestNotifications()

        // No other app may draw over the approval screen: an overlay could cover the
        // requesting computer, or dress up an unexpected request as an expected one. The
        // biometric prompt itself is system UI; this protects what surrounds it. On Android 11,
        // which has no such switch, touches through an overlay are dropped instead (frame()).
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) window.setHideOverlayWindows(true)
        // Opened from a request's notification: draw THAT request now, not setup first. Setup
        // would clear the over-the-lock-screen permission an instant before the approval needed
        // it. (The fingerprint prompt itself still waits for onResume, via sync().)
        when {
            pending != null -> renderApproval(pending)
            savedInstanceState == null && takeLink(intent) -> renderQrConfirm()
            else -> render()
        }
    }

    override fun onStart() {
        super.onStart()
        // The Activity may already be in the foreground when a request lands, in which case
        // onResume has ALREADY run and will not run again -- so waiting for onResume meant a
        // visible app could sit there doing nothing while the request ticked down to a
        // denial. A same-process callback closes that gap without polling or IPC.
        AgentService.onChange = onServiceChange
    }

    override fun onStop() {
        if (AgentService.onChange === onServiceChange) AgentService.onChange = null
        // Leaving the screen (Home, Back, screen off) ends any permission to sit over the lock
        // screen. A showWhenLocked activity that stays on top is shown again over the keyguard
        // the next time the screen wakes, so also end the task: nothing of ours may be waiting
        // there, least of all setup.
        if (overKeyguard && !isChangingConfigurations) {
            setOverKeyguard(false)
            if (deviceLocked()) finishAndRemoveTask()
        }
        cancelTailnetPrompt()
        // Leaving the pairing screen ends the pairing: an armed pairing nobody is watching is an
        // open door (and the screen stays on while it is up, so this is a real departure).
        if (screen == Screen.PAIRING && !isChangingConfigurations) {
            AgentService.pairing.disarm()
            AgentService.discardAbandoned(this)
            stopAdvertising()
            screen = Screen.SETUP
        }
        super.onStop()
    }

    override fun onResume() {
        super.onResume()
        resumed = true
        AwayControl.tick(this)   // a timer that ran out while the app was closed
        invalidated = Hosts.all(this).filter { Keys.state(Keys.aliasFor(it.id)) == Keys.State.INVALIDATED }
            .map { it.id }.toSet()
        // Covers the notification-tap path (the request is already parked in the service)
        // and any setup state that changed while we were away.
        sync()
    }

    /**
     * Also re-check when the window regains focus. Settings reached from the checklist do
     * not always pause this activity (One UI can show them as a pop-up or over a split
     * screen), so onResume alone missed the user's change: the phone kept showing
     * "Silenced by Do Not Disturb" after SudoStamp had been allowed through.
     */
    override fun onWindowFocusChanged(hasFocus: Boolean) {
        super.onWindowFocusChanged(hasFocus)
        if (hasFocus) sync()
    }

    override fun onPause() {
        resumed = false
        // The screen went off or the PIN screen was left without a callback: Approve must work again.
        unlockingFor = -1L
        // A secret half typed does not wait in a window the person left.
        clearSecretField()
        super.onPause()
    }

    /** Nothing scheduled may outlive the activity (the flash-close included). */
    override fun onDestroy() {
        // Leaving the app ends a pairing: an armed pairing nobody is watching is an open door.
        if (isFinishing) {
            AgentService.pairing.disarm()
            AgentService.discardAbandoned(this)
        }
        interceptBack(false)
        stopAdvertising()
        ui.removeCallbacksAndMessages(null)
        tick.removeCallbacksAndMessages(null)
        super.onDestroy()
    }

    /** True when the OS will let us actually surface an approval prompt. */
    private fun canNotify(): Boolean =
        Build.VERSION.SDK_INT < Build.VERSION_CODES.TIRAMISU ||
            checkSelfPermission(Manifest.permission.POST_NOTIFICATIONS) ==
            PackageManager.PERMISSION_GRANTED

    /** True when the app is still subject to Doze battery optimization. The listener must
     *  stay instant even when the phone is idle, so optimized is a warning, never a silent
     *  state. */
    private fun batteryOptimized(): Boolean =
        !(getSystemService(Context.POWER_SERVICE) as PowerManager)
            .isIgnoringBatteryOptimizations(packageName)

    private fun address() = Net.hostPort(Net.stable(), AgentService.PORT)

    private fun setupState() = SetupState(
        hosts = Hosts.all(this),
        invalidated = invalidated,
        canNotify = canNotify(),
        batteryOptimized = batteryOptimized(),
        listening = AgentService.listening,
        address = address(),
        dnd = dnd(),
        fullScreen = AgentService.canFullScreen(this),
        channelQuiet = approvalChannelQuiet(),
        biometric = biometricStatus(),
        away = AwayControl.view(this).let { if (it.away) it.until else Away.OFF },
    )

    /** BiometricManager's verdict for a strong biometric: enrolled, none enrolled, or no
     *  capable hardware. Re-read on resume, so returning from enrollment updates the screen. */
    private fun biometricStatus(): Int =
        getSystemService(BiometricManager::class.java)
            .canAuthenticate(BiometricManager.Authenticators.BIOMETRIC_STRONG)

    /** Opens the system's fingerprint enrollment (which also sets up a screen lock first if
     *  there is none). Falls back to Security settings on builds without the shortcut. */
    private fun enrollFingerprint() {
        runCatching {
            startActivity(Intent(Settings.ACTION_BIOMETRIC_ENROLL).putExtra(
                Settings.EXTRA_BIOMETRIC_AUTHENTICATORS_ALLOWED,
                BiometricManager.Authenticators.BIOMETRIC_STRONG
            ))
        }.onFailure { runCatching { startActivity(Intent(Settings.ACTION_SECURITY_SETTINGS)) } }
    }

    /** How Do Not Disturb treats an approval right now. */
    private enum class Dnd {
        /** Off, or on and the approval breaks through. */
        CLEAR,
        /** Priority mode, and the approval channel is not allowed to override it. */
        CHANNEL_BLOCKED,
        /** On in a way no app channel can break through: total silence or alarms only. */
        MODE_BLOCKS_APPS,
    }

    /**
     * Whether Do Not Disturb is silencing approvals. The request still arrives, but silently
     * in the shade with no pop-up: found on the phone, where a sudo was approved only because
     * someone thought to open the shade.
     *
     * The channel's own override is not enough to say "clear": on the emulator the system
     * still intercepted the approval with it on, because that DND was total silence, where
     * nothing breaks through. Only the user can change either, so the screen says which.
     */
    private fun dnd(): Dnd {
        val nm = getSystemService(NotificationManager::class.java)
        return when (nm.currentInterruptionFilter) {
            NotificationManager.INTERRUPTION_FILTER_ALL,
            NotificationManager.INTERRUPTION_FILTER_UNKNOWN -> Dnd.CLEAR
            // Whether a priority mode admits app channels at all is not public API, so a
            // mode configured to block every app still reads CLEAR here. The channel
            // override is the part an app can see.
            NotificationManager.INTERRUPTION_FILTER_PRIORITY ->
                if (nm.getNotificationChannel(AgentService.CHANNEL_APPROVAL)?.canBypassDnd() == true) Dnd.CLEAR
                else Dnd.CHANNEL_BLOCKED
            else -> Dnd.MODE_BLOCKS_APPS   // NONE (total silence) or ALARMS
        }
    }

    /** True when the user has lowered the approval channel below HIGH or taken its sound away
     *  in system Settings: the ringing is frozen into the channel, so only they can restore it. */
    private fun approvalChannelQuiet(): Boolean {
        val c = getSystemService(NotificationManager::class.java)
            .getNotificationChannel(AgentService.CHANNEL_APPROVAL) ?: return false
        return c.importance < NotificationManager.IMPORTANCE_HIGH || c.sound == null
    }

    /** Opens the approval channel's settings, where its sound and importance are. */
    private fun openApprovalChannelSettings() {
        runCatching {
            startActivity(Intent(Settings.ACTION_CHANNEL_NOTIFICATION_SETTINGS)
                .putExtra(Settings.EXTRA_APP_PACKAGE, packageName)
                .putExtra(Settings.EXTRA_CHANNEL_ID, AgentService.CHANNEL_APPROVAL))
        }.onFailure { runCatching { startActivity(Intent(Settings.ACTION_APP_NOTIFICATION_SETTINGS)
            .putExtra(Settings.EXTRA_APP_PACKAGE, packageName)) } }
    }

    /** Where the user lets the approval take over a locked screen (Android 14+); the app's
     *  notification settings on a build without that page. */
    private fun openFullScreenSettings() {
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.UPSIDE_DOWN_CAKE) return
        runCatching {
            startActivity(Intent(Settings.ACTION_MANAGE_APP_USE_FULL_SCREEN_INTENT)
                .setData(Uri.parse("package:$packageName")))
        }.onFailure { runCatching { startActivity(Intent(Settings.ACTION_APP_NOTIFICATION_SETTINGS)
            .putExtra(Settings.EXTRA_APP_PACKAGE, packageName)) } }
    }

    /** Opens Do Not Disturb's own settings, for a mode that lets no app through. */
    private fun openDndSettings() {
        runCatching { startActivity(Intent(Settings.ACTION_ZEN_MODE_PRIORITY_SETTINGS)) }
            .onFailure { runCatching { startActivity(Intent(Settings.ACTION_SETTINGS)) } }
    }

    /**
     * Brings the screen and the biometric prompt in line with the service. The one place
     * that decides what is shown, called on every service event and on resume.
     *
     *   - A prompt whose request is gone (timed out, denied from the notification, reset)
     *     is taken down. Left up, it collected a fingerprint for a request the agent had
     *     already refused -- and, holding the "prompting" slot, blocked the NEXT request
     *     from ever being prompted.
     *   - A live request is prompted, but only from a resumed activity: in the launch
     *     window between onStart and onResume, or while paused in split-screen, the
     *     prompt fails instantly and would deny a request that should have waited.
     *   - A live request beats a pending close: without that, a request landing inside
     *     the previous approval's flash window would be closed on and never prompt.
     */
    private fun sync() {
        AgentService.discardAbandoned(this)
        val p = AgentService.currentRequest()?.takeIf { !it.isResolved }
        // A request takes the screen, and an ended pairing has nothing left to turn on.
        if (tailnetPrompt != null && (p != null || AgentService.pairing.tailnetTicket() == null)) cancelTailnetPrompt()
        if (promptFor != null && promptFor !== p) {
            Log.i(TAG, "request resolved elsewhere: taking the prompt down")
            closePrompt()?.cancel()
        }
        when {
            p != null && promptFor == null && resumed && p.id == tappedRequest -> {
                // The user tapped THIS request's notification: straight to the fingerprint.
                ui.removeCallbacksAndMessages(null)
                tappedRequest = -1L
                renderApproval(p)
                // A secret is typed first: its prompt opens from Send.
                if (p.secret == null) requestPrompt(p)
            }
            p != null && promptFor == null && !(screen == Screen.APPROVAL && shownRequest == p.id) -> {
                // Any other request is shown, and waits for a tap on Approve.
                ui.removeCallbacksAndMessages(null)
                renderApproval(p)
            }
            // The request ended (timed out, denied elsewhere) while the approval was over the
            // lock screen: there is nothing else to show there, so leave rather than draw setup.
            p == null && screen == Screen.APPROVAL && overKeyguard -> finishAndRemoveTask()
            p == null && screen == Screen.APPROVAL ->
                if (AgentService.pairing.armed()) renderPairing() else render()
            // Unlocked since the blank screen was drawn: draw the real one.
            screen == Screen.LOCKED && !deviceLocked() -> render()
            screen == Screen.SETUP && shownSetup != setupState() -> render()
            screen == Screen.PAIRING && shownPairing != AgentService.pairing.view() -> renderPairing()
        }
        // The approval screen is showing this request, and the phone is unlocked or the person
        // pressed Approve: the notification stops ringing (it stays in the shade).
        quietIfDeliberate()
        // A new history entry arrives while the list is open: redraw it (cheap: at most 100).
        if (screen == Screen.HISTORY && shownHistory != HistoryStore.get(this).entries()) renderHistory()
    }

    /**
     * Tells the service to stop the ringing, once per request, when [ApprovalAlert.quietNow] says
     * so. Locked, the screen merely being up does not count (a full-screen launch in a pocket);
     * the prompt opening does, so [prompt] calls this too.
     */
    private fun quietIfDeliberate() {
        val p = AgentService.currentRequest()?.takeIf { !it.isResolved } ?: return
        if (!resumed || screen != Screen.APPROVAL || shownRequest != p.id || quietedRequest == p.id) return
        if (!ApprovalAlert.quietNow(true, keyguardUp(), promptFor === p)) return
        quietedRequest = p.id
        AgentService.quiet(this, p.id)
    }

    override fun onRequestPermissionsResult(
        requestCode: Int,
        permissions: Array<out String>,
        grantResults: IntArray
    ) {
        super.onRequestPermissionsResult(requestCode, permissions, grantResults)
        if (requestCode == REQ_NOTIFICATIONS) {
            // Re-render either way: a denied permission means approvals cannot be surfaced,
            // and that must be visible on screen rather than failing silently later.
            sync()
        }
    }

    // ------------------------------------------------------------------- frame

    /**
     * Every screen sits in the same frame: a scroll view (a foldable's cover screen, or
     * landscape, is short), padded by the system bars and any display cutout because the app
     * draws edge to edge, holding a column capped at a readable width.
     */
    private fun frame(centered: Boolean, build: LinearLayout.() -> Unit): View {
        val content = Ui.Column(this).apply {
            gravity = if (centered) Gravity.CENTER else Gravity.CENTER_HORIZONTAL
            build()
        }
        val scroll = ScrollView(this).apply {
            // A touch that passed through another app's window is dropped (tapjacking).
            filterTouchesWhenObscured = true
            isFillViewport = true
            clipToPadding = false
            isVerticalScrollBarEnabled = false
            setBackgroundColor(Ui.BG)
            addView(content, FrameLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.MATCH_PARENT,
                Gravity.CENTER_HORIZONTAL
            ))
        }
        // The listener below only runs where the app draws edge to edge (Android 15+); on older
        // versions the system pads for the bars itself and never calls it, which left the
        // content flush against the screen edges. These are the margins without any bars.
        scroll.setPadding(dp(24), dp(20), dp(24), dp(24))
        scroll.setOnApplyWindowInsetsListener { v, insets ->
            val bars = insets.getInsets(WindowInsets.Type.systemBars() or WindowInsets.Type.displayCutout())
            v.setPadding(bars.left + dp(24), bars.top + dp(20), bars.right + dp(24), bars.bottom + dp(24))
            insets
        }
        return scroll
    }

    private fun setOverKeyguard(on: Boolean) {
        overKeyguard = on
        setShowWhenLocked(on)
        setTurnScreenOn(on)
    }

    /**
     * Every screen goes through here, so this is the one place that decides what may be drawn on
     * a locked phone. [request] is set only by the approval screen.
     *
     * WHY the lock screen is no part of the gate: the Keystore key needs a fresh strong
     * biometric for each signature (setUserAuthenticationParameters(0, STRONG), enforced by
     * the TEE), so showing the fingerprint prompt over the keyguard lets a finger approve, and
     * nobody else, exactly as when unlocked. What it must not do is show anything else, so
     * the flag is on only while a request opened from its own notification is waiting, and
     * is cleared here before any other screen (setup, computers, history, the result) is
     * drawn; a locked phone that is not allowed over the keyguard gets a blank screen even if
     * the flag were somehow still set.
     */
    private fun show(view: View, request: Approval? = null, secure: Boolean = false) {
        // FLAG_SECURE on the secret screen only: no screenshot, no recording, no recents thumbnail.
        // Any other screen drops the field (its contents wiped) before it is drawn.
        if (secure) window.addFlags(android.view.WindowManager.LayoutParams.FLAG_SECURE)
        else {
            dropSecretField()
            window.clearFlags(android.view.WindowManager.LayoutParams.FLAG_SECURE)
        }
        val over = LockScreen.overKeyguard(
            request != null, request?.id ?: -1L, notifiedRequest, request?.isResolved == false
        )
        // Order matters at the keyguard: withdraw the permission BEFORE the new content is
        // attached (no frame of it may reach the lock screen), but grant it only AFTER (a
        // stale screen must never be what an allowed launch reveals).
        if (!over) setOverKeyguard(false)
        if (!LockScreen.mayDraw(deviceLocked(), over)) {
            // Redrawn for real by sync() once the phone is unlocked.
            shownSetup = null
            shownPairing = null
            shownRequest = -1L
            screen = Screen.LOCKED
            // Blank, but not silent: TalkBack says why there is nothing here.
            setContentView(android.view.View(this).apply {
                setBackgroundColor(Ui.BG)
                contentDescription = getString(R.string.locked_blank)
            })
            return
        }
        setContentView(view)
        view.requestApplyInsets()
        if (over) setOverKeyguard(true)
    }

    /** The mark, sized for the screen it is on. */
    private fun mark(sizeDp: Int, top: Int = 0, bottom: Int = 0, describe: String? = null) =
        FingerprintView(this, Ui.ACCENT).apply {
            layoutParams = LinearLayout.LayoutParams(dp(sizeDp), dp(sizeDp)).apply {
                gravity = Gravity.CENTER_HORIZONTAL
                topMargin = top
                bottomMargin = bottom
            }
            // Decorative on setup and pairing; on the approval screen it carries the countdown.
            if (describe != null) contentDescription = describe
            else importantForAccessibility = View.IMPORTANT_FOR_ACCESSIBILITY_NO
        }

    /** App name and tagline, the small header on setup screens. The system no longer
     *  draws a title bar, so this is the one place the name appears. */
    private fun LinearLayout.header() {
        addView(row().apply {
            addView(icon(R.drawable.ic_lock, Ui.ACCENT, 20))
            addView(text(getString(R.string.app_name), Type.TITLE).apply {
                setPadding(dp(10), 0, 0, 0)
            })
        }, matchWrap())
        addView(text(getString(R.string.tagline), Type.CAPTION, Ui.MUTED), matchWrap(top = dp(2)))
    }

    private fun LinearLayout.entrance() {
        if (!Ui.animationsOn()) return   // already in place: no fade for someone who removed motion
        alpha = 0f
        translationY = dpf(12f)
        animate().alpha(1f).translationY(0f).setDuration(260)
            .setInterpolator(DecelerateInterpolator()).start()
    }

    // ------------------------------------------------------------------- setup

    private fun render() {
        // A scanned code waiting for its tap is what the person came for: shown first, once the
        // phone is unlocked (show() keeps it off the lock screen in any case).
        if (!deviceLocked() && liveLink() != null) return renderQrConfirm()
        interceptBack(false)
        window.clearFlags(android.view.WindowManager.LayoutParams.FLAG_KEEP_SCREEN_ON)
        val state = setupState()
        Log.i(TAG, "setup: $state")
        screen = Screen.SETUP
        shownSetup = state
        tick.removeCallbacksAndMessages(null)
        show(if (state.hosts.isEmpty()) onboarding(state.biometric) else setup(state))
    }

    /** Before there is a key: what this is, the three steps, one button. */
    private fun onboarding(biometric: Int) = frame(centered = false) {
        header()
        addView(mark(176, top = dp(28), bottom = dp(8)))
        addView(text(getString(R.string.onboard_title), Type.DISPLAY, center = true), matchWrap(bottom = dp(24)))
        addView(card().apply {
            step(1, R.string.onboard_step1_title, R.string.onboard_step1_body)
            addView(divider())
            step(2, R.string.onboard_step2_title, R.string.onboard_step2_body)
            addView(divider())
            step(3, R.string.onboard_step3_title, R.string.onboard_step3_body)
        }, matchWrap())
        // The key can only be created once a strong biometric is enrolled. Say so up front
        // and offer the fix, instead of letting "Create key" fail with an exception message.
        when (biometric) {
            BiometricManager.BIOMETRIC_SUCCESS -> {
                addView(button(getString(R.string.onboard_create), Kind.PRIMARY, R.drawable.ic_key) { startPairing() },
                    matchWrap(top = dp(24)))
                addView(text(getString(R.string.onboard_footnote), Type.CAPTION, Ui.FAINT, center = true),
                    matchWrap(top = dp(12)))
            }
            BiometricManager.BIOMETRIC_ERROR_NONE_ENROLLED -> {
                addView(button(getString(R.string.onboard_enroll), Kind.PRIMARY, R.drawable.ic_lock) { enrollFingerprint() },
                    matchWrap(top = dp(24)))
                addView(text(getString(R.string.onboard_enroll_hint), Type.CAPTION, Ui.MUTED, center = true),
                    matchWrap(top = dp(12)))
            }
            else -> addView(text(getString(R.string.onboard_unsupported), Type.BODY, Ui.WARN, center = true),
                matchWrap(top = dp(24)))
        }
        entrance()
    }

    private fun LinearLayout.step(n: Int, title: Int, body: Int) {
        addView(row().apply {
            gravity = Gravity.TOP
            addView(text(n.toString(), Type.LABEL, Ui.ACCENT).apply {
                gravity = Gravity.CENTER
                background = Ui.rounded(Ui.ACCENT_DIM, dpf(14f))
                layoutParams = LinearLayout.LayoutParams(dp(28), dp(28))
            })
            addView(column(Gravity.START).apply {
                setPadding(dp(14), dp(2), 0, 0)
                addView(text(getString(title), Type.LABEL))
                addView(text(getString(body), Type.CAPTION, Ui.MUTED), matchWrap(top = dp(2)))
            }, LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f))
        }, matchWrap())
    }

    /** Status, colour, tint, icon: the one status pill on the setup screen. */
    private data class Status(val label: String, val color: Int, val dim: Int, val icon: Int)

    private fun setup(s: SetupState) = frame(centered = false) {
        header()
        addView(mark(156, top = dp(20)))

        // One status, the worst one. "Ready" only when the listener is bound AND a request
        // can actually surface.
        val away = s.away != Away.OFF
        val st = when {
            away -> Status(getString(R.string.status_away), Ui.WARN, Ui.WARN_DIM, R.drawable.ic_pause)
            !s.canNotify -> Status(getString(R.string.status_notifications_off), Ui.WARN, Ui.WARN_DIM, R.drawable.ic_warning)
            !s.listening -> Status(getString(R.string.status_starting), Ui.WARN, Ui.WARN_DIM, R.drawable.ic_schedule)
            s.dnd != Dnd.CLEAR -> Status(getString(R.string.status_silenced), Ui.WARN, Ui.WARN_DIM, R.drawable.ic_do_not_disturb_on)
            else -> Status(getString(R.string.status_ready), Ui.ACCENT, Ui.ACCENT_DIM, R.drawable.ic_check_circle)
        }
        addView(pill(st.label, st.color, st.dim, st.icon), wrap(top = dp(4), bottom = dp(24)))

        // What this phone needs in order to approve. Each of these failed silently once.
        addView(text(getString(R.string.section_phone), Type.OVERLINE, Ui.FAINT), matchWrap(bottom = dp(8)))
        addView(card().apply {
            addView(checkRow(
                R.drawable.ic_computer, s.listening && !away, getString(R.string.check_listener),
                when {
                    away -> getString(R.string.check_listener_away)
                    s.listening -> getString(R.string.check_listener_ok, AgentService.PORT)
                    else -> getString(R.string.check_listener_starting, AgentService.PORT)
                }
            ))
            addView(divider())
            // Away mode: the one switch that makes sudo ask for the password on purpose.
            addView(checkRow(
                R.drawable.ic_pause, !away, getString(R.string.away_title),
                when {
                    !away -> getString(R.string.away_detail_off)
                    s.away == Away.NEVER -> getString(R.string.away_detail_never)
                    else -> getString(R.string.away_detail_until,
                        android.text.format.DateFormat.getTimeFormat(this@MainActivity).format(s.away))
                },
                if (away) getString(R.string.resume) to { AwayControl.resume(this@MainActivity) }
                else getString(R.string.action_go_away) to ::chooseAway,
                actionDescription = getString(if (away) R.string.a11y_resume else R.string.a11y_go_away)
            ))
            addView(divider())
            addView(checkRow(
                R.drawable.ic_notifications, s.canNotify, getString(R.string.check_notifications),
                getString(if (s.canNotify) R.string.check_notifications_ok else R.string.check_notifications_off),
                if (s.canNotify) null else getString(R.string.action_allow) to ::requestNotifications
            ))
            if (s.dnd != Dnd.CLEAR) {
                val channel = s.dnd == Dnd.CHANNEL_BLOCKED
                addView(divider())
                addView(checkRow(
                    R.drawable.ic_do_not_disturb_on, false, getString(R.string.check_dnd),
                    getString(if (channel) R.string.check_dnd_silenced else R.string.check_dnd_mode),
                    // Do Not Disturb's own page, not the channel's: Samsung's One UI has no
                    // per-channel override switch, only an "apps allowed" list there, and
                    // stock Android has the same list. One destination that works on both.
                    (if (channel) getString(R.string.action_allow) else getString(R.string.action_settings)) to
                        ::openDndSettings
                ))
            }
            if (s.channelQuiet) {
                addView(divider())
                addView(checkRow(
                    R.drawable.ic_notifications, false, getString(R.string.check_channel),
                    getString(R.string.check_channel_quiet),
                    getString(R.string.action_settings) to ::openApprovalChannelSettings
                ))
            }
            if (!s.fullScreen) {
                addView(divider())
                addView(checkRow(
                    R.drawable.ic_notifications, false, getString(R.string.check_fullscreen),
                    getString(R.string.check_fullscreen_off),
                    getString(R.string.action_allow) to ::openFullScreenSettings
                ))
            }
            addView(divider())
            addView(checkRow(
                R.drawable.ic_battery_full, !s.batteryOptimized, getString(R.string.check_battery),
                getString(if (s.batteryOptimized) R.string.check_battery_off else R.string.check_battery_ok),
                if (s.batteryOptimized) getString(R.string.action_fix) to ::requestBatteryExemption else null
            ))
        }, matchWrap())

        // The paired computers, each with its own key, and the way to add one.
        addView(text(getString(R.string.section_computers), Type.OVERLINE, Ui.FAINT), matchWrap(top = dp(28), bottom = dp(8)))
        addView(card().apply {
            val date = android.text.format.DateFormat.getMediumDateFormat(context)
            s.hosts.sortedBy { it.pairedAt }.forEachIndexed { i, h ->
                if (i > 0) addView(divider())
                val name = Ui.hostName(context, h.id, h.label)
                val broken = h.id in s.invalidated
                val detail = when {
                    broken -> getString(R.string.host_invalidated)
                    h.id == Hosts.LEGACY_ID -> getString(R.string.host_legacy_detail)
                    h.confirmed -> getString(R.string.host_trusted, date.format(h.pairedAt))
                    else -> getString(R.string.host_pending, date.format(h.pairedAt))
                }
                addView(checkRow(R.drawable.ic_computer, !broken && h.confirmed && h.id != Hosts.LEGACY_ID, name, detail,
                    getString(R.string.action_remove) to { confirmRemove(h) },
                    actionDescription = getString(R.string.a11y_remove, name)))
                if (h.tailnet.isNotEmpty()) {
                    addView(checkRow(R.drawable.ic_shield, true, getString(R.string.host_tailnet), Tailnet.text(h.tailnet),
                        getString(R.string.host_tailnet_off) to { confirmTailnetOff(h) },
                        actionDescription = getString(R.string.a11y_host_tailnet_off, name)), matchWrap(top = dp(10)))
                }
            }
            addView(divider())
            addView(text(getString(R.string.computers_body), Type.BODY, Ui.MUTED))
            addView(button(getString(R.string.pair_start), Kind.PRIMARY, R.drawable.ic_computer) { startPairing() },
                matchWrap(top = dp(16)))
        }, matchWrap())

        addView(button(getString(R.string.history_open), Kind.SECONDARY, R.drawable.ic_history) { renderHistory() },
            matchWrap(top = dp(20)))
        addView(button(getString(R.string.reset_key), Kind.GHOST) { confirmReset() }, wrap(top = dp(12)))
    }

    // ---------------------------------------------------------------- history

    private fun renderHistory() {
        interceptBack(true)
        screen = Screen.HISTORY
        shownHistory = HistoryStore.get(this).entries()
        tick.removeCallbacksAndMessages(null)
        window.clearFlags(android.view.WindowManager.LayoutParams.FLAG_KEEP_SCREEN_ON)
        show(frame(centered = false) {
            historyBuild(HistoryStore.get(this@MainActivity).entries(), { render() }, ::confirmClearHistory)
            entrance()
        })
    }

    private fun confirmClearHistory() {
        AlertDialog.Builder(this)
            .setTitle(R.string.history_clear_title)
            .setMessage(R.string.history_clear_message)
            .setPositiveButton(R.string.history_clear) { _, _ ->
                HistoryStore.get(this).clear()
                renderHistory()
            }
            .setNegativeButton(R.string.cancel, null)
            .show()
    }

    /** "Go away": ask when to resume. The last choice is pre-selected, and is what the tile
     *  will use. */
    private fun chooseAway() {
        val choices = Away.Choice.entries
        val labels = arrayOf(
            getString(R.string.away_choice_1h), getString(R.string.away_choice_8h), getString(R.string.away_choice_never)
        )
        AlertDialog.Builder(this)
            .setTitle(R.string.away_choice_title)
            .setSingleChoiceItems(labels, choices.indexOf(AwayControl.choice(this))) { d, which ->
                d.dismiss()
                AwayControl.enter(this, choices[which])
                sync()
            }
            .setNegativeButton(R.string.cancel, null)
            .show()
    }

    // ---------------------------------------------------------------- pairing

    /** Set once this process has seen the phone make a key in secure hardware. */
    private var hardwareChecked = false

    /**
     * "Pair a computer": arm one pairing exchange, become discoverable, show the screen.
     *
     * The key itself is made when the computer asks (it is part of what the phone commits
     * to), so first make sure this phone CAN make one: a fingerprint enrolled, and a Keystore
     * that really puts keys in secure hardware. Otherwise the computer would only hear
     * "refused", with the reason visible nowhere.
     */
    private fun startPairing(link: QrLink.Link? = null) {
        if (biometricStatus() != BiometricManager.BIOMETRIC_SUCCESS) {
            // Setup shows how to enroll one; the code would be stale by then.
            if (link != null) { pendingLink = null; toast(getString(R.string.pair_qr_need_fingerprint)) }
            render(); return
        }
        if (!hardwareChecked) {
            val probe = "sudostamp-probe"
            try {
                Log.i(TAG, "a test key landed in ${Keys.create(probe, allowSoftware = AgentService.debuggable(this))}")
                hardwareChecked = true
            } catch (e: Exception) {
                Log.w(TAG, "cannot make keys", e)
                toast(getString(R.string.key_failed, e.message ?: e.javaClass.simpleName))
                return
            } finally {
                runCatching { Keys.delete(probe) }
            }
        }
        // Pairing needs the port: tapping Pair a computer is a deliberate resume.
        if (AwayControl.view(this).away) AwayControl.resume(this)
        else runCatching { startForegroundService(Intent(this, AgentService::class.java)) }
        pendingLink = null
        lastQr = link != null
        if (link != null) AgentService.pairing.armQr(link.secret, link.label) else AgentService.pairing.arm()
        startAdvertising()
        renderPairing()
    }

    /**
     * A scanned code, before anything happens: which computer, and one tap to go on. The tap is
     * the person's consent: a link can come from anywhere (a message, a web page), and it must
     * not be enough on its own to let a computer pair with this phone.
     */
    private fun renderQrConfirm() {
        val link = liveLink() ?: return render()
        screen = Screen.QR_CONFIRM
        interceptBack(true)
        tick.removeCallbacksAndMessages(null)
        window.clearFlags(android.view.WindowManager.LayoutParams.FLAG_KEEP_SCREEN_ON)
        show(frame(centered = true) {
            addView(text(getString(R.string.pair_overline), Type.OVERLINE, Ui.ACCENT, center = true), matchWrap())
            addView(mark(150, top = dp(12), bottom = dp(4)))
            addView(text(getString(R.string.pair_qr_confirm_title, link.label), Type.DISPLAY, center = true), matchWrap())
            addView(text(getString(R.string.pair_qr_confirm_body), Type.BODY, Ui.MUTED, center = true), matchWrap(top = dp(10)))
            addView(button(getString(R.string.pair_qr_confirm), Kind.PRIMARY, R.drawable.ic_computer) { startPairing(link) },
                matchWrap(top = dp(24)))
            addView(button(getString(R.string.cancel), Kind.GHOST) { pendingLink = null; render() }, wrap(top = dp(8)))
            entrance()
        })
    }

    private fun cancelPairing() {
        AgentService.pairing.disarm()
        AgentService.discardAbandoned(this)
        stopAdvertising()
        render()
    }

    /**
     * Advertise `_sudostamp._tcp` with NsdManager (platform API, no dependency) for as long as
     * pairing is armed. Discovery is only a convenience: the computer verifies whatever it
     * finds with the code, so a fake advertisement can waste a pairing, never win one.
     */
    private fun startAdvertising() {
        if (nsdListener != null) return
        val info = NsdServiceInfo().apply {
            serviceName = getString(R.string.nsd_name, Build.MODEL)
            serviceType = "_sudostamp._tcp"
            port = AgentService.PORT
        }
        val l = object : NsdManager.RegistrationListener {
            override fun onServiceRegistered(i: NsdServiceInfo) { Log.i(TAG, "discoverable as '${i.serviceName}'") }
            override fun onRegistrationFailed(i: NsdServiceInfo, code: Int) { Log.w(TAG, "discovery registration failed: $code") }
            override fun onServiceUnregistered(i: NsdServiceInfo) { Log.i(TAG, "no longer discoverable") }
            override fun onUnregistrationFailed(i: NsdServiceInfo, code: Int) = Unit
        }
        runCatching {
            getSystemService(NsdManager::class.java).registerService(info, NsdManager.PROTOCOL_DNS_SD, l)
            nsdListener = l
        }.onFailure { Log.w(TAG, "cannot advertise: ${it.message}") }
    }

    private fun stopAdvertising() {
        val l = nsdListener ?: return
        nsdListener = null
        runCatching { getSystemService(NsdManager::class.java).unregisterService(l) }
    }

    private fun renderPairing() {
        val v = AgentService.pairing.view()
        screen = Screen.PAIRING
        interceptBack(true)
        shownPairing = v
        tick.removeCallbacksAndMessages(null)
        // Discoverable only until a computer has asked: after that, an advertisement only tells
        // others on the network that a pairing is in progress.
        if (!AgentService.pairing.discoverable()) stopAdvertising()
        // The screen stays on while a pairing is open, so leaving it (onStop) is a deliberate
        // act that ends the pairing rather than the display timing out mid-code.
        if (AgentService.pairing.armed()) window.addFlags(android.view.WindowManager.LayoutParams.FLAG_KEEP_SCREEN_ON)
        else window.clearFlags(android.view.WindowManager.LayoutParams.FLAG_KEEP_SCREEN_ON)
        show(frame(centered = true) {
            when (v.state) {
                PairingSession.State.WAITING, PairingSession.State.COMMITTED -> if (v.qr) {
                    // From a scanned code: nothing to read or type. The computer finds this phone.
                    val found = v.state == PairingSession.State.COMMITTED
                    addView(text(getString(R.string.pair_overline), Type.OVERLINE, Ui.ACCENT, center = true), matchWrap())
                    addView(mark(150, top = dp(12), bottom = dp(4)).apply {
                        countDown(v.deadline - Pairing.CODE_TTL_MS, Pairing.CODE_TTL_MS)
                    })
                    addView(text(getString(if (found) R.string.pair_qr_working else R.string.pair_qr_waiting, v.label ?: ""),
                        Type.DISPLAY, center = true).apply {
                        // Waiting -> pairing is the one change a screen reader user must hear.
                        accessibilityLiveRegion = View.ACCESSIBILITY_LIVE_REGION_POLITE
                    }, matchWrap())
                    addView(text(getString(R.string.pair_qr_waiting_body, v.label ?: ""), Type.BODY, Ui.MUTED, center = true),
                        matchWrap(top = dp(10)))
                    addView(button(getString(R.string.cancel), Kind.GHOST) { cancelPairing() }, wrap(top = dp(16)))
                } else {
                    addView(text(getString(R.string.pair_overline), Type.OVERLINE, Ui.ACCENT, center = true), matchWrap())
                    addView(mark(150, top = dp(12), bottom = dp(4)).apply {
                        countDown(v.deadline - Pairing.CODE_TTL_MS, Pairing.CODE_TTL_MS)
                    })
                    addView(text(getString(R.string.pair_title), Type.DISPLAY, center = true), matchWrap())
                    addView(text(getString(R.string.pair_run), Type.BODY, Ui.MUTED, center = true), matchWrap(top = dp(10)))
                    addView(card().apply {
                        addView(field(getString(R.string.pair_command_label), SETUP_COMMAND, mono = true).apply {
                            // Long (four lines with the signature check): small mono, and Copy is the
                            // real way to get it across.
                            (getChildAt(1) as TextView).setTextSize(android.util.TypedValue.COMPLEX_UNIT_SP, 10f)
                        })
                        addView(text(getString(R.string.pair_arch), Type.CAPTION, Ui.MUTED), matchWrap(top = dp(8)))
                        addView(button(getString(R.string.copy_command), Kind.SECONDARY, R.drawable.ic_terminal) {
                            copy(SETUP_COMMAND, getString(R.string.copied_command))
                        }, matchWrap(top = dp(12)))
                        addView(divider())
                        addView(field(getString(R.string.field_address), address(), mono = true))
                        addView(text(getString(R.string.pair_address_hint), Type.CAPTION, Ui.MUTED), matchWrap(top = dp(6)))
                    }, matchWrap(top = dp(20)))
                    addView(button(getString(R.string.cancel), Kind.GHOST) { cancelPairing() }, wrap(top = dp(12)))
                }
                PairingSession.State.CODE -> {
                    addView(text(getString(R.string.pair_overline), Type.OVERLINE, Ui.ACCENT, center = true), matchWrap())
                    addView(text(getString(R.string.pair_code_title, v.label ?: ""), Type.TITLE, center = true),
                        matchWrap(top = dp(16)))
                    addView(text(Pairing.spaced(v.code ?: "------"), Type.CODE, Ui.FG, center = true).apply {
                        setTextSize(android.util.TypedValue.COMPLEX_UNIT_SP, 52f)
                        letterSpacing = 0.08f
                        contentDescription = (v.code ?: "").toCharArray().joinToString(" ")
                    }, matchWrap(top = dp(24), bottom = dp(8)))
                    addView(text(getString(R.string.pair_code_from, v.client ?: ""), Type.CAPTION, Ui.MUTED, center = true),
                        matchWrap())
                    addView(text(getString(R.string.pair_code_hint), Type.CAPTION, Ui.FAINT, center = true),
                        matchWrap(top = dp(20)))
                    tailnetSwitch(v)
                    addView(button(getString(R.string.cancel), Kind.GHOST) { cancelPairing() }, wrap(top = dp(16)))
                }
                PairingSession.State.CONFIRM -> if (v.qr) {
                    // By QR code there is nothing to compare; it waits only for the choice about the
                    // tailnet addresses (PairingSession.qrAsksPerson).
                    addView(text(getString(R.string.pair_overline), Type.OVERLINE, Ui.ACCENT, center = true), matchWrap())
                    addView(text(getString(R.string.pair_qr_finish_title, v.label ?: ""), Type.TITLE, center = true).apply {
                        accessibilityLiveRegion = View.ACCESSIBILITY_LIVE_REGION_POLITE
                    }, matchWrap(top = dp(16)))
                    addView(text(getString(R.string.pair_qr_finish_body), Type.BODY, Ui.MUTED, center = true), matchWrap(top = dp(10)))
                    tailnetSwitch(v)
                    addView(button(getString(R.string.pair_qr_finish), Kind.PRIMARY) { finishPairing() }, matchWrap(top = dp(28)))
                    addView(button(getString(R.string.cancel), Kind.GHOST) { cancelPairing() }, wrap(top = dp(8)))
                } else {
                    // The one question that closes a substituted pairing: only the person's computer
                    // knows whether the code they typed matched (PairingSession, "THE PERSON CONFIRMS").
                    addView(text(getString(R.string.pair_overline), Type.OVERLINE, Ui.ACCENT, center = true), matchWrap())
                    addView(text(getString(R.string.pair_confirm_title, v.label ?: ""), Type.TITLE, center = true).apply {
                        accessibilityLiveRegion = View.ACCESSIBILITY_LIVE_REGION_POLITE
                    }, matchWrap(top = dp(16)))
                    addView(text(getString(R.string.pair_confirm_body, v.client ?: ""), Type.BODY, Ui.MUTED, center = true),
                        matchWrap(top = dp(10)))
                    tailnetSwitch(v)
                    addView(button(getString(R.string.pair_confirm_yes), Kind.PRIMARY) { finishPairing() }, matchWrap(top = dp(28)))
                    addView(button(getString(R.string.pair_confirm_no), Kind.GHOST) {
                        AgentService.pairing.reject()
                        AgentService.discardAbandoned(this@MainActivity)
                        sync()
                    }, wrap(top = dp(8)))
                }
                PairingSession.State.DONE -> {
                    addView(ResultMark(context, Ui.ACCENT, true, getString(R.string.pair_done)).apply {
                        layoutParams = LinearLayout.LayoutParams(dp(120), dp(120)).apply { gravity = Gravity.CENTER_HORIZONTAL }
                    })
                    addView(text(getString(R.string.pair_done), Type.DISPLAY, Ui.ACCENT, center = true), matchWrap(top = dp(20)))
                    addView(text(getString(R.string.pair_done_detail, v.label ?: ""), Type.BODY, Ui.MUTED, center = true),
                        matchWrap(top = dp(8)))
                    addView(button(getString(R.string.pair_finish), Kind.SECONDARY) { cancelPairing() }, matchWrap(top = dp(28)))
                }
                PairingSession.State.INTERRUPTED -> {
                    addView(ResultMark(context, Ui.DANGER, false, getString(R.string.pair_interrupted)).apply {
                        layoutParams = LinearLayout.LayoutParams(dp(120), dp(120)).apply { gravity = Gravity.CENTER_HORIZONTAL }
                    })
                    addView(text(getString(R.string.pair_interrupted), Type.DISPLAY, Ui.DANGER, center = true), matchWrap(top = dp(20)))
                    addView(text(getString(R.string.pair_interrupted_detail), Type.BODY, Ui.MUTED, center = true),
                        matchWrap(top = dp(8)))
                    tryAgain()
                    addView(button(getString(R.string.cancel), Kind.GHOST) { cancelPairing() }, wrap(top = dp(8)))
                }
                PairingSession.State.REJECTED -> {
                    addView(ResultMark(context, Ui.MUTED, false, getString(R.string.pair_rejected)).apply {
                        layoutParams = LinearLayout.LayoutParams(dp(120), dp(120)).apply { gravity = Gravity.CENTER_HORIZONTAL }
                    })
                    addView(text(getString(R.string.pair_rejected), Type.DISPLAY, center = true), matchWrap(top = dp(20)))
                    addView(text(getString(R.string.pair_rejected_detail), Type.BODY, Ui.MUTED, center = true),
                        matchWrap(top = dp(8)))
                    tryAgain()
                    addView(button(getString(R.string.cancel), Kind.GHOST) { cancelPairing() }, wrap(top = dp(8)))
                }
                PairingSession.State.OUTDATED -> {
                    addView(ResultMark(context, Ui.WARN, false, getString(R.string.pair_outdated)).apply {
                        layoutParams = LinearLayout.LayoutParams(dp(120), dp(120)).apply { gravity = Gravity.CENTER_HORIZONTAL }
                    })
                    addView(text(getString(R.string.pair_outdated), Type.DISPLAY, Ui.WARN, center = true), matchWrap(top = dp(20)))
                    addView(text(getString(R.string.pair_outdated_detail, v.client ?: ""), Type.BODY, Ui.MUTED, center = true),
                        matchWrap(top = dp(8)))
                    addView(button(getString(R.string.pair_again), Kind.PRIMARY) { startPairing() }, matchWrap(top = dp(28)))
                    addView(button(getString(R.string.cancel), Kind.GHOST) { cancelPairing() }, wrap(top = dp(8)))
                }
                else -> {   // EXPIRED, IDLE
                    addView(text(getString(R.string.pair_expired), Type.DISPLAY, center = true), matchWrap())
                    addView(text(getString(R.string.pair_expired_detail), Type.BODY, Ui.MUTED, center = true),
                        matchWrap(top = dp(8)))
                    tryAgain()
                    addView(button(getString(R.string.cancel), Kind.GHOST) { cancelPairing() }, wrap(top = dp(8)))
                }
            }
            entrance()
        })
        // Expiry has no event of its own: look again every second while pairing is live.
        if (AgentService.pairing.armed()) {
            tick.postDelayed(object : Runnable {
                override fun run() {
                    if (screen != Screen.PAIRING) return
                    sync()
                    if (screen == Screen.PAIRING && AgentService.pairing.armed()) tick.postDelayed(this, 1000)
                }
            }, 1000)
        }
    }

    private fun finishPairing() {
        cancelTailnetPrompt()
        AgentService.confirmPairing(this)
        sync()
    }

    /** The open "accept over Tailscale" fingerprint prompt, or null. */
    private var tailnetPrompt: CancellationSignal? = null

    private fun cancelTailnetPrompt() {
        tailnetPrompt?.cancel()
        tailnetPrompt = null
    }

    /**
     * "Also accept this computer over Tailscale", off by default; nothing when the computer offered
     * no addresses. The switch shows the session's state and never leads it: turning it on only
     * asks for the fingerprint, and [PairingSession.acceptTailnet] redraws it on. Off needs nothing.
     */
    private fun LinearLayout.tailnetSwitch(v: PairingSession.View) {
        if (v.tailnet.isEmpty()) return
        addView(card().apply {
            addView(android.widget.Switch(context).apply {
                text = getString(R.string.pair_tailnet_switch, Tailnet.text(v.tailnet))
                setTextColor(Ui.FG)
                textSize = 15f
                minHeight = dp(48)
                switchPadding = dp(12)
                isChecked = v.tailnetOn
                setOnCheckedChangeListener { b, on ->
                    if (on == AgentService.pairing.view().tailnetOn) return@setOnCheckedChangeListener
                    if (on) {
                        b.isChecked = false
                        askTailnet(v.label ?: "")
                    } else {
                        AgentService.pairing.declineTailnet()
                        sync()
                    }
                }
            }, matchWrap())
            addView(text(getString(R.string.pair_tailnet_hint), Type.CAPTION, Ui.MUTED), matchWrap(top = dp(8)))
        }, matchWrap(top = dp(20)))
    }

    /**
     * A fresh strong biometric before a computer may be accepted from outside this network. No
     * CryptoObject: there is nothing to sign, so unlike an approval this gate is the app's own word
     * (docs/DESIGN.md). It counts for the pairing it was asked for and no other (the ticket).
     */
    private fun askTailnet(name: String) {
        if (tailnetPrompt != null || promptFor != null || !resumed) return
        val ticket = AgentService.pairing.tailnetTicket() ?: return
        val cancel = CancellationSignal()
        tailnetPrompt = cancel
        fun over() { if (tailnetPrompt === cancel) tailnetPrompt = null }
        try {
            BiometricPrompt.Builder(this)
                .setTitle(getString(R.string.pair_tailnet_prompt_title, name))
                .setSubtitle(Tailnet.text(AgentService.pairing.view().tailnet))
                .setAllowedAuthenticators(BiometricManager.Authenticators.BIOMETRIC_STRONG)
                .setConfirmationRequired(true)
                .setNegativeButton(getString(R.string.cancel), mainExecutor) { _, _ -> over() }
                .build()
                .authenticate(cancel, mainExecutor, object : BiometricPrompt.AuthenticationCallback() {
                    override fun onAuthenticationSucceeded(result: BiometricPrompt.AuthenticationResult) {
                        // Taken down meanwhile (the pairing was finished or left): it counts for nothing.
                        if (tailnetPrompt !== cancel) return
                        over()
                        AgentService.pairing.acceptTailnet(ticket)
                        sync()
                    }
                    override fun onAuthenticationError(code: Int, msg: CharSequence?) = over()
                })
        } catch (e: Exception) {
            Log.w(TAG, "cannot show the tailnet prompt: ${e.message}")   // stays off
            over()
        }
    }

    /** "Try again" after a pairing that ended without a computer. A scanned code is single-use
     *  (its secret is gone with the pairing), so then the way back is the computer's new code. */
    private fun LinearLayout.tryAgain() {
        if (lastQr) addView(text(getString(R.string.pair_qr_again), Type.BODY, Ui.FG, center = true), matchWrap(top = dp(24)))
        else addView(button(getString(R.string.pair_again), Kind.PRIMARY) { startPairing() }, matchWrap(top = dp(28)))
    }

    // ---------------------------------------------------------------- approval

    /** The approval moment: a request is parked in the service. Shows WHO is asking and
     *  WHEN behind the system's biometric sheet, which is raised immediately so a
     *  notification tap goes straight to the fingerprint. Deny is always one tap away. */
    private fun renderApproval(p: Approval) {
        if (p.secret != null) return renderSecret(p, p.secret)
        screen = Screen.APPROVAL
        shownRequest = p.id
        interceptBack(false)
        tick.removeCallbacksAndMessages(null)
        val name = Ui.hostName(this, p.hostId, p.label)
        val left = text("", Type.CODE_SMALL, Ui.MUTED, center = true)
        // A smaller mark when the computer says what this is for: the description and both
        // buttons must stay in reach without scrolling.
        val described = p.context != null || p.contextConflicted
        val ring = mark(if (described) 132 else 200, top = dp(if (described) 8 else 16), bottom = dp(8),
            describe = getString(R.string.a11y_approval_mark))

        show(frame(centered = true) {
            addView(text(getString(R.string.approval_overline), Type.OVERLINE, Ui.ACCENT, center = true), matchWrap())
            addView(ring.apply {
                countDown(p.arrivedAt, AgentService.APPROVAL_TIMEOUT_MS)
            })
            // Polite live region: a request arriving is announced once, without cutting off
            // whatever the screen reader was saying.
            addView(text(getString(R.string.approval_title, name), Type.DISPLAY, center = true).apply {
                accessibilityLiveRegion = View.ACCESSIBILITY_LIVE_REGION_POLITE
            }, matchWrap())
            addView(left, matchWrap(top = dp(6)))

            val asked = askedToRun(p)
            if (asked != null) addView(asked, matchWrap(top = dp(18)))
            addView(card().apply {
                addView(field(getString(R.string.approval_from), p.client, mono = true))
                if (p.tailnet) addView(text(getString(R.string.approval_tailnet), Type.LABEL), matchWrap(top = dp(4)))
                addView(text(
                    getString(R.string.approval_received,
                        android.text.format.DateFormat.getTimeFormat(context).format(p.arrivedAt)),
                    Type.CAPTION, Ui.MUTED
                ), matchWrap(top = dp(4)))
                // Approving a request you did not start is the one way this goes wrong. A computer
                // never approved before, or the old shared key, is worth a second look.
                // A computer's name from an address it never used is next: anything on the
                // network can ask in a paired computer's name, and the address is the tell.
                val warning = when (p.warning) {
                    Approval.Warning.LEGACY -> getString(R.string.approval_legacy)
                    Approval.Warning.OTHER_ADDRESS -> getString(R.string.approval_other_address, p.expectedFrom)
                    Approval.Warning.NEW_COMPUTER -> getString(R.string.approval_new_host)
                    null -> null
                }
                if (warning != null) {
                    addView(row().apply {
                        gravity = Gravity.TOP
                        background = Ui.rounded(Ui.WARN_DIM, dpf(12f))
                        setPadding(dp(12), dp(10), dp(12), dp(10))
                        addView(icon(R.drawable.ic_warning, Ui.WARN, 18))
                        addView(text(warning, Type.CAPTION, Ui.WARN).apply {
                            setPadding(dp(10), 0, 0, 0)
                        }, LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f))
                    }, matchWrap(top = dp(14)))
                }
            }, matchWrap(top = dp(if (asked != null) 12 else 24)))

            addView(button(getString(R.string.approval_approve), Kind.PRIMARY, R.drawable.ic_lock) {
                if (promptFor == null && !p.isResolved && resumed) requestPrompt(p)
            }, matchWrap(top = dp(20)))
            addView(button(getString(R.string.deny), Kind.DANGER) { deny(p) }, matchWrap(top = dp(12)))
            entrance()
        }, request = p)

        // "N s left", once a second, for as long as this request is the one on screen.
        val update = object : Runnable {
            override fun run() {
                if (screen != Screen.APPROVAL || p.isResolved) return
                val ms = p.arrivedAt + AgentService.APPROVAL_TIMEOUT_MS - System.currentTimeMillis()
                val secs = (ms / 1000).coerceAtLeast(0)
                left.text = getString(R.string.approval_left, secs)
                // The ring's state for a screen reader, in steps: every second would be chatter.
                if (secs % 10 == 0L || secs <= 5) ring.stateDescription = resources.getQuantityString(R.plurals.a11y_seconds_left, secs.toInt(), secs.toInt())
                left.setTextColor(if (ms < AgentService.APPROVAL_TIMEOUT_MS / 4) Ui.WARN else Ui.MUTED)
                tick.postDelayed(this, ms.mod(1000L) + 10)
            }
        }
        update.run()
    }

    /**
     * What the computer says this sudo is for, above "Request from"; null when it said nothing.
     * ADVISORY, and the screen says so: a program running as the user there can report anything,
     * so this is never a reason to approve, only a way to spot a mismatch. Two different
     * descriptions are shown as a warning and no text at all.
     */
    private fun askedToRun(p: Approval): View? {
        if (p.contextConflicted) {
            val msg = getString(R.string.approval_ctx_conflict)
            // Red, not the amber of the first-request note: two stories for one request means
            // something on that computer is lying about it.
            return row().apply {
                gravity = Gravity.TOP
                background = Ui.rounded(Ui.DANGER_DIM, dpf(20f))
                setPadding(dp(20), dp(16), dp(20), dp(16))
                addView(icon(R.drawable.ic_warning, Ui.DANGER, 18))
                addView(text(msg, Type.LABEL, Ui.DANGER).apply { setPadding(dp(10), 0, 0, 0) },
                    LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f))
                contentDescription = msg
                isScreenReaderFocusable = true
                HistoryScreen.hideChildren(this)
            }
        }
        val command = p.context ?: return null
        val run = parseRun(command)
        // Attributed to the address it came from, not to the computer's name: anything on the LAN
        // can send a description, and only the address is known to be where this one came from.
        val advisory = getString(R.string.approval_ctx_advisory, p.client)
        val said = if (run != null) "${getString(R.string.approval_ctx_agent, run.agent)}. ${run.why}. " +
            getString(R.string.approval_ctx_script, run.shortSha) else command
        return card().apply {
            addView(text(getString(R.string.approval_ctx_overline), Type.OVERLINE, Ui.MUTED))
            if (run != null) {
                // Who and why on one line; then the one thing that can be checked against what the
                // agent said it ran, the script's hash, at full contrast.
                addView(text(getString(R.string.approval_ctx_run, run.agent, run.why), Type.LABEL).apply {
                    clamp(3)
                }, matchWrap(top = dp(8)))
                addView(text(getString(R.string.approval_ctx_script, run.shortSha), Type.CODE), matchWrap(top = dp(8)))
            } else {
                addView(text(command, Type.CODE).apply {
                    breakStrategy = android.graphics.text.LineBreaker.BREAK_STRATEGY_SIMPLE
                    clamp(4)
                }, matchWrap(top = dp(8)))
            }
            addView(text(advisory, Type.CAPTION, Ui.MUTED), matchWrap(top = dp(10)))
            contentDescription = getString(R.string.a11y_approval_ctx, said, advisory)
            isScreenReaderFocusable = true
            HistoryScreen.hideChildren(this)
        }
    }

    /** A description is someone else's text: a few lines at most (it must not push the buttons
     *  away), read left to right whatever letters it holds (right-to-left text must not reorder
     *  the words around it). */
    private fun TextView.clamp(lines: Int) {
        maxLines = lines
        ellipsize = android.text.TextUtils.TruncateAt.END
        textDirection = View.TEXT_DIRECTION_LTR
    }

    // ------------------------------------------------------------------ secret

    /** The secret screen's field while it is up; wiped on pause, on send and when it goes. */
    private var secretField: android.widget.EditText? = null

    /** Overwrites then empties the field. The Editable's own buffer is what holds the text. */
    private fun clearSecretField() {
        val e = secretField?.text ?: return
        if (e.isNotEmpty()) e.replace(0, e.length, "\u0000".repeat(e.length))
        e.clear()
    }

    private fun dropSecretField() {
        clearSecretField()
        secretField = null
    }

    /**
     * A computer asks for a secret (docs/design/secrets.md §8). The person types or fills it,
     * then Send seals it to that request and asks for the fingerprint, which K's signature over
     * the sealed answer needs. Never over the lock screen; FLAG_SECURE; no copy out of the field.
     */
    private fun renderSecret(p: Approval, ask: Approval.SecretAsk) {
        screen = Screen.APPROVAL
        shownRequest = p.id
        interceptBack(false)
        tick.removeCallbacksAndMessages(null)
        dropSecretField()
        val name = Ui.hostName(this, p.hostId, p.label)
        val left = text("", Type.CODE_SMALL, Ui.MUTED, center = true)
        lateinit var send: android.widget.Button

        // Paste in, never anything out (even with Show on). Enforced where the action runs, so a
        // hardware keyboard's Ctrl+C or another app's "process text" item gets nothing either.
        val pasteOnly = setOf(android.R.id.paste, android.R.id.pasteAsPlainText, android.R.id.selectAll)
        val field = object : android.widget.EditText(this) {
            override fun onTextContextMenuItem(id: Int) = id in pasteOnly && super.onTextContextMenuItem(id)
        }.apply {
            inputType = android.text.InputType.TYPE_CLASS_TEXT or android.text.InputType.TYPE_TEXT_VARIATION_PASSWORD
            // NO_EXTRACT_UI: the landscape full-screen editor is the keyboard's window, which
            // FLAG_SECURE does not cover.
            imeOptions = android.view.inputmethod.EditorInfo.IME_FLAG_NO_PERSONALIZED_LEARNING or
                android.view.inputmethod.EditorInfo.IME_FLAG_NO_EXTRACT_UI or
                android.view.inputmethod.EditorInfo.IME_ACTION_DONE
            // Shown or not, accessibility services that are not tools for the user (they all
            // could be) are told this is sensitive.
            if (android.os.Build.VERSION.SDK_INT >= 34) {
                setAccessibilityDataSensitive(View.ACCESSIBILITY_DATA_SENSITIVE_YES)
            }
            // The phone's password manager may fill it: that keeps the keyboard out of it.
            importantForAutofill = View.IMPORTANT_FOR_AUTOFILL_YES
            setAutofillHints(View.AUTOFILL_HINT_PASSWORD)
            hint = getString(R.string.secret_field_hint_for, ask.name)
            setHintTextColor(Ui.FAINT)
            setTextColor(Ui.FG)
            textSize = 17f
            typeface = android.graphics.Typeface.MONOSPACE
            minHeight = dp(56)
            setPadding(dp(16), 0, dp(16), 0)
            background = Ui.rounded(Ui.SURFACE_HI, dpf(16f), dp(1), Ui.OUTLINE)
            filters = arrayOf(android.text.InputFilter.LengthFilter(SecretProtocol.MAX_SECRET_BYTES))
            // The menus offer only what onTextContextMenuItem allows (no "process text" items).
            val menuPasteOnly = object : android.view.ActionMode.Callback {
                override fun onCreateActionMode(m: android.view.ActionMode, menu: android.view.Menu) = true
                override fun onPrepareActionMode(m: android.view.ActionMode, menu: android.view.Menu): Boolean {
                    (menu.size() - 1 downTo 0).map { menu.getItem(it).itemId }.filter { it !in pasteOnly }.forEach { menu.removeItem(it) }
                    return true
                }
                override fun onActionItemClicked(m: android.view.ActionMode, item: android.view.MenuItem) = false
                override fun onDestroyActionMode(m: android.view.ActionMode) = Unit
            }
            customSelectionActionModeCallback = menuPasteOnly
            customInsertionActionModeCallback = menuPasteOnly
            addTextChangedListener(object : android.text.TextWatcher {
                override fun beforeTextChanged(s: CharSequence?, a: Int, b: Int, c: Int) = Unit
                override fun onTextChanged(s: CharSequence?, a: Int, b: Int, c: Int) = Unit
                override fun afterTextChanged(s: android.text.Editable?) {
                    val ready = !s.isNullOrEmpty()
                    send.isEnabled = ready
                    send.alpha = if (ready) 1f else 0.38f
                }
            })
        }
        secretField = field
        val reveal = button(getString(R.string.secret_show), Kind.GHOST) {}.apply {
            minWidth = dp(72)
            setOnClickListener {
                val shown = field.transformationMethod == null
                field.transformationMethod = if (shown) android.text.method.PasswordTransformationMethod.getInstance() else null
                // A long press on shown text starts a drag of it to any window: none while shown.
                field.isLongClickable = shown
                field.setSelection(field.text.length)
                text = getString(if (shown) R.string.secret_show else R.string.secret_hide)
            }
        }
        send = button(getString(R.string.secret_send), Kind.PRIMARY, R.drawable.ic_lock) {
            if (promptFor == null && !p.isResolved && resumed) sendSecret(p, ask, field)
        }.apply { isEnabled = false; alpha = 0.38f }

        show(frame(centered = true) {
            addView(text(getString(R.string.secret_overline), Type.OVERLINE, Ui.ACCENT, center = true), matchWrap())
            addView(text(getString(R.string.secret_title, name), Type.DISPLAY, center = true).apply {
                accessibilityLiveRegion = View.ACCESSIBILITY_LIVE_REGION_POLITE
            }, matchWrap(top = dp(12)))
            addView(left, matchWrap(top = dp(6)))

            // What is asked for and why: the computer's words, read before the field.
            addView(card().apply {
                addView(text(ask.name, Type.TITLE).apply { clamp(1) })
                // Clamped to 4 lines; a tap shows all of it (the whole signed reason, nothing hidden).
                p.context?.let { addView(text("\u201C$it\u201D", Type.BODY).apply {
                    clamp(4)
                    setOnClickListener { maxLines = Int.MAX_VALUE; ellipsize = null }
                }, matchWrap(top = dp(6))) }
                addView(text(getString(R.string.secret_advisory, name), Type.CAPTION, Ui.MUTED), matchWrap(top = dp(10)))
            }, matchWrap(top = dp(20)))
            // Which computer, beyond the name it chose: two boxes may both be called "ubuntu".
            addView(card().apply {
                addView(field(getString(R.string.approval_from), p.client, mono = true))
                if (p.tailnet) addView(text(getString(R.string.approval_tailnet), Type.LABEL), matchWrap(top = dp(4)))
                Hosts.byId(this@MainActivity, p.hostId)?.let { h ->
                    addView(text(getString(R.string.secret_paired_on,
                        android.text.format.DateFormat.getMediumDateFormat(context).format(h.pairedAt)),
                        Type.CAPTION, Ui.MUTED), matchWrap(top = dp(4)))
                }
                // No new-computer warning here: a computer never approved cannot ask (SecretGate).
            }, matchWrap(top = dp(12)))

            addView(row().apply {
                gravity = Gravity.CENTER_VERTICAL
                addView(field, LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f))
                addView(reveal, LinearLayout.LayoutParams(ViewGroup.LayoutParams.WRAP_CONTENT, ViewGroup.LayoutParams.WRAP_CONTENT).apply {
                    leftMargin = dp(8)
                })
            }, matchWrap(top = dp(20)))

            addView(send, matchWrap(top = dp(20)))
            addView(button(getString(R.string.deny), Kind.DANGER) { deny(p) }, matchWrap(top = dp(12)))
            addView(text(getString(R.string.secret_footnote, name), Type.CAPTION, Ui.MUTED, center = true), matchWrap(top = dp(16)))
            entrance()
        }, secure = true)

        val update = object : Runnable {
            override fun run() {
                if (screen != Screen.APPROVAL || p.isResolved) return
                val ms = p.arrivedAt + AgentService.APPROVAL_TIMEOUT_MS - System.currentTimeMillis()
                left.text = getString(R.string.approval_left, (ms / 1000).coerceAtLeast(0))
                left.setTextColor(if (ms < AgentService.APPROVAL_TIMEOUT_MS / 4) Ui.WARN else Ui.MUTED)
                tick.postDelayed(this, ms.mod(1000L) + 10)
            }
        }
        update.run()
    }

    /**
     * Seals the field's value to the request and wipes it (the field, the chars, the bytes)
     * before the fingerprint is asked for: from here only the ciphertext exists. Never a String.
     */
    private fun sendSecret(p: Approval, ask: Approval.SecretAsk, field: android.widget.EditText) {
        val e = field.text
        val chars = CharArray(e.length).also { e.getChars(0, e.length, it, 0) }
        val bytes = try {
            SecretProtocol.utf8(chars)
        } finally {
            chars.fill('\u0000')
        }
        if (bytes == null || bytes.size > SecretProtocol.MAX_SECRET_BYTES) {
            bytes?.fill(0)
            toast(getString(R.string.secret_too_long))
            return
        }
        val a = try {
            SecretProtocol.answer(ask.transcript, ask.pkR, bytes)
        } finally {
            bytes.fill(0)
            clearSecretField()
        }
        if (a != null) requestPrompt(p, a)
    }

    // ------------------------------------------------------------------ result

    private enum class Outcome { APPROVED, SENT, DENIED, EXPIRED }

    /**
     * A brief full-screen result. APPROVED then closes the app; a refusal goes back to setup.
     *
     * There is nothing left to show once the TEE has signed: the signature is already on
     * its way to the host, and the listener lives in the foreground service, not in this
     * screen. Leaving the setup screen up would park the phone on a screen the user never
     * asked for after every sudo, so we get out of the way -- the result is all the feedback
     * an approval needs.
     *
     * Deferred, not instant: a window that vanishes the moment the sensor reports a match
     * reads as a crash. And a request that arrives during the flash wins -- sync()
     * cancels this close and puts the approval screen back up.
     */
    private fun renderResult(outcome: Outcome, name: String) {
        screen = Screen.RESULT
        tick.removeCallbacksAndMessages(null)
        val (color, title, detail) = when (outcome) {
            Outcome.APPROVED -> Triple(Ui.ACCENT, getString(R.string.result_approved),
                getString(R.string.result_approved_detail, name))
            Outcome.SENT -> Triple(Ui.ACCENT, getString(R.string.result_sent),
                getString(R.string.result_sent_detail, name))
            Outcome.DENIED -> Triple(Ui.DANGER, getString(R.string.result_denied),
                getString(R.string.result_denied_detail))
            Outcome.EXPIRED -> Triple(Ui.WARN, getString(R.string.result_expired),
                getString(R.string.result_expired_detail))
        }
        show(frame(centered = true) {
            addView(ResultMark(context, color, outcome == Outcome.APPROVED || outcome == Outcome.SENT, title).apply {
                layoutParams = LinearLayout.LayoutParams(dp(132), dp(132)).apply {
                    gravity = Gravity.CENTER_HORIZONTAL
                }
            })
            // The mark already says the outcome to a screen reader: do not read it twice.
            addView(text(title, Type.DISPLAY, color, center = true).apply {
                importantForAccessibility = View.IMPORTANT_FOR_ACCESSIBILITY_NO
            }, matchWrap(top = dp(24)))
            addView(text(detail, Type.BODY, Ui.MUTED, center = true), matchWrap(top = dp(8)))
        })
        window.decorView.performHapticFeedback(
            if (outcome == Outcome.APPROVED || outcome == Outcome.SENT) HapticFeedbackConstants.CONFIRM else HapticFeedbackConstants.REJECT
        )
        // Said aloud, because a result that only flashes by is gone before a screen reader
        // has focused anything. (Deprecated in API 36, but still the call that works on every
        // version we support.)
        @Suppress("DEPRECATION")
        window.decorView.announceForAccessibility("$title. $detail")
        // On a locked phone nothing of ours may stay up (show() drew a blank): leave.
        if (outcome == Outcome.APPROVED || outcome == Outcome.SENT || deviceLocked()) {
            ui.postDelayed({
                // Nothing pending => this approval is genuinely over, so close. (The check is
                // belt-and-braces: a new request also cancels this callback outright.)
                if (AgentService.currentRequest()?.isResolved != false) {
                    // A code scanned meanwhile is still to be confirmed: stay for it.
                    if (liveLink() != null) render() else finishAfterApproval()
                }
            }, APPROVAL_FLASH_MS)
        } else {
            ui.postDelayed({ if (screen == Screen.RESULT) render() }, REFUSAL_FLASH_MS)
        }
    }

    /**
     * The approval is done, so the app is done. finishAndRemoveTask() closes the activity
     * AND drops the task from recents: an approval screen has no business being reopened
     * later, and the listener is unaffected -- it lives in the foreground service.
     */
    private fun finishAfterApproval() {
        Log.i(TAG, "approved: closing the app")
        finishAndRemoveTask()
    }

    // ------------------------------------------------------------------ actions

    /** Asks for the notification permission; once refused for good, the system will not
     *  show the dialog again, so the app's notification settings are opened instead. */
    private fun requestNotifications() {
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.TIRAMISU) return
        val perm = Manifest.permission.POST_NOTIFICATIONS
        if (!askedNotifications || shouldShowRequestPermissionRationale(perm)) {
            askedNotifications = true
            requestPermissions(arrayOf(perm), REQ_NOTIFICATIONS)
        } else {
            runCatching {
                startActivity(Intent(Settings.ACTION_APP_NOTIFICATION_SETTINGS)
                    .putExtra(Settings.EXTRA_APP_PACKAGE, packageName))
            }
        }
    }

    /** Copies [value] (a public key or a command: not secret). Android 13+ shows its own
     *  confirmation, so a toast there would say it twice. */
    private fun copy(value: String, confirmation: String) {
        val clip = ClipData.newPlainText(getString(R.string.app_name), value)
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            clip.description.extras = PersistableBundle().apply {
                putBoolean(ClipDescription.EXTRA_IS_SENSITIVE, false)
            }
        }
        (getSystemService(Context.CLIPBOARD_SERVICE) as ClipboardManager).setPrimaryClip(clip)
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.TIRAMISU) toast(confirmation)
    }

    /** Ask the system to exempt us from battery optimization. Tries the direct dialog
     *  first, then falls back to the settings list on OEM builds that reject it. */
    private fun requestBatteryExemption() {
        try {
            Log.i(TAG, "requesting battery-optimization exemption for $packageName")
            startActivity(
                Intent(Settings.ACTION_REQUEST_IGNORE_BATTERY_OPTIMIZATIONS)
                    .setData(Uri.parse("package:$packageName"))
            )
        } catch (e: Exception) {
            Log.w(TAG, "direct exemption intent failed: ${e.message}; opening settings list")
            try {
                startActivity(Intent(Settings.ACTION_IGNORE_BATTERY_OPTIMIZATION_SETTINGS))
            } catch (e2: Exception) {
                Log.e(TAG, "battery settings intent failed too: ${e2.message}")
                toast(getString(R.string.battery_manual))
            }
        }
    }

    private fun confirmReset() {
        AlertDialog.Builder(this)
            .setTitle(R.string.reset_title)
            .setMessage(R.string.reset_message)
            .setPositiveButton(R.string.reset_confirm) { _, _ ->
                Hosts.all(this).forEach { AgentService.forget(this, it.id) }
                stopService(Intent(this, AgentService::class.java))
                render()
            }
            .setNegativeButton(R.string.cancel, null)
            .show()
    }

    /** Off needs no fingerprint: it only takes a way in away. There is no way back but pairing. */
    private fun confirmTailnetOff(h: Host) {
        AlertDialog.Builder(this)
            .setTitle(getString(R.string.host_tailnet_off_title, Ui.hostName(this, h.id, h.label)))
            .setMessage(R.string.host_tailnet_off_message)
            .setPositiveButton(R.string.host_tailnet_off) { _, _ ->
                Hosts.unpin(this, h.id)
                render()
            }
            .setNegativeButton(R.string.cancel, null)
            .show()
    }

    private fun confirmRemove(h: Host) {
        AlertDialog.Builder(this)
            .setTitle(getString(R.string.remove_title, Ui.hostName(this, h.id, h.label)))
            .setMessage(R.string.remove_message)
            .setPositiveButton(R.string.remove_confirm) { _, _ ->
                AgentService.forget(this, h.id)
                if (Hosts.all(this).isEmpty()) stopService(Intent(this, AgentService::class.java))
                render()
            }
            .setNegativeButton(R.string.cancel, null)
            .show()
    }

    // --------------------------------------------------------------- biometric

    /** Reject the parked request without touching the sensor. The service answers
     *  SSH_AGENT_FAILURE; the prompt is taken down and the result shown. */
    private fun deny(p: Approval) {
        val first = p.deny()
        closePrompt()?.cancel()
        if (first) renderResult(Outcome.DENIED, p.label) else sync()
    }

    /** Forgets the open prompt and returns its cancel handle. Its callbacks see that they
     *  are no longer current and stay out of the UI. */
    private fun closePrompt(): CancellationSignal? {
        val c = promptCancel
        promptFor = null
        promptCancel = null
        return c
    }

    /** The request an unlock is being asked for, so a second tap does not ask again. */
    private var unlockingFor = -1L

    /**
     * Starts the signing prompt, but never over the keyguard: the screen lock is asked for first
     * and the prompt starts only once it is dismissed, for the same request and only if that is
     * still the pending one. A cancelled or failed unlock does nothing: the request stays pending,
     * keeps ringing and times out normally; it is never denied from here.
     */
    private fun requestPrompt(p: Approval, answer: SecretProtocol.Answer? = null) {
        if (ApprovalAlert.promptStart(keyguardUp()) == ApprovalAlert.PromptStart.NOW) return prompt(p, answer)
        if (unlockingFor == p.id) return
        unlockingFor = p.id
        getSystemService(KeyguardManager::class.java).requestDismissKeyguard(this,
            object : KeyguardManager.KeyguardDismissCallback() {
                override fun onDismissSucceeded() {
                    unlockingFor = -1L
                    if (AgentService.currentRequest() === p && !p.isResolved && promptFor == null && resumed) prompt(p, answer)
                }
                override fun onDismissCancelled() { unlockingFor = -1L }
                override fun onDismissError() { unlockingFor = -1L }
            })
    }

    /** [answer]: the sealed value for a secret request (what K signs); null for sudo. */
    private fun prompt(p: Approval, answer: SecretProtocol.Answer? = null) {
        if ((answer != null) != (p.secret != null)) return
        val cancel = CancellationSignal()
        promptFor = p
        promptCancel = cancel
        quietIfDeliberate()
        /** True if this prompt is still the open one; a superseded prompt only denies. */
        fun current() = promptCancel === cancel

        try {
            val host = Ui.hostName(this, p.hostId, p.label)
            BiometricPrompt.Builder(this)
                // The computer's name in the title, where it cannot be missed: the system sheet
                // covers the app's own screen.
                .setTitle(if (p.secret != null) getString(R.string.prompt_secret_title, host) else getString(R.string.prompt_title, host))
                .setSubtitle(p.secret?.name ?: getString(R.string.prompt_subtitle, p.client))
                .apply { if (p.secret == null) setDescription(getString(R.string.prompt_description)) }
                // Stated, not left to the default: with a passive biometric (Class 3 face
                // unlock) a mere glance at the screen must never approve a sudo.
                .setConfirmationRequired(true)
                .setNegativeButton(getString(if (p.secret != null) R.string.cancel else R.string.deny), mainExecutor) { _, _ ->
                    val first = p.deny()               // => SSH_AGENT_FAILURE
                    if (current()) {
                        closePrompt()
                        if (first) renderResult(Outcome.DENIED, p.label) else sync()
                    }
                }
                .build()
                .authenticate(
                    BiometricPrompt.CryptoObject(p.signer),
                    cancel,
                    mainExecutor,
                    object : BiometricPrompt.AuthenticationCallback() {
                        override fun onAuthenticationSucceeded(
                            result: BiometricPrompt.AuthenticationResult
                        ) {
                            val delivered = try {
                                // The TEE authorised THIS Signature object. Calling sign()
                                // before this point throws -- that is the hard gate.
                                p.signer.update(answer?.toSign ?: p.data)
                                p.approve(p.signer.sign(), answer)
                            } catch (e: Exception) {
                                Log.w(TAG, "signing failed: ${e.message}")
                                p.deny()
                                false
                            }
                            if (!current()) return
                            closePrompt()
                            // Signed too late, the agent had already answered FAILURE:
                            // claiming success here would be a lie about sudo.
                            renderResult(if (!delivered) Outcome.EXPIRED else if (answer != null) Outcome.SENT else Outcome.APPROVED,
                                Ui.hostName(this@MainActivity, p.hostId, p.label))
                        }

                        override fun onAuthenticationError(code: Int, msg: CharSequence?) {
                            val first = p.deny()
                            if (!current()) return
                            closePrompt()
                            // Back, or a tap outside the sheet, is the user saying no; say
                            // so. Anything else (lockout, hardware) goes back to setup.
                            if (first && code == BiometricPrompt.BIOMETRIC_ERROR_USER_CANCELED) {
                                renderResult(Outcome.DENIED, p.label)
                            } else {
                                sync()
                            }
                        }

                        override fun onAuthenticationFailed() {
                            // A single bad match. The prompt stays open to retry, so do NOT
                            // resolve the request -- an eventual success must still win.
                        }
                    }
                )
        } catch (e: Exception) {
            // e.g. no biometrics enrolled, or the prompt cannot be raised in this state.
            // Fail closed: deny so the agent answers FAILURE now instead of stalling the
            // connection for the whole approval window.
            Log.w(TAG, "cannot show biometric prompt: ${e.message}")
            p.deny()
            closePrompt()
            sync()
        }
    }

    private fun toast(m: String) = Toast.makeText(this, m, Toast.LENGTH_SHORT).show()
}
