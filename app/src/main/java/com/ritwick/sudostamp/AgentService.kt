package com.ritwick.sudostamp

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.app.Service
import android.content.Context
import android.content.ComponentName
import android.content.Intent
import android.media.AudioAttributes
import android.media.RingtoneManager
import android.net.Uri
import android.os.Build
import android.graphics.drawable.Icon
import android.os.Handler
import android.os.IBinder
import android.os.Looper
import android.os.PowerManager
import android.os.SystemClock
import android.service.quicksettings.TileService
import android.util.Log
import java.io.InputStream
import java.net.ServerSocket
import java.net.Socket
import java.net.SocketTimeoutException

/**
 * Foreground listener. Accepts ONE client at a time and speaks AgentProtocol.
 *
 * THE FAIL-CLOSED CONTRACT -- the reason this class exists in this shape:
 *   - Any error, timeout, or cancellation writes at most SSH_AGENT_FAILURE. Never a signature.
 *   - The biometric is enforced by the TEE, so even a subverted AgentService could not
 *     produce a signature without the user's finger.
 *   - Cancel or timeout means sign() throws, we return failure, pam_rssh denies, and PAM
 *     falls through to the password prompt.
 */
class AgentService : Service() {

    companion object {
        const val TAG = "SudoStamp"
        const val PORT = 7777
        const val NOTIF_ID = 1               // the ongoing foreground notification
        const val APPROVAL_NOTIF_ID = 2      // the urgent "approve this" prompt

        /**
         * TWO channels, deliberately. Android freezes a channel's importance at creation
         * and silently ignores later attempts to change it -- so reusing one channel for
         * both the quiet "listening" notice and the urgent approval request left the
         * approval stuck at IMPORTANCE_LOW, where it may never surface. An approval prompt
         * you do not see is a failed approval.
         */
        const val CHANNEL_PERSISTENT = "sudostamp-listener"
        const val CHANNEL_APPROVAL = ApprovalAlert.CHANNEL

        /** Intent action behind the notification's Deny button. */
        const val ACTION_DENY = "com.ritwick.sudostamp.DENY"

        /** Intent action: the approval screen is showing a request, so its notification stops ringing. */
        const val ACTION_QUIET = "com.ritwick.sudostamp.QUIET"

        /** Intent action behind the ongoing notification's Resume button (Away mode). */
        const val ACTION_RESUME = "com.ritwick.sudostamp.RESUME"

        /** Set on the full-screen launch's intent only: the screen it opens shows the request and
         *  waits for a tap on Approve, instead of opening the fingerprint prompt as a tap does. */
        const val EXTRA_FULL_SCREEN = "com.ritwick.sudostamp.FULL_SCREEN"

        /** The request a notification (and its Deny button) was posted for ([Approval.id]). */
        const val EXTRA_REQUEST = "com.ritwick.sudostamp.REQUEST"

        /** How long we wait for the user to touch the sensor before denying. */
        const val APPROVAL_TIMEOUT_MS = 60_000L

        /** Between attempts to bind the port, e.g. while a previous instance's socket is
         *  still being torn down. Retrying beats stopSelf(): a listener that silently
         *  gave up looks exactly like a healthy one from the screen. */
        private const val BIND_RETRY_MS = 5_000L

        /**
         * How long one connection may hold the single worker, NOT counting time spent
         * waiting on the user. soTimeout alone bounds each read, so a LAN client trickling
         * a byte every few seconds could hold the listener forever and every real sudo
         * would queue behind it. pam_rssh sends both of its frames at once, so 30 s is
         * generous.
         */
        private const val CONNECTION_BUDGET_MS = 30_000L

        /** pam_rssh sends two frames per connection (one more per extra key it tries).
         *  Anything chattier is not pam_rssh. */
        private const val MAX_FRAMES_PER_CONNECTION = 8

        /**
         * The sign request waiting on the user. A single volatile slot is enough because
         * the listener is single-threaded -- there is nothing to queue.
         */
        @Volatile private var current: Approval? = null

        /** Serialises every post and cancel of [APPROVAL_NOTIF_ID]: the quiet re-post runs on the
         *  main thread, the end of a request on the listener thread, and a late re-post for a
         *  finished request must neither resurrect it nor overwrite the next one's. */
        private val notifLock = Any()

        /** The request the approval screen has shown (guarded by [notifLock]): its notification is
         *  posted quiet from then on, whichever post comes next. */
        private var quietedId = -1L

        /** When a paired computer's request may not be put to the user: see [Limiter].
         *  Process-wide, like the listener. */
        private val limiter = Limiter()

        /** What each computer said its next sudo is for. Advisory; see [ContextBox]. */
        private val contextBox = ContextBox()

        /** Names requests, so a notification acts only on the request it announced. Random, not
         *  counted: MainActivity is exported, and another app must not be able to name the
         *  request on screen (and so raise its prompt) by guessing the next number. */
        private val rng = java.security.SecureRandom()
        private fun newRequestId(): Long = rng.nextLong() ushr 1

        /** True while the server socket is bound and accepting. The setup screen shows
         *  THIS, not "a key exists", so a dead listener can never read as healthy. */
        @Volatile var listening = false
            private set

        /** True while the service exists. The tile and the timer use it to choose between a
         *  plain start (allowed from the background for a running foreground service) and a
         *  foreground start. */
        @Volatile var alive = false
            private set

        /**
         * Called (on the listener thread) whenever a request is parked or resolved, or
         * the listener comes up or goes down.
         *
         * Without this, an Activity already in the foreground never learns a request
         * arrived -- onResume has already run and will not run again -- so it would sit
         * idle while the approval ticked down to a denial. It is equally how a prompt
         * whose request timed out gets taken down instead of signing into the void.
         * Same-process callback, so no IPC and no polling.
         */
        @Volatile var onChange: (() -> Unit)? = null

        fun currentRequest(): Approval? = current

        /** The pairing the user armed from the app, if any. */
        val pairing = PairingSession()

        /** Identifies connections, so a pairing's reveal must arrive on its commit's. */
        private val connections = java.util.concurrent.atomic.AtomicLong()

        /** A debug build: loopback clients (adb forward) and software keys (the emulator)
         *  are allowed. Never true for a release build. */
        fun debuggable(ctx: Context) =
            (ctx.applicationInfo.flags and android.content.pm.ApplicationInfo.FLAG_DEBUGGABLE) != 0

        /** Deletes the keys of pairings that were abandoned or cancelled (see
         *  [PairingSession.drainDiscarded]), with their computer if one was recorded. */
        fun discardAbandoned(ctx: Context) {
            for (id in pairing.drainDiscarded()) {
                Log.w(TAG, "pairing: discarding key $id")
                Hosts.remove(ctx, id)
                limiter.forget(id)
            }
        }

        /** The person said the computer reported the pairing: record it, as PENDING (trusted only
         *  once one of its requests is approved). False if there was nothing to confirm. */
        fun confirmPairing(ctx: Context): Boolean {
            val c = pairing.confirm() ?: return false
            val h = c.hostKey?.let { java.util.Base64.getEncoder().encodeToString(it) }
            Hosts.add(ctx, Host(c.id, c.label ?: "a computer", System.currentTimeMillis(), false, c.client, h,
                tailnet = c.tailnet, tailnetOwn = c.tailnetOwn))
            Log.i(TAG, "pairing: ${c.client} paired as ${c.id} (pending its first approval)")
            return true
        }

        /** Unpairs [id] (from the app's list of computers). */
        fun forget(ctx: Context, id: String) {
            Hosts.remove(ctx, id)
            limiter.forget(id)
        }

        /**
         * Creates both channels (idempotent). Called up front, not when the first
         * notification posts: until a channel exists the user cannot open its settings,
         * so the Do Not Disturb override could not be granted before the first sudo --
         * which then arrived silently.
         */
        fun ensureChannels(ctx: Context) {
            val nm = ctx.getSystemService(NotificationManager::class.java)
            for (id in listOf(CHANNEL_PERSISTENT, CHANNEL_APPROVAL, ApprovalAlert.CHANNEL_QUIET)) {
                val approval = id == CHANNEL_APPROVAL
                nm.createNotificationChannel(
                    NotificationChannel(
                        id,
                        ctx.getString(when (id) {
                            CHANNEL_APPROVAL -> R.string.channel_approval
                            ApprovalAlert.CHANNEL_QUIET -> R.string.channel_approval_quiet
                            else -> R.string.channel_listener
                        }),
                        if (approval) NotificationManager.IMPORTANCE_HIGH
                        else NotificationManager.IMPORTANCE_LOW
                    ).apply {
                        // Shown under each channel in system Settings, where the user decides
                        // what may interrupt them -- the one place a name alone is not enough.
                        description = ctx.getString(when (id) {
                            CHANNEL_APPROVAL -> R.string.channel_approval_desc
                            ApprovalAlert.CHANNEL_QUIET -> R.string.channel_approval_quiet_desc
                            else -> R.string.channel_listener_desc
                        })
                        if (approval) {
                            // One ding was missed while the phone was in a game. Ring tone and a
                            // long buzz; USAGE_NOTIFICATION_RINGTONE (never USAGE_ALARM), so silent
                            // mode and Do Not Disturb still decide whether it may be heard.
                            setSound(approvalTone(), AudioAttributes.Builder()
                                .setUsage(AudioAttributes.USAGE_NOTIFICATION_RINGTONE)
                                .setContentType(AudioAttributes.CONTENT_TYPE_SONIFICATION)
                                .build())
                            vibrationPattern = ApprovalAlert.VIBRATION
                            enableVibration(true)
                        } else if (id == ApprovalAlert.CHANNEL_QUIET) {
                            setSound(null, null)
                            enableVibration(false)
                        }
                    }
                )
            }
            // The one-ding channel: its sound is frozen, so it is replaced, not edited.
            nm.deleteNotificationChannel(ApprovalAlert.OLD_CHANNEL)
        }

        /** The default alarm tone, else the ringtone, else the default notification sound. */
        private fun approvalTone(): Uri? {
            val alarm = RingtoneManager.getDefaultUri(RingtoneManager.TYPE_ALARM)
            val ringtone = RingtoneManager.getDefaultUri(RingtoneManager.TYPE_RINGTONE)
            return when (ApprovalAlert.tone(alarm != null, ringtone != null)) {
                ApprovalAlert.Tone.ALARM -> alarm
                ApprovalAlert.Tone.RINGTONE -> ringtone
                ApprovalAlert.Tone.NOTIFICATION -> RingtoneManager.getDefaultUri(RingtoneManager.TYPE_NOTIFICATION)
            }
        }

        /** Whether the system lets this app raise a full-screen prompt (a permission the user can
         *  revoke on Android 14+; granted at install before that). */
        fun canFullScreen(ctx: Context): Boolean =
            Build.VERSION.SDK_INT < Build.VERSION_CODES.UPSIDE_DOWN_CAKE ||
                ctx.getSystemService(NotificationManager::class.java).canUseFullScreenIntent()

        /**
         * The approval screen is showing request [id]: stop the ringing but keep the notification
         * (the person may leave the app and come back to it). The service acts only if that
         * request is still the current, pending one.
         */
        fun quiet(ctx: Context, id: Long) {
            runCatching {
                ctx.startService(Intent(ctx, AgentService::class.java).setAction(ACTION_QUIET).putExtra(EXTRA_REQUEST, id))
            }
        }

        private fun changed() {
            runCatching { onChange?.invoke() }
        }
    }

    /**
     * One run of the accept loop. Stopping a listener (Away, or the service ending) flips
     * [live] and closes its socket; a later listener is a NEW object, so a slow-dying old
     * thread can never be mistaken for the current one or fight it for the port.
     */
    private inner class Listener : Thread("agent-accept") {
        @Volatile var live = true
        @Volatile var server: ServerSocket? = null

        init { isDaemon = true }

        override fun run() = acceptLoop(this)
    }

    private var listener: Listener? = null

    /** Away mode, as last read by [applyAway]: whether the socket is deliberately closed, and
     *  until when ([Away.NEVER] for until resumed). */
    private var away = false
    private var awayUntil = Away.OFF
    private val timer = Handler(Looper.getMainLooper())

    override fun onCreate() {
        super.onCreate()
        alive = true
        ensureChannels(this)
        Hosts.reconcile(this)
        loadAway()
        // A foreground service MUST show an ongoing notification (Android 8+) or the
        // OS kills the listener; there is no way around it without losing the
        // always-on property. Keep it quiet (LOW channel) and minimal: what it is.
        // Tapping opens the app.
        startForeground(NOTIF_ID, listenerNotification())
    }

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        when (intent?.action) {
            ACTION_DENY -> {
                // From the approval notification: reject without opening the app at all -- but only
                // the request that notification was about. A stale tap must not deny the next one.
                val p = current
                if (p != null && p.id == intent.getLongExtra(EXTRA_REQUEST, -1) &&
                    p.deny(Approval.How.DENIED_FROM_NOTIFICATION)
                ) {
                    Log.i(TAG, "denied from the notification")
                }
            }
            ACTION_QUIET -> {
                val p = current
                if (p != null && p.id == intent.getLongExtra(EXTRA_REQUEST, -1) && !p.isResolved) {
                    notifyApprovalNeeded(p, quiet = true)
                }
            }
            ACTION_RESUME -> AwayControl.clear(this)   // the ongoing notification's Resume button
        }
        // Every start, whatever its reason, re-reads Away: this is also how a reboot, an app
        // update and a restart after the process was killed come back in the state the user left.
        applyAway()
        return START_STICKY
    }

    /**
     * Brings the listener in line with the stored Away state: socket open, or deliberately
     * closed. Away can only close it. Closing denies a request that is waiting, since nothing
     * can answer it any more.
     */
    private fun applyAway() {
        timer.removeCallbacksAndMessages(null)
        loadAway()
        if (away) stopListening() else startListening()
        Log.i(TAG, if (away) "away: not listening" else "not away")
        // While awake, look again exactly when the timer ends; the alarm covers deep sleep.
        val end = awayUntil.takeIf { away && it != Away.NEVER }
        if (end != null) timer.postDelayed(::applyAway, (end - System.currentTimeMillis()).coerceAtLeast(0) + 50)
        mgr().notify(NOTIF_ID, listenerNotification())
        refreshTile()
        changed()
    }

    private fun loadAway() {
        val p = AwayControl.plan(this)
        away = p.away
        awayUntil = p.until
    }

    private fun startListening() {
        if (listener?.live == true) return
        listener = Listener().also { it.start() }
    }

    private fun stopListening() {
        val l = listener ?: return
        listener = null
        l.live = false
        runCatching { l.server?.close() }
        listening = false
        // Release a parked request now rather than leaving pam_rssh waiting out the full
        // approval window on a listener that no longer exists.
        current?.deny(Approval.How.CANCELLED)
    }

    /** Asks the Quick Settings tile to redraw if it is on screen. */
    private fun refreshTile() {
        runCatching { TileService.requestListeningState(this, ComponentName(this, AwayTileService::class.java)) }
    }

    override fun onDestroy() {
        alive = false
        timer.removeCallbacksAndMessages(null)
        stopListening()
        // (stopListening released a parked request.)
        changed()
        super.onDestroy()
    }

    override fun onBind(intent: Intent?): IBinder? = null

    // ------------------------------------------------------------------- accept

    private fun acceptLoop(l: Listener) {
        val srv = bind(l) ?: return
        listening = true
        changed()
        refreshTile()
        var acceptFailures = 0
        while (l.live) {
            try {
                srv.accept().use { s ->
                    acceptFailures = 0
                    handle(s, l)
                }
            } catch (e: Exception) {
                if (!l.live) break
                acceptFailures++
                Log.w(TAG, "connection ended: ${e.message}")
                // A single dropped connection is routine, but a run of immediate
                // failures (e.g. fd exhaustion) would otherwise spin accept() into a
                // busy loop and drain the battery -- so back off once it looks repeated.
                if (acceptFailures > 3) {
                    runCatching { Thread.sleep(1000L) }
                }
            }
        }
        // A listener that ended on its own (not stopped) is a dead one; a stopped one has
        // already said so, and must not overwrite its successor's state.
        if (l.live) {
            listening = false
            changed()
        }
    }

    /** Binds the listener, retrying until it works or [l] is stopped. */
    private fun bind(l: Listener): ServerSocket? {
        while (l.live) {
            try {
                // Wildcard (null address): dual-stack where the platform has IPv6, so IPv4
                // clients still connect (as IPv4-mapped addresses, which Java reports as
                // Inet4Address) and the computer can use the phone's stable IPv6 address.
                return ServerSocket(PORT, 4, null).also {
                    l.server = it
                    // Stopped while binding (Away began): do not leave the port open.
                    if (!l.live) { runCatching { it.close() }; return null }
                    Log.i(TAG, "listening on $PORT")
                }
            } catch (e: Exception) {
                Log.e(TAG, "cannot listen on $PORT, retrying: ${e.message}")
                runCatching { Thread.sleep(BIND_RETRY_MS) }
            }
        }
        return null
    }

    /** Who is on the other end of one connection, and where they reached us. */
    private class Conn(
        val id: Long, val client: String, val local: java.net.InetAddress, val localPort: Int,
        /** What it may do, by how it came in. */
        val reach: Reach,
    ) {
        /** This connection's secret exchange: one hello, at most one request. */
        val secret = SecretGate(reach)
    }

    private fun handle(s: Socket, l: Listener) {
        val client = Net.peerText(s.inetAddress)
        // Who may talk to us is enforced here, not just assumed. The socket binds every interface:
        // the peer must be on the Wi-Fi or Ethernet subnet the connection arrived on, or be the exact
        // tailnet address the person pinned for a computer (Net.admit). So neither the internet, a
        // carrier's network nor anything else on a VPN can post an approval prompt.
        val way = Net.admit(s.localAddress, s.inetAddress, Net.lanPrefixes(this), debuggable(this),
            { Net.vpnPrefixes(this) }, { Hosts.pins(Hosts.all(this), s.localAddress) })
        if (way == null) {
            Log.w(TAG, "refusing $client: not on this phone's Wi-Fi or Ethernet subnet, nor pinned")
            remember(Verdict.REFUSED, Refusal.OUTSIDE_LAN, null, "", client)
            return
        }
        val conn = Conn(connections.incrementAndGet(), client, s.localAddress, s.localPort, Reach(way, s.inetAddress, s.localAddress))
        val out = s.getOutputStream()
        val input = DeadlineInput(
            s, s.getInputStream(), SystemClock.elapsedRealtimeNanos() + CONNECTION_BUDGET_MS * 1_000_000
        )
        var frames = 0
        // ONE connection, MANY frames.
        //
        // pam_rssh keeps a single stream open and sends REQUEST_IDENTITIES followed by
        // SIGN_REQUEST over it (ssh_agent_auth.rs:63 reuses self.stream). Serving exactly
        // one frame and hanging up therefore broke EVERY real authentication, while still
        // passing any test client that opened a fresh connection per request -- which is
        // exactly what the earlier end-to-end check did, and why it looked like it worked.
        while (l.live) {
            if (++frames > MAX_FRAMES_PER_CONNECTION) {
                Log.w(TAG, "$client sent more than $MAX_FRAMES_PER_CONNECTION frames, closing")
                return
            }
            val frame = try {
                AgentProtocol.readFrame(input) ?: return   // clean EOF: client is done
            } catch (e: Exception) {
                Log.w(TAG, "read failed, closing: ${e.message}")
                return
            }
            try {
                val waited = serve(frame, out, conn)
                input.deadline += waited     // the user's time is not the client's budget
            } catch (e: Exception) {
                Log.w(TAG, "request failed: ${e.message}")
                // Fail closed with a proper protocol answer where possible. pam_rssh
                // treats a FAILURE frame and a bare EOF the same way (deny), but the
                // frame is what distinguishes "the agent said no" from "the agent
                // vanished" in its logs. Never a signature.
                runCatching { AgentProtocol.writeFrame(out, AgentProtocol.failure()) }
                return
            }
        }
    }

    /** Serves exactly one request frame. Throws IOException on malformed input.
     *  Returns how long (ns) it spent waiting on the user. */
    private fun serve(frame: ByteArray, out: java.io.OutputStream, conn: Conn): Long {
        val r = AgentProtocol.Reader(frame)
        val client = conn.client

        when (r.type()) {
            AgentProtocol.SSH2_AGENTC_REQUEST_IDENTITIES -> {
                val blobs = conn.reach.visible(Hosts.all(this)).mapNotNull { Keys.blob(Keys.aliasFor(it.id)) }
                AgentProtocol.writeFrame(out, AgentProtocol.identitiesAnswer(blobs, "sudostamp"))
                Log.i(TAG, "identities requested by $client (${blobs.size})")
            }

            AgentProtocol.SSH2_AGENTC_SIGN_REQUEST -> {
                r.skipType()
                val keyBlob = r.blob()          // which computer's key
                val data = r.blob()             // what to sign
                r.int32()                       // flags
                // Taken here, once, whatever happens next: a refused request consumes the
                // description too, so it can never wait for a later one. What the request
                // is for is advisory and must not change whether it is refused or approved.
                val seen = contextBox.take(client, SystemClock.elapsedRealtime())

                val host = Hosts.all(this).firstOrNull { Keys.blob(Keys.aliasFor(it.id))?.contentEquals(keyBlob) == true }
                val why = conn.reach.refusal(host) ?: AgentProtocol.refusalKind(host != null, data) ?: limiter.check(host!!.id)
                if (why != null) {
                    Log.w(TAG, "${AgentProtocol.refusal(host != null, data) ?: limiter.refusal(host!!.id) ?: why} (from $client)")
                    // Refused unprompted: the user never saw it, so the history is where it shows.
                    // No description on a refusal: it never reached the user, and anything on the
                    // LAN could otherwise write text into the history under a paired computer's name.
                    remember(Verdict.REFUSED, why, host?.id, host?.label ?: "", client)
                    AgentProtocol.writeFrame(out, AgentProtocol.failure())
                    return 0
                }
                host!!

                // Hand off to the Activity for a biometric. THIS is the gate.
                val p = Approval(
                    newRequestId(), Keys.newSigner(Keys.aliasFor(host.id)), data,
                    host.id, host.label, host.confirmed, client, System.currentTimeMillis(),
                    seen?.text, seen?.conflicted == true,
                    expectedFrom = Hosts.expectedFrom(host, client, conn.reach.tailnet), tailnet = conn.reach.tailnet,
                )
                val waitStart = SystemClock.elapsedRealtimeNanos()
                val der = askUser(p)
                remember(p.resolution.toVerdict(), null, host.id, host.label, client, p.context)
                val waited = SystemClock.elapsedRealtimeNanos() - waitStart
                if (der == null) {
                    limiter.unapproved(host.id, host.confirmed)
                    // Timeout, cancel, or any failure: deny. Never guess.
                    Log.w(TAG, "denied")
                    AgentProtocol.writeFrame(out, AgentProtocol.failure())
                    return waited
                }
                limiter.approved()
                AgentProtocol.writeFrame(out, AgentProtocol.signResponse(SshSig.signatureBlob(der)))
                Log.i(TAG, "signed via biometric for ${host.id}")
                if (Hosts.approvedFrom(this, host.id, client, conn.reach.tailnet)) Log.i(TAG, "${host.id} approved for the first time: trusted")
                return waited
            }

            AgentProtocol.SSH2_AGENTC_EXTENSION -> {
                r.skipType()
                val name = String(r.blob(), Charsets.US_ASCII)
                if (!conn.reach.allows(name)) {
                    // Before the pairing session sees it: a tailnet peer can neither pair nor
                    // interrupt a pairing.
                    Log.w(TAG, "refusing an extension over the tailnet from $client")
                    AgentProtocol.writeFrame(out, AgentProtocol.failure())
                    return 0
                }
                if (name == SecretProtocol.EXT_HELLO) {
                    AgentProtocol.writeFrame(out, secretHello(r, conn))
                    return 0
                }
                if (name == SecretProtocol.EXT_REQUEST) return secretRequest(r, out, conn)
                if (name == AgentProtocol.EXT_CONTEXT) {
                    // Not pairing: no pair(), no discardAbandoned. Stored for this client's next
                    // sign request; FAILURE (which an old phone also answers) when malformed.
                    val text = AgentProtocol.parseContext(r)
                    if (text != null) contextBox.put(client, text, SystemClock.elapsedRealtime())
                    AgentProtocol.writeFrame(out,
                        if (text != null) byteArrayOf(AgentProtocol.SSH2_AGENT_SUCCESS.toByte()) else AgentProtocol.failure())
                    return 0
                }
                AgentProtocol.writeFrame(out, pair(name, r, conn))
                discardAbandoned(this)
                changed()
            }

            else -> {
                // Unreachable from pam_rssh. Refuse rather than improvise.
                Log.w(TAG, "unsupported request type ${r.type()}")
                AgentProtocol.writeFrame(out, AgentProtocol.failure())
            }
        }
        return 0
    }

    /**
     * Parks [p] for the user and waits up to [APPROVAL_TIMEOUT_MS]: the DER signature, or null
     * for anything but an approval. The notification, the wake lock and the clean-up are the
     * same for sudo and for secrets.
     */
    private fun askUser(p: Approval): ByteArray? {
        current = p
        notifyApprovalNeeded(p)
        // Tell a foreground Activity right now. The notification alone is not
        // enough: it only reaches us if the user taps it, and an Activity that is
        // already visible will not get another onResume.
        changed()
        // Keep the CPU awake for the approval window, and only for it. A dozing
        // phone suspends between packets, and suspended time does not count
        // towards a Java timeout -- so with the screen off "60 s" stretched until
        // something woke the phone, and pam_rssh, which sets no timeout of its
        // own, held sudo hanging the whole time.
        val wake = (getSystemService(Context.POWER_SERVICE) as PowerManager)
            .newWakeLock(PowerManager.PARTIAL_WAKE_LOCK, "sudostamp:approval")
        wake.acquire(APPROVAL_TIMEOUT_MS + 5_000)
        return try {
            p.await(APPROVAL_TIMEOUT_MS)
        } finally {
            if (wake.isHeld) wake.release()
            // Resolved whichever way await ended, so a prompt still on screen is
            // told to come down rather than collect a fingerprint for nothing.
            p.deny(Approval.How.CANCELLED)
            synchronized(notifLock) {
                current = null
                quietedId = -1L
                resetNotification()
            }
            changed()
        }
    }

    // ------------------------------------------------------------------ secrets
    //
    // docs/design/secrets.md. Every refusal before the screen is a plain FAILURE, shown to
    // nobody, recorded in the history without the name or the reason.

    /** secret-hello: names a paired computer by its key K; answered with a fresh nonce Np. */
    private fun secretHello(r: AgentProtocol.Reader, conn: Conn): ByteArray {
        val hosts = Hosts.all(this)
        val v = conn.secret.hello(
            SecretProtocol.parseHello(r),
            { kb -> hosts.firstOrNull { Keys.blob(Keys.aliasFor(it.id))?.contentEquals(kb) == true } },
            limiter::check,
        )
        return when (v) {
            is SecretGate.Hello.Ok -> AgentProtocol.success(v.nonce)
            is SecretGate.Hello.Refused -> {
                Log.w(TAG, "secret: hello from ${conn.client} refused (${v.why})")
                remember(Verdict.REFUSED, v.why, v.host?.id, v.host?.label ?: "", conn.client, secret = "")
                AgentProtocol.failure()
            }
        }
    }

    /** secret-request: verified against H and this connection's Np, then put to the user. */
    private fun secretRequest(r: AgentProtocol.Reader, out: java.io.OutputStream, conn: Conn): Long {
        val client = conn.client
        val v = conn.secret.request(SecretProtocol.parseRequest(r)) { Keys.blob(Keys.aliasFor(it.id)) }
        if (v is SecretGate.Ask.Refused) {
            // Not counted against the computer: anything on the LAN can send this, and a
            // cooldown it could trigger would block that computer's real sudo.
            Log.w(TAG, "secret: request from $client refused (no hello, malformed or bad signature)")
            remember(Verdict.REFUSED, v.why, v.host?.id, v.host?.label ?: "", client, secret = "")
            AgentProtocol.writeFrame(out, AgentProtocol.failure())
            return 0
        }
        val (host, q, t) = (v as SecretGate.Ask.Ok).let { Triple(it.host, it.request, it.t) }
        // The pin again, as stored now: it may have been turned off since the hello.
        (conn.reach.refusal(Hosts.byId(this, host.id)) ?: limiter.check(host.id))?.let { why ->
            remember(Verdict.REFUSED, why, host.id, host.label, client, secret = "")
            AgentProtocol.writeFrame(out, AgentProtocol.failure())
            return 0
        }
        val p = Approval(
            newRequestId(), Keys.newSigner(Keys.aliasFor(host.id)), ByteArray(0),
            host.id, host.label, host.confirmed, client, System.currentTimeMillis(),
            context = q.why, secret = Approval.SecretAsk(q.name, t, q.pkR), tailnet = conn.reach.tailnet,
        )
        val waitStart = SystemClock.elapsedRealtimeNanos()
        val der = askUser(p)
        val a = p.answer
        val sent = der != null && a != null
        // The name and the reason only for a secret that was sent: the history is no place for
        // text a request that was turned away chose.
        remember(p.resolution.toVerdict(), null, host.id, host.label, client,
            if (sent) p.context else null, secret = if (sent) q.name else "")
        val waited = SystemClock.elapsedRealtimeNanos() - waitStart
        if (!sent) {
            limiter.unapproved(host.id, host.confirmed)
            AgentProtocol.writeFrame(out, AgentProtocol.failure())
            return waited
        }
        limiter.approved()
        AgentProtocol.writeFrame(out, SecretProtocol.answerFrame(a!!, der!!))
        Log.i(TAG, "secret sent to ${host.id}")
        if (Hosts.approvedFrom(this, host.id, client, conn.reach.tailnet)) Log.i(TAG, "${host.id} approved for the first time: trusted")
        return waited
    }

    /**
     * The pairing extensions (protocol in Pairing.kt). Every refusal is a plain FAILURE: the
     * computer learns nothing about why. No signing happens here -- the key is public.
     */
    private fun pair(name: String, r: AgentProtocol.Reader, conn: Conn): ByteArray {
        val client = conn.client
        return when (name) {
            Pairing.EXT_COMMIT -> {
                val label = r.blob()
                val dialled = Net.endpoint(conn.local, conn.localPort)
                val stable = Net.endpoint(Net.stable() ?: conn.local, PORT)
                val c = pairing.commit(client, conn.id, label, dialled, stable, ::newPairingKey)
                Log.i(TAG, if (c != null) "pairing: commit from $client" else "pairing: commit from $client refused")
                if (c != null) AgentProtocol.success(c) else AgentProtocol.failure()
            }
            Pairing.EXT_COMMIT_V4 -> {
                val label = Pairing.parseCommitV4(r)
                val dialled = Net.endpoint(conn.local, conn.localPort)
                val stable = Net.endpoint(Net.stable() ?: conn.local, PORT)
                val c = if (label != null) pairing.commitV4(client, conn.id, label, dialled, stable, ownTailnet(), ::newPairingKey)
                else { pairing.malformedCommit(); null }
                Log.i(TAG, if (c != null) "pairing: v4 commit from $client" else "pairing: v4 commit from $client refused")
                if (c != null) AgentProtocol.success(c) else AgentProtocol.failure()
            }
            Pairing.EXT_REVEAL_V4 -> {
                val v = pairing.revealV4(client, conn.id, Pairing.parseRevealV4(r))
                Log.i(TAG, if (v != null) "pairing: code shown for $client" else "pairing: v4 reveal from $client refused")
                if (v != null) AgentProtocol.success(v.keyBlob, v.phoneNonce, v.dialled, v.stable, v.tailnet!!) else AgentProtocol.failure()
            }
            Pairing.EXT_REVEAL, Pairing.EXT_REVEAL_V3 -> {
                val nh = r.blob()
                // A v3 reveal that is not exactly (Nh, H) ends the pairing, like a bad H does: refusing
                // it quietly would let someone in between push the computer back to v2 (no H).
                // runCatching: a missing H must end it too, not throw past pairing.reveal.
                val h = if (name == Pairing.EXT_REVEAL_V3) runCatching { r.blob() }.getOrNull()?.takeIf { r.atEnd() } ?: ByteArray(0) else null
                val v = if (h != null || r.atEnd()) pairing.reveal(client, conn.id, nh, h) else null
                Log.i(TAG, if (v != null) "pairing: code shown for $client" else "pairing: reveal from $client refused")
                if (v != null) AgentProtocol.success(v.keyBlob, v.phoneNonce, v.dialled, v.stable) else AgentProtocol.failure()
            }
            Pairing.EXT_DONE -> {
                val nh = r.blob()
                // Nothing is recorded yet: the person confirms on the phone (PairingSession.confirm).
                val id = pairing.done(client, nh)
                if (id != null) Log.i(TAG, "pairing: $client says the codes match; asking the person")
                if (id != null) AgentProtocol.success() else AgentProtocol.failure()
            }
            Pairing.EXT_QR_HELLO -> {
                // "Yes, I scanned you", proven, or nothing; no log line per probe.
                val tag = r.blob()
                val nq = r.blob()
                val h = pairing.qrHello(conn.id, tag, nq)
                if (h != null) AgentProtocol.success(h.connNonce, h.mac) else AgentProtocol.failure()
            }
            Pairing.EXT_QR_COMMIT, Pairing.EXT_QR_COMMIT_V2 -> {
                val nh = r.blob()
                val h = if (name == Pairing.EXT_QR_COMMIT_V2) r.blob() else null
                // Trailing bytes make the MAC fail INSIDE qrCommit, which spends this connection's hello
                // nonce: no second commit (e.g. a v1 one, without H) can follow on it.
                val mac = r.blob().takeIf { r.atEnd() } ?: ByteArray(0)
                val dialled = Net.endpoint(conn.local, conn.localPort)
                val stable = Net.endpoint(Net.stable() ?: conn.local, PORT)
                val v = pairing.qrCommit(client, conn.id, nh, mac, dialled, stable, ::newPairingKey, h)
                Log.i(TAG, if (v != null) "pairing: QR commit from $client" else "pairing: QR commit from $client refused")
                if (v != null) AgentProtocol.success(v.keyBlob, v.phoneNonce, v.dialled, v.stable, v.mac) else AgentProtocol.failure()
            }
            Pairing.EXT_QR_COMMIT_V4 -> {
                val dialled = Net.endpoint(conn.local, conn.localPort)
                val stable = Net.endpoint(Net.stable() ?: conn.local, PORT)
                val v = pairing.qrCommitV4(client, conn.id, Pairing.parseQrCommitV4(r), dialled, stable, ownTailnet(), ::newPairingKey)
                Log.i(TAG, if (v != null) "pairing: QR v4 commit from $client" else "pairing: QR v4 commit from $client refused")
                if (v != null) AgentProtocol.success(v.keyBlob, v.phoneNonce, v.dialled, v.stable, v.tailnet!!, v.mac) else AgentProtocol.failure()
            }
            Pairing.EXT_QR_DONE -> {
                val nh = r.blob()
                val mac = r.blob()
                val label = pairing.view().label ?: "a computer"
                // Asked before: once it is done, the person may finish it on the other thread.
                val asks = pairing.qrAsksPerson()
                val id = pairing.qrDone(client, conn.id, nh, mac)
                if (id != null && asks) {
                    Log.i(TAG, "pairing: $client proved the QR code; asking the person about its tailnet addresses")
                } else if (id != null) {
                    Hosts.add(this, Host(id, label, System.currentTimeMillis(), false, client, hostKeyText()))
                    Log.i(TAG, "pairing: $client paired by QR code as $id (pending its first approval)")
                }
                if (id != null) AgentProtocol.success() else AgentProtocol.failure()
            }
            Pairing.EXT_ATTEST -> {
                // Only the key this open pairing just made, to the computer that paired.
                val a = pairing.attestation(client)
                Log.i(TAG, if (a != null) "pairing: attestation sent to $client" else "pairing: attestation request from $client refused")
                if (a != null) AgentProtocol.attestAnswer(a.challenge, a.chain) else AgentProtocol.failure()
            }
            Pairing.EXT_COMMIT_V1 -> {
                Log.w(TAG, "pairing: $client speaks the pairing protocol of 1.3 or older; refused")
                pairing.olderProtocol(client)
                AgentProtocol.failure()
            }
            else -> AgentProtocol.failure()
        }
    }

    /** This phone's tailnet addresses, for the computer to dial when it is away from the LAN. */
    private fun ownTailnet(): ByteArray = Tailnet.encode(Tailnet.own(Net.vpnPrefixes(this)))

    /** The finished pairing's host key as [Host] stores it, or null (a v2 computer). */
    private fun hostKeyText(): String? =
        pairing.doneHostKey()?.let { java.util.Base64.getEncoder().encodeToString(it) }

    /** A new key for one computer, made while answering its commit (the commitment or MAC
     *  covers it), with its attestation for [challenge]; null if the Keystore cannot. */
    private fun newPairingKey(challenge: ByteArray): PairingSession.NewKey? {
        val id = Keys.newId()
        return try {
            val where = Keys.create(Keys.aliasFor(id), allowSoftware = debuggable(this), challenge)
            Log.i(TAG, "pairing: key $id created in $where")
            PairingSession.NewKey(
                id, Keys.blob(Keys.aliasFor(id))!!,
                PairingSession.Attestation(challenge, Keys.attestationChain(Keys.aliasFor(id))),
            )
        } catch (e: Exception) {
            Log.w(TAG, "pairing: cannot create a key: ${e.message}")
            runCatching { Keys.delete(Keys.aliasFor(id)) }
            null
        }
    }

    /**
     * Reads from [s] but never past [deadline] (elapsedRealtimeNanos): each read is given
     * only the time that is left. A plain soTimeout restarts on every byte, which is
     * exactly what a slow-drip client exploits.
     *
     * The clock counts time asleep. System.nanoTime does not: on a dozing phone the CPU
     * suspends between a drip client's packets, and a nanoTime budget let one hold the
     * worker for 45 s and counting -- found on the device, not by reading the code.
     */
    private class DeadlineInput(
        private val s: Socket,
        private val inner: InputStream,
        var deadline: Long,
    ) : InputStream() {
        private fun arm() {
            val leftMs = (deadline - SystemClock.elapsedRealtimeNanos()) / 1_000_000
            if (leftMs <= 0) throw SocketTimeoutException("connection budget spent")
            s.soTimeout = leftMs.coerceAtMost(Int.MAX_VALUE.toLong()).toInt()
        }

        override fun read(): Int {
            arm()
            return inner.read()
        }

        override fun read(b: ByteArray, off: Int, len: Int): Int {
            arm()
            return inner.read(b, off, len)
        }
    }

    // ------------------------------------------------------------------ notify

    /**
     * Posts (or re-posts, same id) the approval notification. [quiet] records that the approval
     * screen has shown [p]; the ring is chosen inside the lock, right before the post, from that
     * record, so an early quiet cannot be overwritten by the first, ringing post.
     */
    private fun notifyApprovalNeeded(p: Approval, quiet: Boolean = false) {
        // Check and post as one step: a post that lost the race to the end of its request (or to
        // the next request's own post) must not land at all. Building does no I/O of ours.
        synchronized(notifLock) {
            if (current !== p || p.isResolved) return
            if (quiet) quietedId = p.id
            mgr().notify(APPROVAL_NOTIF_ID, approvalNotification(p, ApprovalAlert.ring(pending = true, onScreen = quietedId == p.id)))
        }
    }

    private fun approvalNotification(p: Approval, ring: ApprovalAlert.Ring): Notification {
        // Both intents name THIS request. The tap opens the fingerprint prompt for it and for
        // nothing else; Deny rejects it and nothing else.
        val i = Intent(this, MainActivity::class.java)
            .addFlags(Intent.FLAG_ACTIVITY_NEW_TASK or Intent.FLAG_ACTIVITY_SINGLE_TOP)
            .putExtra(EXTRA_REQUEST, p.id)
        val pi = PendingIntent.getActivity(
            this, 0, i,
            PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE
        )
        val deny = PendingIntent.getService(
            this, 2, Intent(this, AgentService::class.java).setAction(ACTION_DENY).putExtra(EXTRA_REQUEST, p.id),
            PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE
        )
        // Separate ID and channel from the persistent notice: the foreground
        // notification must stay put, and the approval must be allowed to be loud.
        // No time in the text: the shade already shows when it arrived (setWhen below).
        // A secret request says only who asks: never the name or the reason (see below).
        val title = getString(if (p.secret != null) R.string.notif_secret_title else R.string.notif_approval_title,
            Ui.hostName(this, p.hostId, p.label))
        // An unexpected request should be one tap to reject, without opening anything.
        val denyAction = Notification.Action.Builder(
            Icon.createWithResource(this, R.drawable.ic_error), getString(R.string.deny), deny
        ).build()
        val generic = notificationBuilder(
            title,
            if (p.secret != null) getString(R.string.notif_secret_text)
            else getString(when (p.warning) {
                Approval.Warning.OTHER_ADDRESS -> R.string.notif_approval_text_other
                Approval.Warning.NEW_COMPUTER -> R.string.notif_approval_text_new
                else -> R.string.notif_approval_text
            }, p.client),
            ApprovalAlert.channel(ring), pi, denyAction,
            timeoutMs = (APPROVAL_TIMEOUT_MS - (System.currentTimeMillis() - p.arrivedAt)).coerceAtLeast(1_000L),
        )
        generic.setWhen(p.arrivedAt)
        // Never the description: a notification can show on a locked screen (whether it does is
        // the user's lock-screen setting, not ours), on a watch and to any notification listener.
        // The description is only on the approval screen, behind the tap.
        // CATEGORY_CALL: an interruption that waits to be answered, which is what this is.
        // CATEGORY_ALARM is for clocks and timers, and some systems treat it as one.
        generic.setCategory(Notification.CATEGORY_CALL)
        // Over the lock screen as a call-style prompt. It carries EXTRA_REQUEST, so MainActivity's
        // keyguard rule applies (only that pending request). Never for a secret: that is not shown
        // over the lock screen, it only rings. Never on the quiet re-post.
        if (ring == ApprovalAlert.Ring.INSISTENT &&
            ApprovalAlert.fullScreen(p.secret != null, canFullScreen(this))) {
            // The full-screen launch is NOT the tap: its own request code and a marker extra, so the
            // activity shows the request and waits for a tap on Approve rather than opening the
            // fingerprint prompt for a phone that only woke in a pocket.
            generic.setFullScreenIntent(PendingIntent.getActivity(
                this, 3, Intent(i).putExtra(EXTRA_FULL_SCREEN, true),
                PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE
            ), true)
        }
        val notification = generic.build()
        // Sound and vibration repeat until the notification is cancelled, which askUser does on
        // approve, deny, timeout and cancel.
        if (ApprovalAlert.insistent(ring)) notification.flags = notification.flags or Notification.FLAG_INSISTENT
        return notification
    }

    /**
     * The ongoing notice: "ready", or, in Away mode, that sudo is on the password until a time
     * or until resumed, with a Resume button. Both on the quiet channel.
     */
    private fun listenerNotification(): Notification {
        val open = PendingIntent.getActivity(
            this, 1,
            Intent(this, MainActivity::class.java)
                .addFlags(Intent.FLAG_ACTIVITY_NEW_TASK or Intent.FLAG_ACTIVITY_SINGLE_TOP),
            PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE
        )
        if (!away) return buildNotification(getString(R.string.notif_listener_title), null, CHANNEL_PERSISTENT, open)
        val resume = PendingIntent.getService(
            this, 4, Intent(this, AgentService::class.java).setAction(ACTION_RESUME),
            PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE
        )
        val text = if (awayUntil == Away.NEVER) getString(R.string.notif_away_text_never)
        else getString(R.string.notif_away_text, android.text.format.DateFormat.getTimeFormat(this).format(awayUntil))
        return buildNotification(
            getString(R.string.notif_away_title), text, CHANNEL_PERSISTENT, open,
            Notification.Action.Builder(
                Icon.createWithResource(this, R.drawable.ic_play_arrow), getString(R.string.resume), resume
            ).build()
        )
    }

    /** Records one decision in the history (best-effort: never on the request's critical path). */
    private fun remember(
        verdict: Verdict, refusal: Refusal?, hostId: String?, label: String, peer: String, command: String? = null,
        secret: String? = null,
    ) {
        runCatching {
            HistoryStore.get(this).record(HistoryEntry(
                System.currentTimeMillis(), verdict, refusal, hostId, label, peer,
                // A secret's reason is kept as sent (scrubbed); describeContext reads sudo's form.
                command = if (secret != null) command else command?.let(::describeContext),
                secret = secret,
            ))
        }.onFailure { Log.w(TAG, "history: ${it.message}") }
        changed()
    }

    private fun resetNotification() {
        mgr().cancel(APPROVAL_NOTIF_ID)
    }

    private fun buildNotification(
        title: String,
        text: String?,
        channelId: String,
        pi: PendingIntent? = null,
        vararg actions: Notification.Action
    ): Notification = notificationBuilder(title, text, channelId, pi, *actions).build()

    private fun notificationBuilder(
        title: String,
        text: String?,
        channelId: String,
        pi: PendingIntent? = null,
        vararg actions: Notification.Action,
        timeoutMs: Long = APPROVAL_TIMEOUT_MS,
    ): Notification.Builder {
        val important = channelId != CHANNEL_PERSISTENT
        val b = Notification.Builder(this, channelId)
        b.setContentTitle(title)
            .setSmallIcon(R.drawable.ic_stat_notify)
            // No large icon: it only repeated the small icon, which the accent already
            // tints, and took room from the requesting host.
            // Both channels are ongoing: the listener is permanent, and an approval
            // must persist in the shade until it is resolved (tapped, denied, or timed
            // out) rather than being swiped away or dismissed early.
            .setOngoing(true)
            // Only the approval shows its timestamp; the listener has no meaningful time.
            .setShowWhen(important)
            // The accent tints the small icon and actions in the shade: the one colour that
            // says "SudoStamp" at a glance among other notifications.
            .setColor(Ui.ACCENT)
            // Each notification its own group. Ungrouped, the system auto-groups an app's
            // notifications under one summary, and the approval ended up folded beneath the
            // quiet "listening" notice instead of popping up on its own.
            .setGroup(channelId)
        if (text != null) b.setContentText(text)
        if (important) {
            b.setWhen(System.currentTimeMillis())
            // Belt and braces: the service cancels it on resolution, but a notification
            // must never outlive the request it is asking about.
            b.setTimeoutAfter(timeoutMs)
        }
        if (pi != null) b.setContentIntent(pi)
        actions.forEach { b.addAction(it) }
        return b
    }

    private fun mgr() = getSystemService(Context.NOTIFICATION_SERVICE) as NotificationManager
}
