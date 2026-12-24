package com.ritwick.sudostamp

import java.security.Signature
import java.util.concurrent.CompletableFuture
import java.util.concurrent.TimeUnit
import java.util.concurrent.TimeoutException

/**
 * One sign request waiting on the user. It resolves EXACTLY ONCE: approved with a
 * signature, or denied. The first resolution wins and every later one is refused.
 *
 * WHY ONCE: the listener thread gives up after a timeout while the biometric prompt can
 * still be on screen. With separate "approved" and "signature" flags, a fingerprint that
 * landed after the timeout set them anyway -- the app flashed "Approved" and closed while
 * the agent had already answered FAILURE and sudo was denied. A single atomic outcome
 * makes "the agent sent this signature" and "the UI says approved" the same fact.
 */
class Approval(
    /** Unique per request: the notification's buttons name the request they were posted for. */
    val id: Long,
    val signer: Signature,
    val data: ByteArray,
    /** The paired computer whose key is asked for: its id and name ([Host]). */
    val hostId: String,
    val label: String,
    /** False while that computer has never had a request approved: flagged on screen. */
    val trusted: Boolean,
    /** Remote address that asked. Shown under the name, for the record. */
    val client: String,
    /** When the request arrived (epoch ms). */
    val arrivedAt: Long,
    /** What the computer said this sudo is for ([ContextBox]); null when it said nothing or
     *  said two different things. ADVISORY: nothing about approving may depend on it. */
    val context: String? = null,
    /** The computer sent two different descriptions for this request: shown as a warning. */
    val contextConflicted: Boolean = false,
    /** Set for a secret request (`sudostamp input`): what is asked for and what the answer is
     *  bound to. Null for sudo. [context] then holds the request's reason. */
    val secret: SecretAsk? = null,
    /** Set when [client] is not an address this computer is known by ([Hosts.expectedFrom]):
     *  the address it is known by, shown in the warning. */
    val expectedFrom: String? = null,
    /** It came in as a pinned tailnet peer ([Net.Way.TAILNET]): the screen says so. */
    val tailnet: Boolean = false,
) {
    /** What the approval screen warns about, most serious first; null for none. */
    enum class Warning { LEGACY, OTHER_ADDRESS, NEW_COMPUTER }

    val warning: Warning? get() = when {
        hostId == Hosts.LEGACY_ID -> Warning.LEGACY
        expectedFrom != null -> Warning.OTHER_ADDRESS
        !trusted -> Warning.NEW_COMPUTER
        else -> null
    }

    /** A verified secret request: [name] and the transcript T it was signed over. */
    class SecretAsk(val name: String, val transcript: ByteArray, val pkR: ByteArray)

    /** How a request ended, for the history. Resolving is still once: only the first counts. */
    enum class How { APPROVED, DENIED_IN_APP, DENIED_FROM_NOTIFICATION, TIMED_OUT, CANCELLED }

    private class Result(val signature: ByteArray?, val how: How, val answer: SecretProtocol.Answer? = null)

    private val outcome = CompletableFuture<Result>()

    /** Delivers [signatureDer]. False if the request was already resolved: the signature
     *  then goes nowhere, and the caller must not claim success. */
    fun approve(signatureDer: ByteArray, answer: SecretProtocol.Answer? = null): Boolean {
        // A secret request is answered with its sealed value or not at all; sudo never carries one.
        require((answer != null) == (secret != null))
        return outcome.complete(Result(signatureDer, How.APPROVED, answer))
    }

    /** The sealed answer [approve] delivered for a secret request, else null. */
    val answer: SecretProtocol.Answer? get() = outcome.getNow(null)?.answer

    /** Denies. False if the request was already resolved. [how] says who, for the history. */
    fun deny(how: How = How.DENIED_IN_APP): Boolean {
        require(how != How.APPROVED)
        return outcome.complete(Result(null, how))
    }

    val isResolved: Boolean get() = outcome.isDone

    /** How it ended, or null while it is still waiting. */
    val resolution: How? get() = outcome.getNow(null)?.how

    /**
     * Blocks up to [timeoutMs] for the user. Returns the DER signature, or null for a
     * denial, timeout or interrupt. A timeout first resolves the request as denied, so a
     * fingerprint arriving a moment later is refused by [approve] -- and one that won the
     * race just before is honoured, because its signature is what getNow returns.
     */
    fun await(timeoutMs: Long): ByteArray? {
        var how = How.TIMED_OUT
        try {
            return outcome.get(timeoutMs, TimeUnit.MILLISECONDS).signature
        } catch (e: TimeoutException) {
            // fall through: deny, unless the user beat us to it
        } catch (e: InterruptedException) {
            Thread.currentThread().interrupt()
            how = How.CANCELLED
        }
        deny(how)
        return outcome.getNow(null)?.signature
    }
}
