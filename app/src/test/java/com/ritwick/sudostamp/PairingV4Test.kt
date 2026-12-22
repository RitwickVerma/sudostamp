package com.ritwick.sudostamp

import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.ByteArrayOutputStream
import java.net.InetAddress

/**
 * Pairing v4: the computer's tailnet addresses Th and the phone's Tp, inside the transcript in both
 * modes; everything malformed ends the pairing; and the opt-in that decides whether Th is kept.
 * Vectors from tools/pair.py (test_pair.py, ProtocolV4).
 */
class PairingV4Test {

    private fun hex(s: String) = ByteArray(s.length / 2) { s.substring(it * 2, it * 2 + 2).toInt(16).toByte() }
    private fun ip(s: String) = InetAddress.getByName(s)

    private val key = hex(
        "0000001365636473612d736861322d6e69737470323536000000086e6973747032353600000041" +
            "040102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20" +
            "2122232425262728292a2b2c2d2e2f303132333435363738393a3b3c3d3e3f40"
    )
    private val np = ByteArray(32) { it.toByte() }
    private val nh = ByteArray(32) { (it + 32).toByte() }
    private val nc = ByteArray(32) { (it + 64).toByte() }
    private val nq = ByteArray(32) { (it + 128).toByte() }
    private val secret = ByteArray(16) { (it + 100).toByte() }
    private val dialled = hex("00000000000000000000ffffc0a801141e61")
    private val stable = hex("fd6c5c9300231f7e445b9bfffe36628a1e61")
    private val h = hex("04b80a6328f448a8796d12339d9c16f4f7c057ba2c7684b396f55b7b95ae6d933c4e308f4b1237f4d7d3798f8c1a834debefacfb70c020e5b2c970916b667e85a8")
    private val none = ByteArray(0)

    private val hostAddrs = listOf(ip("100.64.0.10"), ip("fd7a:115c:a1e0::10"))
    private val th = Tailnet.encode(hostAddrs)
    private val tp = Tailnet.encode(listOf(ip("100.64.0.20"), ip("fd7a:115c:a1e0::20")))
    private val otherT = Tailnet.encode(listOf(ip("100.64.0.11"), ip("fd7a:115c:a1e0::10")))

    @Test
    fun `the v4 derivations match the Python implementation`() {
        assertArrayEquals(hex("aacd0beb6ae03a37ac2c17e6be521e04e1022a605c63906de3b23fe7e10c0f41"), Pairing.commitmentV4(key, np, dialled, stable, tp))
        assertArrayEquals(hex("96d3e2aca4bbf0423ec9f83c56c45315ac1f5d18c7e388ae43d6203b6101c918"), Pairing.commitmentV4(key, np, dialled, stable, none))
        assertEquals("029614", Pairing.codeV4(key, np, nh, dialled, stable, h, th, tp))
        assertEquals("099822", Pairing.codeV4(key, np, nh, dialled, stable, none, th, none))
        assertEquals("144655", Pairing.codeV4(key, np, nh, dialled, stable, h, none, none))
        assertArrayEquals(hex("19d39d6e2e68b8a97b1513836de201d81ffd9ecc2ecf88dd33d0e5ef23b47fcf"), Pairing.qrCommitMacV4(secret, nh, nc, dialled, h, th))
        assertArrayEquals(hex("6b9ec8d47487602115327f172fafdead9862dd33af777bc16fa5b7864e81fe73"), Pairing.qrPhoneMacV4(secret, nh, nc, key, np, dialled, stable, tp))
    }

    @Test
    fun `a substituted Th or Tp changes the commitment, the code and the MACs`() {
        assertFalse(Pairing.commitmentV4(key, np, dialled, stable, tp).contentEquals(Pairing.commitmentV4(key, np, dialled, stable, otherT)))
        assertNotEquals(Pairing.codeV4(key, np, nh, dialled, stable, h, th, tp), Pairing.codeV4(key, np, nh, dialled, stable, h, otherT, tp))
        assertNotEquals(Pairing.codeV4(key, np, nh, dialled, stable, h, th, tp), Pairing.codeV4(key, np, nh, dialled, stable, h, th, otherT))
        assertNotEquals("swapped roles", Pairing.codeV4(key, np, nh, dialled, stable, h, th, tp), Pairing.codeV4(key, np, nh, dialled, stable, h, tp, th))
        assertFalse(Pairing.qrCommitMacV4(secret, nh, nc, dialled, h, th).contentEquals(Pairing.qrCommitMacV4(secret, nh, nc, dialled, h, otherT)))
        assertFalse(Pairing.qrPhoneMacV4(secret, nh, nc, key, np, dialled, stable, tp).contentEquals(Pairing.qrPhoneMacV4(secret, nh, nc, key, np, dialled, stable, otherT)))
        // Domain separation: with nothing in the new fields, v4 is still not v3 or v2.
        assertFalse(Pairing.commitmentV4(key, np, dialled, stable, none).contentEquals(Pairing.commitment(key, np, dialled, stable)))
        assertNotEquals(Pairing.codeV4(key, np, nh, dialled, stable, h, none, none), Pairing.code(key, np, nh, dialled, stable, h))
    }

    // ------------------------------------------------------------- the messages

    private fun reader(vararg s: ByteArray, tail: ByteArray = none) = AgentProtocol.Reader(
        ByteArrayOutputStream().apply { write(27); s.forEach { write(Fuzz.str(it)) }; write(tail) }.toByteArray()).also { it.skipType() }

    @Test
    fun `v4 messages are exactly their strings`() {
        assertArrayEquals(th, Pairing.parseRevealV4(reader(nh, h, th))!!.tailnet)
        assertArrayEquals(nc, Pairing.parseQrCommitV4(reader(nh, h, th, nc))!!.mac)
        assertArrayEquals(nh, Pairing.parseCommitV4(reader(nh)))
        for (r in listOf(reader(nh, h), reader(nh, h, th, tail = byteArrayOf(0)), reader(nh, h, th, none), reader(nh, h, tail = Fuzz.u32(9)), reader()))
            assertNull(Pairing.parseRevealV4(r))
        for (r in listOf(reader(nh, h, th), reader(nh, h, th, nc, tail = byteArrayOf(0)), reader(nh, h, th, nc, none)))
            assertNull(Pairing.parseQrCommitV4(r))
        for (r in listOf(reader(), reader(nh, none), reader(nh, tail = byteArrayOf(1)))) assertNull(Pairing.parseCommitV4(r))
    }

    // ------------------------------------------------------------- code mode

    private var t = 0L
    private var made = 0
    private fun session() = PairingSession({ t }, { n -> ByteArray(n) { it.toByte() } })
    private val newKey = { _: ByteArray -> PairingSession.NewKey("%016x".format(++made), key) }
    private fun committed(tp: ByteArray? = this.tp) = session().apply {
        arm()
        if (tp == null) commit("192.0.2.2", 1, "box".toByteArray(), dialled, stable, newKey)!!
        else commitV4("192.0.2.2", 1, "box".toByteArray(), dialled, stable, tp, newKey)!!
    }
    private fun msg(nh: ByteArray = this.nh, h: ByteArray = this.h, th: ByteArray = this.th) = Pairing.RevealV4(nh, h, th)
    private fun codeShown(th: ByteArray = this.th) = committed().apply { revealV4("192.0.2.2", 1, msg(th = th))!! }

    @Test
    fun `one honest v4 pairing - the commitment opens and the code covers both address sets`() {
        val p = session()
        p.arm()
        val c = p.commitV4("192.0.2.2", 1, "box".toByteArray(), dialled, stable, tp, newKey)!!
        val v = p.revealV4("192.0.2.2", 1, msg())!!
        assertArrayEquals(tp, v.tailnet)
        assertArrayEquals(Pairing.commitmentV4(v.keyBlob, v.phoneNonce, v.dialled, v.stable, v.tailnet!!), c)
        assertEquals(Pairing.codeV4(key, v.phoneNonce, nh, dialled, stable, h, th, tp), p.view().code)
        assertEquals(hostAddrs, p.view().tailnet)
        p.done("192.0.2.2", nh)!!
        assertArrayEquals(h, p.confirm()!!.hostKey)
    }

    @Test
    fun `a computer without a host key pairs v4 with an empty one`() {
        val p = committed()
        p.revealV4("192.0.2.2", 1, msg(h = none))!!
        p.done("192.0.2.2", nh)!!
        assertNull(p.confirm()!!.hostKey)
    }

    private fun assertEnded(why: String, p: PairingSession) {
        assertEquals(why, PairingSession.State.INTERRUPTED, p.view().state)
        assertEquals(why, 1, p.drainDiscarded().size)
        assertNull("$why: no older reveal after it", p.reveal("192.0.2.2", 1, nh))
        assertNull(why, p.confirm())
    }

    @Test
    fun `every malformed v4 reveal ends the pairing and its key goes`() {
        val v4 = Fuzz.str(ip("100.64.0.10").address)
        val bad = mapOf(
            "unparsable" to null, "short nonce" to msg(nh = ByteArray(31)), "bad host key" to msg(h = h.copyOf(64)),
            "out of range" to msg(th = Fuzz.str(ip("192.0.2.9").address)), "two of a family" to msg(th = v4 + v4),
            "trailing" to msg(th = th + 0), "wrong length" to msg(th = Fuzz.str(ByteArray(5))), "IPv6 first" to msg(th = th.copyOfRange(8, 28) + v4),
        )
        for ((why, m) in bad) {
            val p = committed()
            assertNull(why, p.revealV4("192.0.2.2", 1, m))
            assertEnded(why, p)
        }
        val elsewhere = committed()
        assertNull(elsewhere.revealV4("192.0.2.2", 2, msg()))
        assertEnded("another connection", elsewhere)
    }

    @Test
    fun `versions never mix within a pairing`() {
        for (host in listOf(null, h)) {
            val down = committed()
            assertNull(down.reveal("192.0.2.2", 1, nh, host))
            assertEnded("an older reveal after a v4 commit", down)
        }
        val up = committed(tp = null)
        assertNull(up.revealV4("192.0.2.2", 1, msg()))
        assertEnded("a v4 reveal after an older commit", up)
    }

    @Test
    fun `a malformed v4 commit ends an armed pairing, and touches nothing else`() {
        val p = session()
        p.malformedCommit()
        assertEquals(PairingSession.State.IDLE, p.view().state)
        p.arm()
        p.malformedCommit()
        assertEquals(PairingSession.State.INTERRUPTED, p.view().state)
        val q = qrArmed()
        q.malformedCommit()
        assertEquals("not without the secret", PairingSession.State.WAITING, q.view().state)
    }

    // ------------------------------------------------------------- the opt-in

    @Test
    fun `the addresses are off unless turned on, and counted when the pairing finishes`() {
        val off = codeShown()
        assertFalse(off.view().tailnetOn)
        off.done("192.0.2.2", nh)!!
        assertEquals(emptyList<InetAddress>(), off.confirm()!!.tailnet)

        val on = codeShown()
        assertTrue(on.acceptTailnet(on.tailnetTicket()!!))
        assertTrue(on.view().tailnetOn)
        on.done("192.0.2.2", nh)!!
        assertEquals(hostAddrs, on.confirm()!!.tailnet)

        val changed = codeShown()
        changed.acceptTailnet(changed.tailnetTicket()!!)
        changed.done("192.0.2.2", nh)!!
        changed.declineTailnet()
        assertEquals("off again before the yes", emptyList<InetAddress>(), changed.confirm()!!.tailnet)
    }

    @Test
    fun `a fingerprint counts only for the pairing it was asked for, and only while it is open`() {
        val p = codeShown()
        val old = p.tailnetTicket()!!
        p.arm()
        assertFalse("the pairing it was for is gone", p.acceptTailnet(old))
        p.commitV4("192.0.2.2", 2, "box".toByteArray(), dialled, stable, tp, newKey)!!
        p.revealV4("192.0.2.2", 2, msg())!!
        assertFalse("another pairing", p.acceptTailnet(old))
        assertFalse(p.view().tailnetOn)
        val now = p.tailnetTicket()!!
        p.done("192.0.2.2", nh)!!
        p.confirm()!!
        assertFalse("finished: too late", p.acceptTailnet(now))
        assertNull(p.tailnetTicket())
    }

    @Test
    fun `a yes for one computer never carries over to the next`() {
        // Without a clean start, the next computer would be served over the tailnet unasked.
        val p = codeShown()
        p.acceptTailnet(p.tailnetTicket()!!)
        p.done("192.0.2.2", nh)!!
        p.confirm()!!
        p.arm()
        p.commitV4("192.0.2.3", 2, "next".toByteArray(), dialled, stable, tp, newKey)!!
        p.revealV4("192.0.2.3", 2, msg(th = otherT))!!
        assertFalse(p.view().tailnetOn)
        p.done("192.0.2.3", nh)!!
        assertEquals(emptyList<InetAddress>(), p.confirm()!!.tailnet)
        // Nor do the addresses: a computer that offers none has none, in either older version.
        p.arm()
        p.commit("192.0.2.4", 3, "older".toByteArray(), dialled, stable, newKey)!!
        assertNotNull("the older reveal is not taken for a downgrade", p.reveal("192.0.2.4", 3, nh, h))
        assertEquals(emptyList<InetAddress>(), p.view().tailnet)
    }

    @Test
    fun `this phone's own addresses are kept with the computer's, or neither is`() {
        val own = listOf(ip("100.64.0.20"), ip("fd7a:115c:a1e0::20"))
        val on = codeShown()
        on.acceptTailnet(on.tailnetTicket()!!)
        on.done("192.0.2.2", nh)!!
        assertEquals(own, on.confirm()!!.tailnetOwn)
        val off = codeShown()
        off.done("192.0.2.2", nh)!!
        assertEquals(emptyList<InetAddress>(), off.confirm()!!.tailnetOwn)

        val qr = qrArmed()
        qr.qr()!!
        qr.qrFinish()!!
        qr.acceptTailnet(qr.tailnetTicket()!!)
        assertEquals(own, qr.confirm()!!.tailnetOwn)
    }

    @Test
    fun `a phone on no tailnet does not ask about addresses it could never serve`() {
        val p = committed(tp = none)
        p.revealV4("192.0.2.2", 1, msg())!!
        assertNull(p.tailnetTicket())
        assertEquals(emptyList<InetAddress>(), p.view().tailnet)
        assertEquals("the code still covers what was sent", Pairing.codeV4(key, np, nh, dialled, stable, h, th, none), p.view().code)

        val q = qrArmed()
        q.qr(tp = none)!!
        assertFalse(q.qrAsksPerson())
        assertNotNull(q.qrFinish())
        assertEquals(PairingSession.State.DONE, q.view().state)
    }

    @Test
    fun `with no addresses offered there is nothing to turn on`() {
        val p = codeShown(th = none)
        assertNull(p.tailnetTicket())
        assertEquals(emptyList<InetAddress>(), p.view().tailnet)
        p.done("192.0.2.2", nh)!!
        assertEquals(emptyList<InetAddress>(), p.confirm()!!.tailnet)
        val v3 = committed(tp = null).apply { reveal("192.0.2.2", 1, nh, h)!! }
        assertNull(v3.tailnetTicket())
    }

    // ------------------------------------------------------------- QR mode

    private fun qrArmed() = session().apply { armQr(secret, "box") }
    private fun PairingSession.qr(conn: Long = 1, th: ByteArray = this@PairingV4Test.th, h: ByteArray = this@PairingV4Test.h,
                                  sent: ByteArray = th, n: ByteArray = nh, tp: ByteArray = this@PairingV4Test.tp): PairingSession.QrReply? {
        val c = qrHello(conn, Pairing.qrHello(secret), nq)!!.connNonce
        return qrCommitV4("192.0.2.2", conn, Pairing.QrCommitV4(n, h, sent, Pairing.qrCommitMacV4(secret, n, c, dialled, h, th)),
            dialled, stable, tp, newKey)
    }
    private fun PairingSession.qrFinish() = qrDone("192.0.2.2", 1, nh, Pairing.qrDoneMac(secret, nh, key))

    @Test
    fun `a QR pairing with addresses waits for the person, one without does not`() {
        val p = qrArmed()
        val r = p.qr()!!
        assertArrayEquals(tp, r.tailnet)
        assertArrayEquals(Pairing.qrPhoneMacV4(secret, nh, np, key, r.phoneNonce, dialled, stable, tp), r.mac)
        assertTrue(p.qrAsksPerson())
        assertNotNull(p.qrFinish())
        assertEquals(PairingSession.State.CONFIRM, p.view().state)
        assertTrue(p.acceptTailnet(p.tailnetTicket()!!))
        val c = p.confirm()!!
        assertEquals(hostAddrs, c.tailnet)
        assertArrayEquals(h, c.hostKey)
        assertEquals("box", c.label)

        val q = qrArmed()
        q.qr(th = none)!!
        assertFalse(q.qrAsksPerson())
        q.qrFinish()!!
        assertEquals(PairingSession.State.DONE, q.view().state)
    }

    @Test
    fun `left at the question, a QR pairing keeps nothing, and a second holder of the secret stops it`() {
        val p = qrArmed()
        p.qr()!!; p.qrFinish()!!
        p.disarm()
        assertEquals(1, p.drainDiscarded().size)

        val q = qrArmed()
        q.qr()!!; q.qrFinish()!!
        assertNull(q.qr(conn = 9))
        assertEquals(PairingSession.State.INTERRUPTED, q.view().state)
        assertEquals(1, q.drainDiscarded().size)
    }

    @Test
    fun `without a valid MAC a v4 commit changes nothing, and the connection's nonce is spent`() {
        val p = qrArmed()
        assertNull("a swapped Th", p.qr(sent = otherT))
        assertEquals(PairingSession.State.WAITING, p.view().state)
        assertNull("no older commit after it", p.qrCommit("192.0.2.2", 1, nh, Pairing.qrCommitMac(secret, nh, np, dialled), dialled, stable, newKey))
        p.qrHello(2, Pairing.qrHello(secret), nq)!!
        assertNull("unparsable", p.qrCommitV4("192.0.2.2", 2, null, dialled, stable, tp, newKey))
        assertNull(p.qrCommit("192.0.2.2", 2, nh, Pairing.qrCommitMac(secret, nh, np, dialled), dialled, stable, newKey))
        assertEquals(PairingSession.State.WAITING, p.view().state)
        assertEquals(0, made)
    }

    @Test
    fun `a malformed v4 commit that proves the secret ends the pairing before a key is made`() {
        for (go in listOf<PairingSession.() -> Any?>({ qr(th = th + 0) }, { qr(th = Fuzz.str(ip("192.0.2.9").address)) },
                { qr(h = h.copyOf(64)) }, { qr(n = ByteArray(31)) })) {
            val p = qrArmed()
            assertNull(p.go())
            assertEquals(PairingSession.State.INTERRUPTED, p.view().state)
        }
        assertEquals(0, made)
    }
}
