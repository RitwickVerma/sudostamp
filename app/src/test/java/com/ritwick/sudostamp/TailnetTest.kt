package com.ritwick.sudostamp

import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import org.junit.Test
import java.net.InetAddress

/** The tailnet ranges and the one encoding of a device's addresses (tools/pair.py has the same
 *  vectors: test_pair.py, ProtocolV4). */
class TailnetTest {

    private fun hex(s: String) = ByteArray(s.length / 2) { s.substring(it * 2, it * 2 + 2).toInt(16).toByte() }
    private fun ip(s: String) = InetAddress.getByName(s)
    private fun str(s: String) = Fuzz.str(ip(s).address)

    private val both = hex("000000046440000a00000010fd7a115ca1e000000000000000000010")

    @Test
    fun `only the tailnet ranges count, to the bit`() {
        for (a in listOf("100.64.0.0", "100.127.255.255", "fd7a:115c:a1e0::", "fd7a:115c:a1e0:ffff:ffff:ffff:ffff:ffff"))
            assertTrue(a, Tailnet.inRange(ip(a)))
        for (a in listOf("100.63.255.255", "100.128.0.0", "101.64.0.1", "10.0.0.1", "192.168.1.1", "fd7a:115c:a1e1::1",
                "fd7a:115c:a1df:ffff::1", "fd7b:115c:a1e0::1", "fe80::1", "::1", "2001:db8::1"))
            assertFalse(a, Tailnet.inRange(ip(a)))
    }

    @Test
    fun `the encoding matches the Python one, whatever order the addresses come in`() {
        val v4 = ip("100.64.0.10"); val v6 = ip("fd7a:115c:a1e0::10")
        assertArrayEquals(both, Tailnet.encode(listOf(v4, v6)))
        assertArrayEquals(both, Tailnet.encode(listOf(v6, v4)))
        assertArrayEquals(ByteArray(0), Tailnet.encode(emptyList()))
        for (l in listOf(listOf(v4, v6), listOf(v4), listOf(v6), emptyList())) assertEquals(l, Tailnet.decode(Tailnet.encode(l)))
        for (bad in listOf(listOf(v4, ip("100.64.0.11")), listOf(ip("10.0.0.1")), listOf(v4, v4))) {
            try { Tailnet.encode(bad); fail("$bad") } catch (e: IllegalArgumentException) { }
        }
    }

    @Test
    fun `anything but the one encoding is refused`() {
        val v4 = str("100.64.0.10"); val v6 = str("fd7a:115c:a1e0::10")
        val bad = mapOf(
            "out of range" to str("10.0.0.1"), "out of range v6" to str("fd00::1"), "second out of range" to v4 + str("fd00::1"),
            "two IPv4" to v4 + str("100.64.0.11"), "the same twice" to v4 + v4, "two IPv6" to v6 + str("fd7a:115c:a1e0::11"),
            "IPv6 first" to v6 + v4, "trailing byte" to both + 0, "trailing empty string" to both + ByteArray(4),
            "cut short" to both.copyOf(both.size - 1), "a bare length" to hex("00000004"), "an empty string" to ByteArray(4),
            "three" to both + v6, "3 bytes" to hex("00000003644000"), "5 bytes" to hex("000000056440000a00"),
            "an IPv4-mapped IPv6 address" to hex("0000001000000000000000000000ffff6440000a"),
            "a huge length" to hex("ffffffff6440000a"), "a length with high bits" to hex("010000046440000a"),
        )
        for ((why, b) in bad) assertNull(why, Tailnet.decode(b))
    }

    @Test
    fun `decode agrees with a reference on any bytes`() {
        // The reference: the four shapes there are, by total length, compared to fixed layouts.
        fun v4ok(b: ByteArray, at: Int) = Fuzz.readU32(b, at) == 4 && b[at + 4].toInt() == 100 && (b[at + 5].toInt() and 0xFF) in 64..127
        fun v6ok(b: ByteArray, at: Int) = Fuzz.readU32(b, at) == 16 && Fuzz.readU32(b, at + 4) == 0xfd7a115c.toInt() &&
            b[at + 8] == 0xa1.toByte() && b[at + 9] == 0xe0.toByte()
        fun reference(b: ByteArray): Int = when {
            b.isEmpty() -> 0
            b.size == 8 && v4ok(b, 0) -> 1
            b.size == 20 && v6ok(b, 0) -> 1
            b.size == 28 && v4ok(b, 0) && v6ok(b, 8) -> 2
            else -> -1
        }
        var good = 0
        Fuzz.run("tailnet/decode", 61) { _, r ->
            val v4 = Fuzz.str(byteArrayOf(100, (64 + r.nextInt(64)).toByte()) + Fuzz.bytes(r, 2))
            val v6 = Fuzz.str(hex("fd7a115ca1e0") + Fuzz.bytes(r, 10))
            var b = listOf(ByteArray(0), v4, v6, v4 + v6, v6 + v4, v4 + v4)[r.nextInt(6)]
            when (r.nextInt(6)) {
                0 -> if (b.isNotEmpty()) b = b.copyOf().also { val i = r.nextInt(it.size); it[i] = (it[i].toInt() xor (1 shl r.nextInt(8))).toByte() }
                1 -> b = b.copyOf(r.nextInt(b.size + 1))
                2 -> b += Fuzz.bytes(r, 1 + r.nextInt(6))
                3 -> b = Fuzz.bytes(r, r.nextInt(32))
            }
            val got = Tailnet.decode(b)
            assertEquals(b.joinToString("") { "%02x".format(it) }, reference(b), got?.size ?: -1)
            if (got != null) { good++; assertArrayEquals("one encoding only", b, Tailnet.encode(got)) }
        }
        assertTrue("the generator must reach valid encodings", good > 0)
    }

    // ------------------------------------------------------------- what a connection may do

    private val own = listOf(ip("100.64.0.20"), ip("fd7a:115c:a1e0::20"))
    private val a = Host("aaaaaaaaaaaaaaaa", "a", 1L, true, "192.0.2.1", tailnet = listOf(ip("100.64.0.10")), tailnetOwn = own)
    private val b = Host("bbbbbbbbbbbbbbbb", "b", 1L, true, "192.0.2.2", tailnet = listOf(ip("100.64.0.11"), ip("fd7a:115c:a1e0::10")), tailnetOwn = own)
    private val lanOnly = Host("cccccccccccccccc", "c", 1L, true, "192.0.2.3")
    private val all = listOf(a, b, lanOnly)
    private fun over(peer: String, local: String = "100.64.0.20") = Reach(Net.Way.TAILNET, ip(peer), ip(local))
    private val lan = Reach(Net.Way.LAN, ip("192.168.1.7"), ip("192.168.1.20"))

    @Test
    fun `a tailnet peer is told only the keys of the computers that pinned it`() {
        assertEquals(listOf(a), over("100.64.0.10").visible(all))
        assertEquals(listOf(b), over("fd7a:115c:a1e0::10").visible(all))
        val twin = lanOnly.copy(tailnet = a.tailnet, tailnetOwn = own)
        assertEquals("two computers' entries, one address", listOf(a, twin), over("100.64.0.10").visible(listOf(a, b, twin)))
        assertEquals("the LAN sees all, as before", all, lan.visible(all))
    }

    @Test
    fun `a tailnet peer asking with any other key is refused, and the LAN is not affected`() {
        assertNull(over("100.64.0.10").refusal(a))
        for (other in listOf(b, lanOnly, null)) assertEquals(Refusal.NOT_PINNED_TAILNET, over("100.64.0.10").refusal(other))
        assertEquals("turned off since", Refusal.NOT_PINNED_TAILNET, over("100.64.0.10").refusal(Hosts.unpinned(all, a.id).first()))
        for (any in listOf(a, b, lanOnly, null)) assertNull(lan.refusal(any))
    }

    @Test
    fun `the peer and the phone's own address must be from the same pairing`() {
        // The phone's Tailscale app switched to another account, where it is .30 and someone else
        // was given the address pinned for a; one computer was paired there.
        val elsewhere = lanOnly.copy(tailnet = listOf(ip("100.64.0.12")), tailnetOwn = listOf(ip("100.64.0.30")))
        val hosts = listOf(a, b, elsewhere)
        val switched = over("100.64.0.10", "100.64.0.30")
        assertEquals(emptyList<Host>(), switched.visible(hosts))
        for (h in hosts) assertEquals(Refusal.NOT_PINNED_TAILNET, switched.refusal(h))
        assertEquals("its own computer there", listOf(elsewhere), over("100.64.0.12", "100.64.0.30").visible(hosts))
        // The same address pinned on both: only the record of the tailnet in use.
        val twin = elsewhere.copy(tailnet = a.tailnet)
        assertEquals(listOf(twin), switched.visible(listOf(a, twin)))
        assertEquals(listOf(a), over("100.64.0.10").visible(listOf(a, twin)))
        // And the whole way in: not even admitted.
        fun admit(local: String, peer: String) = Net.admit(ip(local), ip(peer), emptyList(), false,
            { listOf(Net.Prefix(ip(local), 32)) }, { Hosts.pins(hosts, ip(local)) })
        assertEquals(Net.Way.TAILNET, admit("100.64.0.20", "100.64.0.10"))
        assertNull(admit("100.64.0.30", "100.64.0.10"))
    }

    private val pairingMessages = listOf(Pairing.EXT_COMMIT, Pairing.EXT_COMMIT_V1, Pairing.EXT_COMMIT_V4, Pairing.EXT_REVEAL,
        Pairing.EXT_REVEAL_V3, Pairing.EXT_REVEAL_V4, Pairing.EXT_DONE, Pairing.EXT_QR_HELLO, Pairing.EXT_QR_COMMIT,
        Pairing.EXT_QR_COMMIT_V2, Pairing.EXT_QR_COMMIT_V4, Pairing.EXT_QR_DONE, Pairing.EXT_ATTEST)
    private val secretMessages = listOf(SecretProtocol.EXT_HELLO, SecretProtocol.EXT_REQUEST)

    @Test
    fun `no pairing message is looked at over the tailnet`() {
        for (m in pairingMessages + "unheard-of@sudostamp") assertFalse(m, over("100.64.0.10").allows(m))
        assertTrue("what a sudo is for", over("100.64.0.10").allows(AgentProtocol.EXT_CONTEXT))
        for (m in pairingMessages + secretMessages + AgentProtocol.EXT_CONTEXT) assertTrue(m, lan.allows(m))
    }

    @Test
    fun `secret requests are looked at over the tailnet`() {
        // Which computer's is the pin rule's business: SecretGateTest.
        for (m in secretMessages) assertTrue(m, over("100.64.0.10").allows(m))
    }

    @Test
    fun `this phone's own addresses come from its VPN networks, one per family or none`() {
        fun own(vararg a: String) = Tailnet.text(Tailnet.own(a.map { Net.Prefix(ip(it), 32) }))
        assertEquals("100.64.0.20, fd7a:115c:a1e0::20", own("fd7a:115c:a1e0::20", "100.64.0.20"))
        assertEquals("another VPN's addresses are not tailnet ones", "", own("10.8.0.2", "fd00::2"))
        assertEquals("the same address on two networks is one", "100.64.0.20", own("100.64.0.20", "100.64.0.20"))
        assertEquals("two different ones: no telling which", "fd7a:115c:a1e0::20", own("100.64.0.20", "100.64.0.21", "fd7a:115c:a1e0::20"))
        assertEquals("", own())
    }
}
