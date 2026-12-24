package com.ritwick.sudostamp

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

/** The stored list of paired computers: it must round-trip any label, and a damaged line must
 *  not take the others with it. */
class HostsTest {

    private val a = Host("0123456789abcdef", "edith", 1_700_000_000_000L, true, "192.168.1.7")
    private val b = Host("fedcba9876543210", "tab\there\nnewline é", 1L, false, "[fd00::9]")

    @Test
    fun `round-trips, including labels with tabs and newlines`() {
        assertEquals(listOf(a, b), Hosts.decode(Hosts.encode(listOf(a, b))))
        assertEquals(emptyList<Host>(), Hosts.decode(Hosts.encode(emptyList())))
    }

    @Test
    fun `damaged or foreign lines are skipped, not fatal`() {
        val good = Hosts.encode(listOf(a))
        val stored = listOf("garbage", "../../etc\t1\t1\tZQ==\tZQ==", "0123456789abcdeg\t1\t1\tZQ==\tZQ==",
            "fedcba9876543210\tnot-a-number\t1\tZQ==\tZQ==", good).joinToString("\n")
        assertEquals(listOf(a), Hosts.decode(stored))
    }

    @Test
    fun `one host key is one computer - pairing again replaces the older entry`() {
        // The same H paired again (setup run twice, or a key file copied to a second machine):
        // the older entry goes, so a stolen or shared H cannot keep asking under the old pairing.
        val h1 = a.copy(hostKey = "BAAA")
        val other = b.copy(hostKey = "BBBB")
        val legacy = Host("1111111111111111", "old", 2L, true, "x")
        val again = Host("2222222222222222", "edith", 3L, false, "192.0.2.9", "BAAA")
        val (list, gone) = Hosts.adding(listOf(h1, other, legacy), again)
        assertEquals(listOf(other, legacy, again), list)
        assertEquals(listOf(h1.id), gone)
        // No host key: nothing to compare, nothing replaced but the same id.
        val (list2, gone2) = Hosts.adding(listOf(legacy, other), legacy.copy(label = "renamed"))
        assertEquals(listOf(other, legacy.copy(label = "renamed")), list2)
        assertEquals(emptyList<String>(), gone2)
    }

    @Test
    fun `ids are only ever ours`() {
        assertTrue(Hosts.validId("0123456789abcdef"))
        assertTrue(Hosts.validId(Hosts.LEGACY_ID))
        assertFalse(Hosts.validId("0123456789ABCDEF"))
        assertFalse(Hosts.validId("0123"))
        assertFalse(Hosts.validId("sudostamp-v1"))
    }

    @Test
    fun `round-trips the last approved address and still reads entries written before it`() {
        val seen = a.copy(hostKey = "BAAA", seenFrom = "192.0.2.44")
        val noKey = b.copy(seenFrom = "[fd00::10]")
        assertEquals(listOf(seen, noKey), Hosts.decode(Hosts.encode(listOf(seen, noKey))))
        // Lines from 1.x (five fields) and 2.0 (six) carry no last address.
        val five = "0123456789abcdef\t1\t1\tZQ==\tMTkyLjAuMi43"
        assertEquals("", Hosts.decode(five).single().seenFrom)
        assertEquals("", Hosts.decode("$five\tBAAA").single().seenFrom)
        // Nothing seen yet: written exactly as before, so the format only grows when it must.
        assertEquals(5, Hosts.encode(listOf(a)).split('\t').size)
    }

    @Test
    fun `a request from neither the pairing address nor the last approved one names the expected one`() {
        assertEquals(null, Hosts.expectedFrom(a, "192.168.1.7"))
        assertEquals("192.168.1.7", Hosts.expectedFrom(a, "192.0.2.66"))
        val moved = a.copy(seenFrom = "192.168.1.9")
        assertEquals(null, Hosts.expectedFrom(moved, "192.168.1.9"))
        assertEquals(null, Hosts.expectedFrom(moved, "192.168.1.7"))
        assertEquals("192.168.1.9", Hosts.expectedFrom(moved, "192.0.2.66"))
        // The pre-1.4 entry has no address to compare: it carries its own warning instead.
        assertEquals(null, Hosts.expectedFrom(Host(Hosts.LEGACY_ID, "", 0L, true, ""), "192.0.2.66"))
    }

    private fun ip(s: String) = java.net.InetAddress.getByName(s)
    private val own = listOf(ip("100.64.0.20"), ip("fd7a:115c:a1e0::20"))
    private val pinned = a.copy(tailnet = listOf(ip("100.64.0.10"), ip("fd7a:115c:a1e0::10")), tailnetOwn = own)

    @Test
    fun `round-trips the pinned tailnet addresses, with and without the fields before them`() {
        val list = listOf(pinned, pinned.copy(hostKey = "BAAA"), pinned.copy(seenFrom = "192.0.2.44"),
            pinned.copy(hostKey = "BAAA", seenFrom = "192.0.2.44"), b.copy(tailnet = listOf(ip("fd7a:115c:a1e0::10")), tailnetOwn = own.take(1)), a)
        for (h in list) assertEquals(listOf(h), Hosts.decode(Hosts.encode(listOf(h))))
        assertEquals(list.map { it.tailnet }, Hosts.decode(Hosts.encode(list)).map { it.tailnet })
    }

    @Test
    fun `records from every earlier version read as having no pins, and are written back unchanged`() {
        val five = "0123456789abcdef\t1\t1\tZQ==\tMTkyLjAuMi43"
        for (old in listOf(five, "$five\tBAAA", "$five\tBAAA\tMTkyLjAuMi45", "$five\t\tMTkyLjAuMi45")) {
            val h = Hosts.decode(old).single()
            assertEquals(old, emptyList<java.net.InetAddress>(), h.tailnet)
            assertEquals(old, Hosts.encode(listOf(h)))
        }
    }

    @Test
    fun `damaged pins are no pins, not a lost computer and never a wrong pin`() {
        val five = "0123456789abcdef\t1\t1\tZQ==\tMTkyLjAuMi43"
        fun b64(x: ByteArray) = java.util.Base64.getEncoder().encodeToString(x)
        for (t in listOf("not base64!", b64(Fuzz.str(ip("192.0.2.66").address)), b64(ByteArray(3)), "")) {
            val h = Hosts.decode("$five\tBAAA\t\t$t").single()
            assertEquals(t, emptyList<java.net.InetAddress>(), h.tailnet)
            assertEquals("BAAA", h.hostKey)
        }
    }

    @Test
    fun `pins without this phone's own addresses are no pins, however they came to be so`() {
        val f = Hosts.encode(listOf(pinned.copy(hostKey = "BAAA"))).split('\t')
        assertEquals(9, f.size)
        assertEquals("the intact line does have them", own, Hosts.decode(f.joinToString("\t")).single().tailnetOwn)
        val outOfRange = java.util.Base64.getEncoder().encodeToString(Fuzz.str(ip("192.0.2.66").address))
        val lines = listOf(f.take(8)) + listOf("", "not base64!", outOfRange).map { f.take(8) + it }
        for (l in lines) {
            val h = Hosts.decode(l.joinToString("\t")).single()
            assertEquals("$l", a.copy(hostKey = "BAAA"), h)
            for (o in own) assertEquals("$l", emptyList<java.net.InetAddress>(), Hosts.pins(listOf(h), o))
        }
        assertEquals("nor is half a record written", listOf(a), Hosts.decode(Hosts.encode(listOf(pinned.copy(tailnetOwn = emptyList())))))
    }

    @Test
    fun `a pin counts only at the address this phone had in that computer's own pairing`() {
        // Paired on another tailnet, where the phone is .30.
        val elsewhere = b.copy(tailnet = listOf(ip("100.64.0.11")), tailnetOwn = listOf(ip("100.64.0.30")))
        val list = listOf(pinned, elsewhere, a.copy(id = "00000000000000aa"))
        assertEquals(pinned.tailnet, Hosts.pins(list, ip("100.64.0.20")))
        assertEquals(pinned.tailnet, Hosts.pins(list, ip("fd7a:115c:a1e0::20")))
        assertEquals("never the other record's pins", elsewhere.tailnet, Hosts.pins(list, ip("100.64.0.30")))
        assertEquals("an account neither was paired on", emptyList<java.net.InetAddress>(), Hosts.pins(list, ip("100.64.0.21")))
        assertEquals("a record without them", emptyList<java.net.InetAddress>(), Hosts.pins(listOf(pinned.copy(tailnetOwn = emptyList())), ip("100.64.0.20")))
    }

    @Test
    fun `turning it off takes one computer's pins and nothing else`() {
        val other = b.copy(tailnet = listOf(ip("100.64.0.11")), tailnetOwn = own)
        assertEquals(listOf(a, other), Hosts.unpinned(listOf(pinned, other), a.id))
        assertEquals(listOf(ip("100.64.0.11")), Hosts.pins(Hosts.unpinned(listOf(pinned, other), a.id), own[0]))
        assertEquals(pinned.tailnet + other.tailnet, Hosts.pins(listOf(pinned, other), own[0]))
    }

    @Test
    fun `a pinned tailnet address is an expected one, its neighbour is not`() {
        assertEquals(null, Hosts.expectedFrom(pinned, Net.peerText(ip("100.64.0.10")), tailnet = true))
        assertEquals(null, Hosts.expectedFrom(pinned, Net.peerText(ip("fd7a:115c:a1e0::10")), tailnet = true))
        assertEquals("192.168.1.7", Hosts.expectedFrom(pinned, "100.64.0.11", tailnet = true))
        assertEquals("not pinned", "192.168.1.7", Hosts.expectedFrom(a, "100.64.0.10", tailnet = true))
    }

    @Test
    fun `a pinned address on the LAN is an address like any other`() {
        // A Wi-Fi network numbered from 100.64.0.0/10: whoever has the pinned address there is not
        // the computer it was pinned for.
        for (p in pinned.tailnet) assertEquals("192.168.1.7", Hosts.expectedFrom(pinned, Net.peerText(p), tailnet = false))
        val seen = Hosts.approved(listOf(pinned), pinned.id, "100.64.0.10", tailnet = false).first.single()
        assertEquals("recorded, as every LAN address is", "100.64.0.10", seen.seenFrom)
    }

    @Test
    fun `approving over the tailnet keeps the LAN address it was last seen at`() {
        val h = pinned.copy(confirmed = false, seenFrom = "192.168.1.9")
        val (list, wasPending) = Hosts.approved(listOf(h), h.id, "100.64.0.10", tailnet = true)
        assertTrue(wasPending)
        assertEquals(listOf(h.copy(confirmed = true)), list)
        assertEquals("192.168.1.30", Hosts.approved(list, h.id, "192.168.1.30").first[0].seenFrom)
    }

    @Test
    fun `approving records the address and trusts the computer, nothing else`() {
        val (list, wasPending) = Hosts.approved(listOf(a, b), b.id, "192.0.2.5")
        assertTrue(wasPending)
        assertEquals(listOf(a, b.copy(confirmed = true, seenFrom = "192.0.2.5")), list)
        val (list2, again) = Hosts.approved(list, b.id, "192.0.2.6")
        assertFalse(again)
        assertEquals("192.0.2.6", list2[1].seenFrom)
        assertEquals(Pair(listOf(a), false), Hosts.approved(listOf(a), "ffffffffffffffff", "x"))
    }
}
