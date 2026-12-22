package com.ritwick.sudostamp

import java.io.ByteArrayOutputStream
import java.net.Inet4Address
import java.net.InetAddress

/**
 * Tailnet addresses (Tailscale, headscale): which addresses count, and the ONE encoding of a
 * device's own addresses, used on the wire, in the pairing transcript and in the stored [Host].
 *
 * A range is never trusted. It only says what may be PINNED: a computer is served over a VPN when
 * its exact address was pinned for it at pairing ([Net.admit]), and these ranges keep a pin from
 * being anything but a tailnet node's address. The same rules are in tools/pair.py
 * (tailnet_encode, tailnet_decode), with shared vectors.
 */
object Tailnet {

    /** fd7a:115c:a1e0::/48, the unique-local prefix every tailnet numbers its nodes from. */
    private val V6 = byteArrayOf(0xfd.toByte(), 0x7a, 0x11, 0x5c, 0xa1.toByte(), 0xe0.toByte())

    /** 100.64.0.0/10 (IPv4) or fd7a:115c:a1e0::/48 (IPv6). */
    fun inRange(a: InetAddress): Boolean = inRange(a.address)

    private fun inRange(b: ByteArray): Boolean = when (b.size) {
        4 -> b[0].toInt() == 100 && (b[1].toInt() and 0xC0) == 0x40
        16 -> V6.indices.all { b[it] == V6[it] }
        else -> false
    }

    /**
     * At most one IPv4 then at most one IPv6 address, each its raw 4 or 16 bytes as an SSH string;
     * no addresses is no bytes. There is exactly one encoding of any set, so equal sets hash the same.
     */
    fun encode(addresses: List<InetAddress>): ByteArray {
        val sorted = addresses.sortedBy { it.address.size }
        require(sorted.all(::inRange) && sorted.map { it.address.size }.toSet().size == sorted.size) { "not tailnet addresses" }
        val o = ByteArrayOutputStream()
        for (a in sorted) {
            o.write(byteArrayOf(0, 0, 0, a.address.size.toByte()))
            o.write(a.address)
        }
        return o.toByteArray()
    }

    /** The addresses in [b], or null for anything [encode] would not have written: a wrong length,
     *  an address outside the ranges, two of one family, IPv6 first, trailing bytes. */
    fun decode(b: ByteArray): List<InetAddress>? {
        val out = ArrayList<InetAddress>()
        var at = 0
        while (at < b.size) {
            if (b.size - at < 4 || b[at].toInt() != 0 || b[at + 1].toInt() != 0 || b[at + 2].toInt() != 0) return null
            val n = b[at + 3].toInt()
            at += 4
            if ((n != 4 && n != 16) || n > b.size - at) return null
            // Strictly growing: IPv4 before IPv6, and never two of one family.
            if (out.isNotEmpty() && n <= out.last().address.size) return null
            val raw = b.copyOfRange(at, at + n)
            if (!inRange(raw)) return null
            out += InetAddress.getByAddress(raw)
            at += n
        }
        return out
    }

    /** This phone's own tailnet addresses, from the addresses it holds on VPN networks. A family
     *  with two different ones is left out: there is no telling which the computer should dial. */
    fun own(vpn: List<Net.Prefix>): List<InetAddress> =
        vpn.map { it.address }.filter(::inRange).distinct().groupBy { it is Inet4Address }.values
            .filter { it.size == 1 }.map { it.single() }.sortedBy { it.address.size }

    /** "100.64.0.10, fd7a:115c:a1e0::10", for the screen. */
    fun text(addresses: List<InetAddress>): String = addresses.joinToString(", ") {
        if (it is Inet4Address) it.hostAddress!! else Net.compress(it.address)
    }
}

/**
 * What one admitted connection may do. A LAN connection may do everything it always could. One
 * that came in as a pinned tailnet peer speaks for the computers that pinned exactly that address,
 * in a pairing where this phone had the address the connection arrived at ([Host.pinnedAt]: both from
 * the SAME record), and for nothing else: it learns only their keys, asks only in their names, and cannot pair.
 * Pure, and asked per frame with the computers as stored NOW, so turning it off acts at once.
 */
class Reach(private val way: Net.Way, private val peer: InetAddress, private val local: InetAddress? = null) {

    val tailnet: Boolean get() = way == Net.Way.TAILNET

    private fun serves(h: Host): Boolean = !tailnet || (if (local == null) h.tailnet else h.pinnedAt(local)).any { it.address.contentEquals(peer.address) }

    /** The computers whose keys this connection may be told. */
    fun visible(hosts: List<Host>): List<Host> = hosts.filter(::serves)

    /** Why a request with [h]'s key (null: no paired computer's) is refused on this connection
     *  whatever else it says, or null to go on to the usual checks. */
    fun refusal(h: Host?): Refusal? =
        if (tailnet && (h == null || !serves(h))) Refusal.NOT_PINNED_TAILNET else null

    /** Whether the extension [name] is looked at at all. Over the tailnet only the description of a
     *  sudo and secret requests are (those by [refusal] too, see [SecretGate]): every pairing message
     *  is refused before it can touch a pairing. */
    fun allows(name: String): Boolean = !tailnet || name == AgentProtocol.EXT_CONTEXT ||
        name == SecretProtocol.EXT_HELLO || name == SecretProtocol.EXT_REQUEST
}
