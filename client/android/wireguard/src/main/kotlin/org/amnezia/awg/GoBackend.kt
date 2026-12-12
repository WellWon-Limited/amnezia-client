package org.amnezia.awg

object GoBackend {
    external fun awgGetConfig(handle: Int): String?
    external fun awgGetSocketV4(handle: Int): Int
    external fun awgGetSocketV6(handle: Int): Int
    external fun awgTurnOff(handle: Int)
    external fun awgTurnOn(ifName: String, tunFd: Int, settings: String): Int
    external fun awgVersion(): String

    // AVPN (Tribe, Android userspace RU split, awg-android tribe.2 patch 0002 - CONNECT-INVARIANTS §28-A). Before
    // awgTurnOn: the list file and the protector; returns the ranges in force, 0 when switched off, -1 when the list
    // is unusable or no protector (the split is then off - all traffic through the tunnel).
    external fun awgSetDirectSplit(listPath: String, enabled: Int, protector: DirectSplitProtector?): Int
    // AVPN: the uplink changed - reset the direct TCP flows (their outward sockets stayed on the old network).
    external fun awgDirectSplitPathChanged(): Int
    // AVPN: the engine's counters for the log ("off" without an engine).
    external fun awgDirectSplitStats(): String?
}
