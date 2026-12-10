package org.amnezia.awg

// AVPN (Tribe, Android userspace RU split - CONNECT-INVARIANTS §28-A): what libwg-go calls for every outward socket of
// its direct split (jni.c tribeDirectSplitProtect -> protect(int), JNI signature "(I)Z"): VpnService.protect(fd) of the
// running service. false = the socket is not used (the dial fails closed). The name and signature are a JNI contract;
// consumer-rules.pro keeps it if the app is ever minified.
fun interface DirectSplitProtector {
    fun protect(fd: Int): Boolean
}
