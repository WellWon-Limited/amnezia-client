// AVPN (Windows blue screen 0x50, 01.01.2027): a wintun session must not end while its driver still has packets of ours.
//
// Wintun 0.14.1 (the last signed driver), TunReturnNetBufferLists: the last returned packet signals "all packets are
// back" and only then writes the new position to the ring's Head. Ending the session (WintunEndSession, or the process
// dying) waits for that signal and frees the ring - the write lands in freed memory and Windows stops with
// PAGE_FAULT_IN_NONPAGED_AREA at wintun.sys+0x1532. Same fault: github.com/wzshiming/tun/pull/104.
//
// The driver is signed and cannot be patched, so the order is ours: no more packets are written (the caller), then the
// ring is drained - Head has reached Tail and stays there - and only then the session ends.
package wintun

import (
	"sync/atomic"
	"time"
	"unsafe"
)

const (
	drainSettle  = 10 * time.Millisecond // Head == Tail this long: the late write is through too
	drainTimeout = 5 * time.Second       // a driver that returns nothing (removed adapter) must not hold the end
	drainPoll    = time.Millisecond

	ringInvalid = ^uint32(0) // the driver writes it into Head when the adapter goes away
)

// The head of TUN_RING (wintun api/session.c, driver/wintun.c). Data follows; a packet starts with its size.
type ringHeader struct {
	head      uint32
	tail      uint32
	alertable int32
}

const packetHeaderSize = 4 // TUN_PACKET.Size

// The ring this program writes and the driver reads. The API keeps its address private; the first packet allocated in a
// session is at the start of the ring's data, which gives the header.
type sendRing struct {
	firstPacket atomic.Uintptr
}

func (ring *sendRing) allocated(packet uintptr) {
	ring.firstPacket.CompareAndSwap(0, packet)
}

func (ring *sendRing) drain() bool {
	first := ring.firstPacket.Load()
	if first == 0 {
		return true // nothing was ever written
	}
	header := (*ringHeader)(ringPointer(first - packetHeaderSize - unsafe.Sizeof(ringHeader{})))
	return drainRing(header, drainSettle, drainTimeout, drainPoll)
}

// The address belongs to memory of wintun.dll, never to Go's heap.
func ringPointer(address uintptr) unsafe.Pointer {
	return *(*unsafe.Pointer)(unsafe.Pointer(&address))
}

// drainRing waits until the driver has taken and returned every packet: Head == Tail for `settle` without a break.
// False: it did not happen within `timeout`.
func drainRing(ring *ringHeader, settle, timeout, poll time.Duration) bool {
	deadline := time.Now().Add(timeout)
	var emptySince time.Time
	for {
		now := time.Now()
		head := atomic.LoadUint32(&ring.head)
		if head == ringInvalid {
			time.Sleep(settle) // the adapter is going away; the late write may still be on its way
			return true
		}
		if head != atomic.LoadUint32(&ring.tail) {
			emptySince = time.Time{}
		} else if emptySince.IsZero() {
			emptySince = now
		} else if now.Sub(emptySince) >= settle {
			return true
		}
		if now.After(deadline) {
			return false
		}
		time.Sleep(poll)
	}
}
