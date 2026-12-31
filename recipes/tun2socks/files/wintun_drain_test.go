package wintun

import (
	"sync/atomic"
	"testing"
	"time"
	"unsafe"
)

func TestDrainWaitsForTheLastPacket(t *testing.T) {
	ring := &ringHeader{head: 0, tail: 4096}
	returned := make(chan time.Time, 1)
	go func() {
		time.Sleep(60 * time.Millisecond)
		atomic.StoreUint32(&ring.head, 2048)
		time.Sleep(60 * time.Millisecond)
		returned <- time.Now()
		atomic.StoreUint32(&ring.head, 4096)
	}()
	if !drainRing(ring, 10*time.Millisecond, 5*time.Second, time.Millisecond) {
		t.Fatal("not drained")
	}
	if since := time.Since(<-returned); since < 10*time.Millisecond {
		t.Fatalf("ended %v after the last packet, before it settled", since)
	}
}

func TestDrainStartsOverWhenHeadMovesBack(t *testing.T) {
	// Two processors return packets at once: the older position can be written last.
	ring := &ringHeader{head: 64, tail: 64}
	moved := make(chan time.Time, 1)
	go func() {
		time.Sleep(15 * time.Millisecond)
		atomic.StoreUint32(&ring.head, 32)
		time.Sleep(30 * time.Millisecond)
		moved <- time.Now()
		atomic.StoreUint32(&ring.head, 64)
	}()
	if !drainRing(ring, 40*time.Millisecond, 5*time.Second, time.Millisecond) {
		t.Fatal("not drained")
	}
	if since := time.Since(<-moved); since < 40*time.Millisecond {
		t.Fatalf("the settle time was not started over (%v)", since)
	}
}

func TestDrainIsBounded(t *testing.T) {
	ring := &ringHeader{head: 0, tail: 8}
	start := time.Now()
	if drainRing(ring, 10*time.Millisecond, 100*time.Millisecond, time.Millisecond) {
		t.Fatal("a ring nobody reads was reported drained")
	}
	if took := time.Since(start); took < 100*time.Millisecond || took > 2*time.Second {
		t.Fatalf("took %v", took)
	}
}

func TestDrainEndsWithARemovedAdapter(t *testing.T) {
	start := time.Now()
	if !drainRing(&ringHeader{head: ringInvalid, tail: 8}, 20*time.Millisecond, time.Hour, time.Millisecond) {
		t.Fatal("waited for a removed adapter")
	}
	if took := time.Since(start); took < 20*time.Millisecond || took > 2*time.Second {
		t.Fatalf("took %v: the late write needs its settle time here too", took)
	}
}

func TestHeaderIsFoundFromTheFirstPacket(t *testing.T) {
	var memory struct {
		ringHeader
		data [256]byte
	}
	if offset := unsafe.Offsetof(memory.data); offset != 12 {
		t.Fatalf("the ring's data starts at %d, the driver's at 12", offset)
	}
	ring := &sendRing{}
	if !ring.drain() {
		t.Fatal("an unused session has nothing to wait for")
	}
	first := uintptr(unsafe.Pointer(&memory.data[packetHeaderSize]))
	ring.allocated(first)
	ring.allocated(first + 64) // later packets do not move it
	memory.head, memory.tail = 7, 7
	if !ring.drain() {
		t.Fatal("not drained")
	}
	atomic.StoreUint32(&memory.head, 3)
	go func() { time.Sleep(50 * time.Millisecond); atomic.StoreUint32(&memory.head, 7) }()
	start := time.Now()
	if !ring.drain() || time.Since(start) < 50*time.Millisecond {
		t.Fatal("the drain read another place than the ring's header")
	}
}
