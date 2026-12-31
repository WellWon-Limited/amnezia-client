// Opens and ends a tun2socks tunnel again and again under a download, on a clean hosted Windows machine:
// t2sbench <tun2socks.exe> <kill|eof> <cycles> <log>. "kill" = how releases up to 158 ended it.
package main

import (
	"encoding/binary"
	"fmt"
	"io"
	"math/rand"
	"net"
	"os"
	"os/exec"
	"strconv"
	"sync/atomic"
	"time"
)

var served atomic.Int64

func socks(l net.Listener) {
	junk := make([]byte, 64<<10)
	for {
		c, err := l.Accept()
		if err != nil {
			return
		}
		go func() {
			defer c.Close()
			b := make([]byte, 512)
			if _, err := io.ReadFull(c, b[:2]); err != nil {
				return
			}
			io.ReadFull(c, b[:b[1]])
			c.Write([]byte{5, 0})
			if _, err := io.ReadFull(c, b[:4]); err != nil {
				return
			}
			io.ReadFull(c, b[:6])
			_ = binary.BigEndian.Uint16(b[4:6])
			c.Write([]byte{5, 0, 0, 1, 127, 0, 0, 1, 0, 80})
			for {
				n, err := c.Write(junk)
				served.Add(int64(n))
				if err != nil {
					return
				}
			}
		}()
	}
}

func run(name string, a ...string) string { o, _ := exec.Command(name, a...).CombinedOutput(); return string(o) }

func main() {
	exe, mode := os.Args[1], os.Args[2]
	cycles, _ := strconv.Atoi(os.Args[3])
	logf, _ := os.Create(os.Args[4])
	say := func(f string, a ...any) {
		s := time.Now().UTC().Format("15:04:05 ") + fmt.Sprintf(f, a...) + "\n"
		fmt.Print(s)
		logf.WriteString(s)
		logf.Sync()
	}
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		panic(err)
	}
	go socks(l)
	var total, worst time.Duration
	hung, got := 0, atomic.Int64{}
	begun := time.Now()
	for i := 1; i <= cycles && time.Since(begun) < 11*time.Minute; i++ {
		p := exec.Command(exe, "-device", "tun://tun2", "-proxy", "socks5://"+l.Addr().String(), "-loglevel", "error")
		in, _ := p.StdinPipe()
		p.Stdout, p.Stderr = os.Stdout, os.Stderr
		if err := p.Start(); err != nil {
			panic(err)
		}
		done := make(chan struct{})
		go func() { p.Wait(); close(done) }()
		up := false
		for j := 0; j < 200 && !up; j++ {
			_, e := net.InterfaceByName("tun2")
			if up = e == nil; !up {
				time.Sleep(50 * time.Millisecond)
			}
		}
		run("netsh", "interface", "ip", "set", "address", "tun2", "static", "10.66.0.2", "255.255.255.0")
		run("netsh", "interface", "ip", "add", "route", "10.77.0.0/16", "tun2", "store=active")
		before := got.Load()
		stop := make(chan struct{})
		for k := 0; k < 12; k++ {
			go func(k int) {
				b := make([]byte, 64<<10)
				for {
					select {
					case <-stop:
						return
					default:
					}
					c, e := net.DialTimeout("tcp", fmt.Sprintf("10.77.0.%d:80", k+1), 2*time.Second)
					if e != nil {
						time.Sleep(100 * time.Millisecond)
						continue
					}
					go func() { <-stop; c.Close() }()
					for {
						n, e := c.Read(b)
						got.Add(int64(n))
						if e != nil {
							break
						}
					}
				}
			}(k)
		}
		for j := 0; j < 60 && got.Load() == before; j++ {
			time.Sleep(50 * time.Millisecond)
		}
		time.Sleep(time.Duration(200+rand.Intn(500)) * time.Millisecond)
		moved := got.Load() - before
		t := time.Now()
		if mode == "kill" {
			p.Process.Kill()
		} else {
			in.Close()
		}
		select {
		case <-done:
		case <-time.After(10 * time.Second):
			hung++
			p.Process.Kill()
			<-done
		}
		took := time.Since(t)
		total += took
		worst = max(worst, took)
		close(stop)
		in.Close()
		if i <= 5 || i%10 == 0 || !up || moved == 0 {
			say("%s cycle %d up=%v moved=%dMB end=%v avg=%v worst=%v hung=%d exit=%d", mode, i, up, moved>>20,
				took.Round(time.Millisecond), (total / time.Duration(i)).Round(time.Millisecond), worst.Round(time.Millisecond), hung, p.ProcessState.ExitCode())
		}
	}
	say("%s ALL DONE hung=%d worst=%v", mode, hung, worst)
}
