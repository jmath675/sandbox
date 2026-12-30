package main

import (
	"encoding/binary"
	"encoding/json"
	"fmt"
	"net"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"time"
	"unsafe"
)

const maxCapture = 512 << 20 // per run

func htons(v uint16) uint16 { return v<<8 | v>>8 }

type captureStats struct {
	Packets uint64 `json:"packets"`
	Drops   uint64 `json:"drops"`
	Full    bool   `json:"full"` // hit maxCapture
}

// capture records frames that pods send, as seen on the node's side of each
// pod's veth pair. That is before NetworkPolicy, so blocked attempts show up.
func capture(dir string) error {
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}
	fd, err := syscall.Socket(syscall.AF_PACKET, syscall.SOCK_RAW, int(htons(syscall.ETH_P_ALL)))
	if err != nil {
		return err
	}
	syscall.SetsockoptInt(fd, syscall.SOL_SOCKET, 33 /* SO_RCVBUFFORCE */, 64<<20)
	syscall.SetsockoptTimeval(fd, syscall.SOL_SOCKET, syscall.SO_RCVTIMEO, &syscall.Timeval{Usec: 200000})

	files := map[int]*os.File{} // nil entry: interface we ignore
	var st captureStats
	var size int64
	writeStats := func() {
		var ts struct{ packets, drops uint32 } // reading resets the kernel's counters
		n := uint32(unsafe.Sizeof(ts))
		syscall.Syscall6(syscall.SYS_GETSOCKOPT, uintptr(fd), 263 /* SOL_PACKET */, 6, /* PACKET_STATISTICS */
			uintptr(unsafe.Pointer(&ts)), uintptr(unsafe.Pointer(&n)), 0)
		st.Drops += uint64(ts.drops)
		b, _ := json.Marshal(st)
		tmp := filepath.Join(dir, ".stats")
		os.WriteFile(tmp, b, 0o644)
		os.Rename(tmp, filepath.Join(dir, "stats.json"))
	}
	writeStats()
	fmt.Println("ready")

	stop := make(chan os.Signal, 1)
	signal.Notify(stop, syscall.SIGTERM, syscall.SIGINT)
	buf := make([]byte, 256<<10)
	last := time.Now()
	for {
		select {
		case <-stop:
			writeStats()
			return nil
		default:
		}
		if time.Since(last) > time.Second {
			writeStats()
			last = time.Now()
		}
		n, from, err := syscall.Recvfrom(fd, buf, 0)
		if err == syscall.EAGAIN || err == syscall.EINTR {
			continue
		}
		if err != nil {
			return err
		}
		ll, ok := from.(*syscall.SockaddrLinklayer)
		if !ok || ll.Pkttype == syscall.PACKET_OUTGOING {
			continue
		}
		f, seen := files[ll.Ifindex]
		if !seen {
			if ifc, err := net.InterfaceByIndex(ll.Ifindex); err == nil && strings.HasPrefix(ifc.Name, "veth") {
				if f, err = os.Create(filepath.Join(dir, ifc.Name+".pcap")); err != nil {
					return err
				}
				h := make([]byte, 24)
				binary.LittleEndian.PutUint32(h, 0xa1b2c3d4)
				binary.LittleEndian.PutUint16(h[4:], 2)
				binary.LittleEndian.PutUint16(h[6:], 4)
				binary.LittleEndian.PutUint32(h[16:], 262144)
				binary.LittleEndian.PutUint32(h[20:], 1)
				f.Write(h)
			}
			files[ll.Ifindex] = f
		}
		if f == nil {
			continue
		}
		if size += int64(n) + 16; size > maxCapture {
			st.Full = true
			continue
		}
		now := time.Now()
		rec := make([]byte, 16+n)
		binary.LittleEndian.PutUint32(rec, uint32(now.Unix()))
		binary.LittleEndian.PutUint32(rec[4:], uint32(now.Nanosecond()/1000))
		binary.LittleEndian.PutUint32(rec[8:], uint32(n))
		binary.LittleEndian.PutUint32(rec[12:], uint32(n))
		copy(rec[16:], buf[:n])
		if _, err := f.Write(rec); err != nil {
			return err
		}
		st.Packets++
	}
}
