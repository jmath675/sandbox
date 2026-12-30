package main

import (
	"encoding/json"
	"net"
	"os"
	"strings"
	"time"
)

type result struct {
	Target string `json:"target"`
	OK     bool   `json:"ok"`
	Detail string `json:"detail"`
}

// probe tries each target ("tcp:HOST:PORT", "udp:HOST:PORT", "dns:NAME" or
// "file:PATH") and reports what was reachable. It makes no judgement itself.
func probe(targets []string) {
	enc := json.NewEncoder(os.Stdout)
	for _, t := range targets {
		kind, rest, _ := strings.Cut(t, ":")
		r := result{Target: t}
		switch kind {
		case "tcp":
			c, err := net.DialTimeout("tcp", rest, 3*time.Second)
			if err != nil {
				r.Detail = err.Error()
			} else {
				r.OK, r.Detail = true, c.RemoteAddr().String()
				c.Close()
			}
		case "udp":
			c, err := net.Dial("udp", rest)
			if err != nil {
				r.Detail = err.Error()
				break
			}
			// A DNS query, so a real resolver would answer.
			c.Write([]byte("\x12\x34\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00\x07example\x03com\x00\x00\x01\x00\x01"))
			c.SetReadDeadline(time.Now().Add(2 * time.Second))
			n, err := c.Read(make([]byte, 512))
			if r.OK = n > 0; err != nil {
				r.Detail = err.Error()
			}
			c.Close()
		case "dns":
			a, err := net.LookupHost(rest)
			if r.OK = err == nil; r.OK {
				r.Detail = strings.Join(a, ",")
			} else {
				r.Detail = err.Error()
			}
		case "file":
			_, err := os.Stat(rest)
			if r.OK = err == nil; err != nil {
				r.Detail = err.Error()
			}
		default:
			r.Detail = "unknown probe"
		}
		enc.Encode(r)
	}
}
