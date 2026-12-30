package main

import (
	"encoding/binary"
	"errors"
	"net"
	"strings"
)

type question struct {
	name  string
	qtype uint16
	end   int // offset just past the question
}

func parseQuestion(b []byte) (question, error) {
	var q question
	if len(b) < 12 || binary.BigEndian.Uint16(b[4:]) < 1 {
		return q, errors.New("no question")
	}
	var labels []string
	i := 12
	for {
		if i >= len(b) {
			return q, errors.New("truncated name")
		}
		n := int(b[i])
		i++
		if n == 0 {
			break
		}
		if n > 63 || i+n > len(b) { // compression is not valid in a query's first name
			return q, errors.New("bad label")
		}
		labels = append(labels, string(b[i:i+n]))
		i += n
	}
	if i+4 > len(b) {
		return q, errors.New("truncated question")
	}
	q.name = strings.Join(labels, ".")
	q.qtype = binary.BigEndian.Uint16(b[i:])
	q.end = i + 4
	return q, nil
}

// answer replies to A queries with ip and to everything else with an empty
// success, so clients fall back to IPv4 instead of giving up.
func answer(query []byte, q question, ip net.IP) []byte {
	r := append([]byte(nil), query[:q.end]...)
	binary.BigEndian.PutUint16(r[2:], 0x8180)
	binary.BigEndian.PutUint16(r[4:], 1)
	binary.BigEndian.PutUint16(r[6:], 0)
	binary.BigEndian.PutUint16(r[8:], 0)
	binary.BigEndian.PutUint16(r[10:], 0)
	if ip4 := ip.To4(); q.qtype == 1 && ip4 != nil {
		binary.BigEndian.PutUint16(r[6:], 1)
		r = append(r, 0xc0, 12, 0, 1, 0, 1, 0, 0, 0, 1, 0, 4)
		r = append(r, ip4...)
	}
	return r
}

func typeName(t uint16) string {
	switch t {
	case 1:
		return "A"
	case 28:
		return "AAAA"
	case 16:
		return "TXT"
	case 15:
		return "MX"
	case 5:
		return "CNAME"
	case 33:
		return "SRV"
	case 65:
		return "HTTPS"
	}
	return "TYPE" + itoa(int(t))
}
