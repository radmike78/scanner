package access

import (
	"bufio"
	"errors"
	"io"
)

// LDAP messages are BER: each value is a tag, a length and its contents.
// Directories do not all write lengths the shortest way, which the stricter
// DER reader in the standard library refuses, so the little that LDAP needs
// is read and written here.

const (
	berUniversal   = 0
	berApplication = 1
	berContext     = 2

	berMax = 4 << 20 // the largest single message accepted from a directory
)

var errBER = errors.New("the directory sent something that is not LDAP")

type tlv struct {
	class, tag int
	compound   bool
	value      []byte
}

// octet narrows a number already known to fit in a byte.
func octet(n int) byte {
	if n < 0 || n > 0xff {
		return 0
	}
	return byte(n)
}

// ber writes one value.
func ber(class, tag int, compound bool, parts ...[]byte) []byte {
	n := 0
	for _, p := range parts {
		n += len(p)
	}
	head := octet((class&3)<<6 | tag&0x1f)
	if compound {
		head |= 0x20
	}
	out := []byte{head}
	switch {
	case n < 0x80:
		out = append(out, octet(n))
	case n < 1<<8:
		out = append(out, 0x81, octet(n))
	case n < 1<<16:
		out = append(out, 0x82, octet(n>>8), octet(n&0xff))
	default:
		out = append(out, 0x84, octet(n>>24&0xff), octet(n>>16&0xff), octet(n>>8&0xff), octet(n&0xff))
	}
	for _, p := range parts {
		out = append(out, p...)
	}
	return out
}

func berSeq(parts ...[]byte) []byte { return ber(berUniversal, 16, true, parts...) }
func berStr(s string) []byte        { return ber(berUniversal, 4, false, []byte(s)) }
func berBool(b bool) []byte {
	if b {
		return ber(berUniversal, 1, false, []byte{0xff})
	}
	return ber(berUniversal, 1, false, []byte{0})
}

// berNum writes a small non-negative number, as an INTEGER or with tag 10
// as an ENUMERATED.
func berNum(tag, n int) []byte {
	b := []byte{octet(n & 0xff)}
	for v := n >> 8; v > 0; v >>= 8 {
		b = append([]byte{octet(v & 0xff)}, b...)
	}
	if b[0]&0x80 != 0 {
		b = append([]byte{0}, b...)
	}
	return ber(berUniversal, tag, false, b)
}

// num reads a small number.
func (t tlv) num() (int, bool) {
	if t.compound || len(t.value) == 0 || len(t.value) > 4 {
		return 0, false
	}
	n := 0
	for _, b := range t.value {
		n = n<<8 | int(b)
	}
	return n, true
}

// parseTLV reads one value from the front of b.
func parseTLV(b []byte) (tlv, []byte, error) {
	if len(b) < 2 {
		return tlv{}, nil, errBER
	}
	t := tlv{class: int(b[0] >> 6), tag: int(b[0] & 0x1f), compound: b[0]&0x20 != 0}
	if t.tag == 0x1f {
		return tlv{}, nil, errBER // LDAP uses no tag that large
	}
	n, at := int(b[1]), 2
	if n&0x80 != 0 {
		count := n & 0x7f
		if count == 0 || count > 4 || len(b) < 2+count {
			return tlv{}, nil, errBER
		}
		n = 0
		for _, x := range b[2 : 2+count] {
			n = n<<8 | int(x)
		}
		at += count
	}
	if n < 0 || n > berMax || len(b)-at < n {
		return tlv{}, nil, errBER
	}
	t.value = b[at : at+n]
	return t, b[at+n:], nil
}

// children reads the values inside a compound one.
func (t tlv) children() ([]tlv, error) {
	if !t.compound {
		return nil, errBER
	}
	var out []tlv
	rest := t.value
	for len(rest) > 0 {
		var c tlv
		var err error
		if c, rest, err = parseTLV(rest); err != nil {
			return nil, err
		}
		out = append(out, c)
	}
	return out, nil
}

// readTLV reads one whole value from a connection.
func readTLV(r *bufio.Reader) (tlv, error) {
	head, err := r.Peek(2)
	if err != nil {
		return tlv{}, err
	}
	total := 2 + int(head[1])
	if head[1]&0x80 != 0 {
		count := int(head[1] & 0x7f)
		if count == 0 || count > 4 {
			return tlv{}, errBER
		}
		full, err := r.Peek(2 + count)
		if err != nil {
			return tlv{}, err
		}
		n := 0
		for _, x := range full[2:] {
			n = n<<8 | int(x)
		}
		if n < 0 || n > berMax {
			return tlv{}, errBER
		}
		total = 2 + count + n
	}
	buf := make([]byte, total)
	if _, err := io.ReadFull(r, buf); err != nil {
		return tlv{}, err
	}
	t, _, err := parseTLV(buf)
	return t, err
}
