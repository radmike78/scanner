package rpmdb

import (
	"encoding/binary"
	"errors"
	"fmt"
)

// Berkeley DB hash databases: /var/lib/rpm/Packages on RHEL 7 and 8,
// CentOS 7 and 8, Amazon Linux 2 and older SUSE. Keys are header numbers
// and values are header blobs, which are always larger than an item fits,
// so every value is an off-page item pointing at a chain of overflow pages.
//
// Layouts follow Berkeley DB's db_page.h. Page headers are written in the
// byte order of the machine that created the file; the metadata magic
// tells which.

const (
	bdbHashMagic     = 0x061561
	bdbPageHeader    = 26 // lsn(8) pgno(4) prev(4) next(4) entries(2) hf_offset(2) level(1) type(1)
	bdbHashUnsorted  = 2
	bdbOverflow      = 7
	bdbHash          = 13
	bdbItemOffPage   = 3
	bdbMaxPageSize   = 65536
	bdbMinPageSize   = 512
	bdbEncryptOffset = 24
)

func bdbBlobs(data []byte) ([][]byte, error) {
	if len(data) < 72 {
		return nil, errors.New("not a Berkeley DB file")
	}
	var order binary.ByteOrder = binary.LittleEndian
	switch {
	case binary.LittleEndian.Uint32(data[12:16]) == bdbHashMagic:
	case binary.BigEndian.Uint32(data[12:16]) == bdbHashMagic:
		order = binary.BigEndian
	default:
		return nil, errors.New("not a Berkeley DB hash database")
	}
	pageSize := int(order.Uint32(data[20:24]))
	if pageSize < bdbMinPageSize || pageSize > bdbMaxPageSize || pageSize&(pageSize-1) != 0 {
		return nil, fmt.Errorf("invalid page size %d", pageSize)
	}
	if data[bdbEncryptOffset] != 0 {
		return nil, errors.New("encrypted database")
	}
	nPages := len(data) / pageSize
	page := func(n uint32) ([]byte, error) {
		if n == 0 || int(n) >= nPages {
			return nil, fmt.Errorf("page %d out of range", n)
		}
		return data[int(n)*pageSize : int(n+1)*pageSize], nil
	}

	var out [][]byte
	for n := 1; n < nPages; n++ {
		pg := data[n*pageSize : (n+1)*pageSize]
		typ := pg[25]
		if typ != bdbHash && typ != bdbHashUnsorted {
			continue
		}
		entries := int(order.Uint16(pg[20:22]))
		if bdbPageHeader+2*entries > pageSize {
			return nil, fmt.Errorf("page %d: too many entries", n)
		}
		// Items alternate key, value; values are at odd indexes.
		for i := 1; i < entries; i += 2 {
			off := int(order.Uint16(pg[bdbPageHeader+2*i:]))
			if off+12 > pageSize || pg[off] != bdbItemOffPage {
				continue
			}
			next := order.Uint32(pg[off+4 : off+8])
			total := int(order.Uint32(pg[off+8 : off+12]))
			if total > maxHeader {
				return nil, fmt.Errorf("page %d: value of %d bytes", n, total)
			}
			blob := make([]byte, 0, total)
			seen := map[uint32]bool{}
			for next != 0 && len(blob) < total {
				if seen[next] {
					return nil, errors.New("overflow chain loops")
				}
				seen[next] = true
				op, err := page(next)
				if err != nil {
					return nil, err
				}
				if op[25] != bdbOverflow {
					return nil, fmt.Errorf("page %d is not an overflow page", next)
				}
				l := int(order.Uint16(op[22:24])) // hf_offset holds the data length on overflow pages
				if bdbPageHeader+l > pageSize {
					return nil, fmt.Errorf("overflow page %d: bad length", next)
				}
				blob = append(blob, op[bdbPageHeader:bdbPageHeader+l]...)
				next = order.Uint32(op[16:20])
			}
			if len(blob) != total {
				return nil, fmt.Errorf("value on page %d: read %d of %d bytes", n, len(blob), total)
			}
			out = append(out, blob)
		}
	}
	return out, nil
}
