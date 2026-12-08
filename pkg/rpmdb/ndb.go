package rpmdb

import (
	"encoding/binary"
	"errors"
	"fmt"
)

// NDB, rpm's own package store (/usr/lib/sysimage/rpm/Packages.db), used by
// SUSE. Layout from rpm's lib/backend/ndb/rpmpkg.c: a 32-byte header, slot
// pages describing where each package's blob is, and blobs aligned to
// 16-byte blocks. Everything is little-endian.

const (
	ndbMagic      = 'R' | 'p'<<8 | 'm'<<16 | 'P'<<24
	ndbSlotMagic  = 'S' | 'l'<<8 | 'o'<<16 | 't'<<24
	ndbBlobMagic  = 'B' | 'l'<<8 | 'b'<<16 | 'S'<<24
	ndbHeaderSize = 32
	ndbSlotSize   = 16
	ndbPageSize   = 4096
	ndbBlockSize  = 16
	ndbBlobHead   = 16
)

func ndbBlobs(data []byte) ([][]byte, error) {
	le := binary.LittleEndian
	if len(data) < ndbHeaderSize || le.Uint32(data[0:4]) != ndbMagic {
		return nil, errors.New("not an rpm NDB database")
	}
	if v := le.Uint32(data[4:8]); v != 0 {
		return nil, fmt.Errorf("unsupported NDB version %d", v)
	}
	slotPages := int(le.Uint32(data[12:16]))
	if slotPages <= 0 || slotPages*ndbPageSize > len(data) {
		return nil, fmt.Errorf("invalid slot page count %d", slotPages)
	}
	var out [][]byte
	for off := ndbHeaderSize; off+ndbSlotSize <= slotPages*ndbPageSize; off += ndbSlotSize {
		s := data[off : off+ndbSlotSize]
		if le.Uint32(s[0:4]) != ndbSlotMagic {
			return nil, fmt.Errorf("bad slot at offset %d", off)
		}
		idx := le.Uint32(s[4:8])
		if idx == 0 {
			continue // free slot
		}
		blkOff, blkCnt := uint64(le.Uint32(s[8:12])), uint64(le.Uint32(s[12:16]))
		start, end := blkOff*ndbBlockSize, (blkOff+blkCnt)*ndbBlockSize
		if blkCnt == 0 || end > uint64(len(data)) || start+ndbBlobHead > end {
			return nil, fmt.Errorf("package %d: blob outside the file", idx)
		}
		b := data[start:end]
		if le.Uint32(b[0:4]) != ndbBlobMagic || le.Uint32(b[4:8]) != idx {
			return nil, fmt.Errorf("package %d: bad blob header", idx)
		}
		l := uint64(le.Uint32(b[12:16]))
		if ndbBlobHead+l > uint64(len(b)) {
			return nil, fmt.Errorf("package %d: blob longer than its blocks", idx)
		}
		out = append(out, b[ndbBlobHead:ndbBlobHead+l])
	}
	return out, nil
}
