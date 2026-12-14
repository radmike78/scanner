package rpmdb

import (
	"encoding/binary"
	"errors"
	"fmt"
	"math"
	"strings"
)

// A minimal, read-only SQLite reader: enough to walk one table's b-tree and
// read its rows, which is all rpm's database needs (table Packages, columns
// hnum INTEGER PRIMARY KEY and blob BLOB). Writing a reader rather than
// linking a SQLite engine keeps hostile image content away from a large C
// or transpiled code base, and keeps Krino a single static binary.
//
// The file format is documented at https://www.sqlite.org/fileformat2.html.

type sqliteDB struct {
	data     []byte
	pageSize int
	usable   int
	nPages   int
	wal      map[uint32][]byte // page number -> latest committed page from the WAL
}

func sqliteBlobs(db, wal []byte) ([][]byte, error) {
	s, err := openSQLite(db, wal)
	if err != nil {
		return nil, err
	}
	root, err := s.tableRoot("Packages")
	if err != nil {
		return nil, err
	}
	var out [][]byte
	err = s.walkTable(root, func(rowid int64, rec []byte) error {
		cols, err := recordColumns(rec)
		if err != nil {
			return err
		}
		// hnum is the rowid alias and is stored as NULL; the blob is the
		// second column.
		if len(cols) < 2 || cols[1].kind != colBlob {
			return nil
		}
		out = append(out, cols[1].raw)
		return nil
	})
	return out, err
}

func openSQLite(data, wal []byte) (*sqliteDB, error) {
	if len(data) < 100 || string(data[:16]) != "SQLite format 3\x00" {
		return nil, errors.New("not a SQLite database")
	}
	ps := int(binary.BigEndian.Uint16(data[16:18]))
	if ps == 1 {
		ps = 65536
	}
	if ps < 512 || ps > 65536 || ps&(ps-1) != 0 {
		return nil, fmt.Errorf("invalid page size %d", ps)
	}
	reserved := int(data[20])
	if enc := binary.BigEndian.Uint32(data[56:60]); enc != 0 && enc != 1 {
		// Only UTF-8 text matters here (the schema); rpm always uses it.
		return nil, fmt.Errorf("unsupported text encoding %d", enc)
	}
	s := &sqliteDB{data: data, pageSize: ps, usable: ps - reserved, nPages: len(data) / ps}
	if s.usable < 480 {
		return nil, errors.New("invalid reserved space")
	}
	if len(wal) > 0 {
		pages, size, err := readWAL(wal, ps)
		if err != nil {
			return nil, fmt.Errorf("write-ahead log: %w", err)
		}
		s.wal = pages
		if size > 0 {
			s.nPages = int(size)
		}
	}
	return s, nil
}

// page returns page n (1-based), from the WAL if it holds a newer copy.
func (s *sqliteDB) page(n uint32) ([]byte, error) {
	if n == 0 || int64(n) > int64(s.nPages) && s.wal[n] == nil {
		return nil, fmt.Errorf("page %d out of range", n)
	}
	if p, ok := s.wal[n]; ok {
		return p, nil
	}
	if s.pageSize <= 0 || int64(n) > int64(len(s.data)/s.pageSize) {
		return nil, fmt.Errorf("page %d past end of file", n)
	}
	off := int(n-1) * s.pageSize
	return s.data[off : off+s.pageSize], nil
}

// tableRoot finds a table's root page in sqlite_master (page 1).
func (s *sqliteDB) tableRoot(name string) (uint32, error) {
	var root uint32
	err := s.walkTable(1, func(_ int64, rec []byte) error {
		cols, err := recordColumns(rec)
		if err != nil || len(cols) < 4 {
			return nil
		}
		if cols[0].text() == "table" && strings.EqualFold(cols[1].text(), name) {
			id := cols[3].int
			if cols[3].kind != colInt || id <= 0 || id > math.MaxUint32 {
				return errors.New("invalid root page")
			}
			root = uint32(id)
		}
		return nil
	})
	if err != nil {
		return 0, err
	}
	if root == 0 {
		return 0, fmt.Errorf("no %s table", name)
	}
	return root, nil
}

// walkTable visits every row of the table b-tree rooted at page root.
func (s *sqliteDB) walkTable(root uint32, visit func(rowid int64, record []byte) error) error {
	seen := map[uint32]bool{}
	var walk func(n uint32, depth int) error
	walk = func(n uint32, depth int) error {
		if depth > 64 {
			return errors.New("b-tree too deep")
		}
		if seen[n] {
			return fmt.Errorf("page %d visited twice", n)
		}
		seen[n] = true
		pg, err := s.page(n)
		if err != nil {
			return err
		}
		h := 0
		if n == 1 {
			h = 100 // page 1 starts with the file header
		}
		if h+8 > len(pg) {
			return errors.New("short page")
		}
		typ := pg[h]
		cells := int(binary.BigEndian.Uint16(pg[h+3 : h+5]))
		hdrLen := 8
		if typ == 0x05 {
			hdrLen = 12
		} else if typ != 0x0d {
			return fmt.Errorf("page %d is not a table b-tree page (type %#x)", n, typ)
		}
		ptrs := h + hdrLen
		if ptrs+2*cells > len(pg) {
			return errors.New("cell pointers past end of page")
		}
		for i := 0; i < cells; i++ {
			off := int(binary.BigEndian.Uint16(pg[ptrs+2*i:]))
			if off >= len(pg) {
				return errors.New("cell offset past end of page")
			}
			if typ == 0x05 {
				if off+4 > len(pg) {
					return errors.New("short interior cell")
				}
				if err := walk(binary.BigEndian.Uint32(pg[off:]), depth+1); err != nil {
					return err
				}
				continue
			}
			rowid, rec, err := s.leafCell(pg, off)
			if err != nil {
				return err
			}
			if err := visit(rowid, rec); err != nil {
				return err
			}
		}
		if typ == 0x05 {
			return walk(binary.BigEndian.Uint32(pg[h+8:h+12]), depth+1)
		}
		return nil
	}
	return walk(root, 0)
}

// leafCell reads a table leaf cell: payload size, rowid, payload, and the
// overflow chain when the payload does not fit on the page.
func (s *sqliteDB) leafCell(pg []byte, off int) (int64, []byte, error) {
	size, n := varint(pg[off:])
	// A payload cannot be larger than the files it is stored in; checking
	// that before allocating keeps a forged size from reserving memory.
	if n == 0 || size > maxHeader*2 || s.pageSize < 512 || s.pageSize > 65536 || s.usable < 480 || s.usable > s.pageSize {
		return 0, nil, errors.New("invalid cell or page size")
	}
	if int(size) > len(s.data) && (int(size)-len(s.data)+s.pageSize-1)/s.pageSize > len(s.wal) {
		return 0, nil, errors.New("bad payload size")
	}
	off += n
	rowid, n := varint(pg[off:])
	if n == 0 {
		return 0, nil, errors.New("bad rowid")
	}
	off += n
	P := int(size)
	U := s.usable
	X := U - 35
	local := P
	if P > X {
		M := ((U - 12) * 32 / 255) - 23
		K := M + ((P - M) % (U - 4))
		if K <= X {
			local = K
		} else {
			local = M
		}
	}
	if off+local > len(pg) {
		return 0, nil, errors.New("cell payload past end of page")
	}
	out := make([]byte, 0, P)
	out = append(out, pg[off:off+local]...)
	if local == P {
		return signedRowID(rowid), out, nil
	}
	if off+local+4 > len(pg) {
		return 0, nil, errors.New("missing overflow pointer")
	}
	next := binary.BigEndian.Uint32(pg[off+local:])
	seen := map[uint32]bool{}
	for len(out) < P {
		if next == 0 || seen[next] {
			return 0, nil, errors.New("broken overflow chain")
		}
		seen[next] = true
		op, err := s.page(next)
		if err != nil {
			return 0, nil, err
		}
		take := min(P-len(out), U-4)
		out = append(out, op[4:4+take]...)
		next = binary.BigEndian.Uint32(op[:4])
	}
	return signedRowID(rowid), out, nil
}

// SQLite rowids use a signed two’s complement 64-bit pattern.
func signedRowID(v uint64) int64 {
	if v > math.MaxInt64 {
		return math.MinInt64 + int64(v&math.MaxInt64)
	}
	return int64(v)
}

// varint decodes SQLite's big-endian variable-length integer (1-9 bytes).
// It returns the number of bytes read, 0 when the input is too short.
func varint(b []byte) (uint64, int) {
	var v uint64
	for i := 0; i < 9; i++ {
		if i >= len(b) {
			return 0, 0
		}
		if i == 8 {
			return v<<8 | uint64(b[i]), 9
		}
		v = v<<7 | uint64(b[i]&0x7f)
		if b[i]&0x80 == 0 {
			return v, i + 1
		}
	}
	return v, 9
}

type colKind int

const (
	colNull colKind = iota
	colInt
	colBlob
	colText
	colOther
)

type column struct {
	kind colKind
	int  int64
	raw  []byte
}

func (c column) text() string {
	if c.kind == colText {
		return string(c.raw)
	}
	return ""
}

// recordColumns decodes a record: a header of serial types, then the values.
func recordColumns(rec []byte) ([]column, error) {
	hlen, n := varint(rec)
	if n <= 0 || hlen > uint64(len(rec)) || hlen > 9*(32767+1) {
		return nil, errors.New("bad record header")
	}
	end := int(hlen)
	if end < n {
		return nil, errors.New("short record header")
	}
	var types []uint64
	for p := n; p < end; {
		// SQLite limits a record to at most 32767 columns, even in custom builds.
		if len(types) >= 32767 {
			return nil, errors.New("too many record columns")
		}
		t, k := varint(rec[p:end])
		if k == 0 {
			return nil, errors.New("bad serial type")
		}
		types = append(types, t)
		p += k
	}
	body := end
	cols := make([]column, 0, len(types))
	for _, t := range types {
		var size int
		c := column{}
		switch {
		case t == 0:
			c.kind = colNull
		case t >= 1 && t <= 6:
			size = int(t)
			if t == 5 {
				size = 6
			} else if t == 6 {
				size = 8
			}
			c.kind = colInt
		case t == 7:
			size, c.kind = 8, colOther
		case t == 8 || t == 9:
			c.kind, c.int = colInt, int64(t-8)
		case t >= 12:
			length := (t - 12) / 2
			if length > math.MaxInt || int(length) > len(rec)-body {
				return nil, errors.New("record value past end")
			}
			size, c.kind = int(length), colBlob
			if t%2 != 0 {
				c.kind = colText
			}
		default:
			return nil, fmt.Errorf("reserved serial type %d", t)
		}
		if size < 0 || size > len(rec)-body {
			return nil, errors.New("record value past end")
		}
		v := rec[body : body+size]
		if c.kind == colInt && size > 0 {
			var x int64
			if v[0]&0x80 != 0 {
				x = -1
			}
			for _, b := range v {
				x = x<<8 | int64(b)
			}
			c.int = x
		}
		c.raw = v
		body += size
		cols = append(cols, c)
	}
	return cols, nil
}

// readWAL returns the latest committed copy of each page in a write-ahead
// log, and the database size in pages after the last commit. Frames after
// the last commit, frames from an older log generation (salt mismatch) and
// frames whose running checksum breaks are ignored, as SQLite itself does.
func readWAL(wal []byte, pageSize int) (map[uint32][]byte, uint32, error) {
	if len(wal) < 32 {
		return nil, 0, nil // an empty or truncated log holds nothing committed
	}
	magic := binary.BigEndian.Uint32(wal[0:4])
	var order binary.ByteOrder
	switch magic {
	case 0x377f0682:
		order = binary.LittleEndian
	case 0x377f0683:
		order = binary.BigEndian
	default:
		return nil, 0, errors.New("bad magic")
	}
	if int(binary.BigEndian.Uint32(wal[8:12])) != pageSize {
		return nil, 0, errors.New("page size differs from the database")
	}
	salt1, salt2 := binary.BigEndian.Uint32(wal[16:20]), binary.BigEndian.Uint32(wal[20:24])
	s0, s1 := walChecksum(order, wal[0:24], 0, 0)
	if s0 != binary.BigEndian.Uint32(wal[24:28]) || s1 != binary.BigEndian.Uint32(wal[28:32]) {
		return nil, 0, nil // header checksum fails: the log is not valid, use the database alone
	}
	committed := map[uint32][]byte{}
	pending := map[uint32][]byte{}
	var size uint32
	for off := 32; off+24+pageSize <= len(wal); off += 24 + pageSize {
		fh := wal[off : off+24]
		if binary.BigEndian.Uint32(fh[8:12]) != salt1 || binary.BigEndian.Uint32(fh[12:16]) != salt2 {
			break
		}
		s0, s1 = walChecksum(order, fh[0:8], s0, s1)
		s0, s1 = walChecksum(order, wal[off+24:off+24+pageSize], s0, s1)
		if s0 != binary.BigEndian.Uint32(fh[16:20]) || s1 != binary.BigEndian.Uint32(fh[20:24]) {
			break
		}
		pg := binary.BigEndian.Uint32(fh[0:4])
		pending[pg] = wal[off+24 : off+24+pageSize]
		if commit := binary.BigEndian.Uint32(fh[4:8]); commit != 0 {
			for k, v := range pending {
				committed[k] = v
			}
			pending = map[uint32][]byte{}
			size = commit
		}
	}
	return committed, size, nil
}

func walChecksum(order binary.ByteOrder, b []byte, s0, s1 uint32) (uint32, uint32) {
	for i := 0; i+8 <= len(b); i += 8 {
		s0 += order.Uint32(b[i:]) + s1
		s1 += order.Uint32(b[i+4:]) + s0
	}
	return s0, s1
}
