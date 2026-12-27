package container

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"math"
	"net/url"
	"sort"
	"strconv"
	"strings"

	eco "github.com/PatchKeep/collectors/internal/ecosystem"
)

const (
	rpmTagName    = 1000
	rpmTagVersion = 1001
	rpmTagRelease = 1002
	rpmTagEpoch   = 1003
	rpmTagVendor  = 1011

	rpmTypeInt32  = 4
	rpmTypeString = 6
)

type rpmPkg struct {
	Name    string
	Version string
	Release string
	Epoch   uint32
	Vendor  string
}

// rpmDistroVendors matches host_rpm() in scripts/patchkeep-inventory.sh so
// container/image RPM origin classification enforces the exact same vendor
// boundary as host scans.
var rpmDistroVendors = map[string][]string{
	"rhel":          {"Red Hat, Inc."},
	"rocky":         {"Rocky Enterprise Software Foundation"},
	"almalinux":     {"AlmaLinux", "AlmaLinux OS Foundation"},
	"centos":        {"CentOS"},
	"ol":            {"Oracle America"},
	"amzn":          {"Amazon Linux", "Amazon.com"},
	"fedora":        {"Fedora Project"},
	"opensuse-leap": {"openSUSE"},
	"sles":          {"SUSE LLC <https://www.suse.com/>"},
}

func rpmOriginForVendor(distroID, vendor string) string {
	v := strings.TrimSpace(vendor)
	if v == "" || v == "(none)" {
		return "unknown"
	}
	for _, own := range rpmDistroVendors[strings.ToLower(distroID)] {
		if v == own {
			return "distribution"
		}
	}
	return "other"
}

// parseRPMDB reads an RPM SQLite database (/var/lib/rpm/rpmdb.sqlite or
// usr/lib/sysimage/rpm/rpmdb.sqlite) purely in Go stdlib (zero CGO, zero
// external commands) and returns CycloneDX components with
// strict vendor-derived patchkeep:rpm:origin properties.
func parseRPMDB(data []byte, vendorID, versionID string) ([]cdxComponent, error) {
	blobs, err := readSQLiteTableBlobs(data, "Packages")
	if err != nil {
		return nil, fmt.Errorf("parsing rpmdb.sqlite: %w", err)
	}
	distro := vendorID + "-" + versionID
	if k, ok := eco.RPMKey(vendorID, versionID); ok {
		distro = strings.TrimPrefix(k, "rpm-")
	}
	var comps []cdxComponent
	seen := map[string]bool{}
	for i, blob := range blobs {
		pkg, ok := parseRPMHeaderBlob(blob)
		if !ok {
			return nil, fmt.Errorf("malformed RPM header at row %d", i)
		}
		if pkg.Name == "gpg-pubkey" {
			continue
		}
		if pkg.Version == "" || pkg.Release == "" {
			return nil, fmt.Errorf("incomplete RPM header for %q (missing version or release)", pkg.Name)
		}
		ver := pkg.Version + "-" + pkg.Release
		dedupKey := fmt.Sprintf("%s\x00%d\x00%s\x00%s", pkg.Name, pkg.Epoch, ver, pkg.Vendor)
		if seen[dedupKey] {
			continue
		}
		seen[dedupKey] = true

		q := url.Values{}
		if versionID != "" {
			q.Set("distro", distro)
		}
		if pkg.Epoch > 0 {
			q.Set("epoch", strconv.FormatUint(uint64(pkg.Epoch), 10))
		}
		origin := rpmOriginForVendor(vendorID, pkg.Vendor)
		purl := fmt.Sprintf("pkg:rpm/%s/%s@%s?%s",
			url.PathEscape(vendorID), url.PathEscape(pkg.Name), url.PathEscape(ver), q.Encode())
		comps = append(comps, cdxComponent{
			Type:    "library",
			Name:    pkg.Name,
			Version: ver,
			PURL:    purl,
			Properties: []cdxProperty{
				{Name: "patchkeep:rpm:origin", Value: origin},
			},
		})
	}
	sort.Slice(comps, func(i, j int) bool {
		if comps[i].Name != comps[j].Name {
			return comps[i].Name < comps[j].Name
		}
		if comps[i].Version != comps[j].Version {
			return comps[i].Version < comps[j].Version
		}
		return comps[i].PURL < comps[j].PURL
	})
	return comps, nil
}

// parseRPMHeaderBlob decodes an exported RPM header (with or without the 8-byte
// RPM header magic prefix) and extracts NAME, VERSION, RELEASE, EPOCH, VENDOR.
func parseRPMHeaderBlob(blob []byte) (rpmPkg, bool) {
	if len(blob) >= 16 && blob[0] == 0x8e && blob[1] == 0xad && blob[2] == 0xe8 && blob[3] == 0x01 {
		blob = blob[8:]
	}
	if len(blob) < 8 {
		return rpmPkg{}, false
	}
	nindex := binary.BigEndian.Uint32(blob[0:4])
	hsize := binary.BigEndian.Uint32(blob[4:8])
	if nindex == 0 || nindex > 10000 {
		return rpmPkg{}, false
	}
	indexEnd := 8 + uint64(nindex)*16
	totalEnd := indexEnd + uint64(hsize)
	if totalEnd > uint64(len(blob)) {
		return rpmPkg{}, false
	}
	store := blob[indexEnd:totalEnd]
	var out rpmPkg
	for i := uint32(0); i < nindex; i++ {
		base := 8 + i*16
		tag := binary.BigEndian.Uint32(blob[base : base+4])
		typ := binary.BigEndian.Uint32(blob[base+4 : base+8])
		off := binary.BigEndian.Uint32(blob[base+8 : base+12])
		if uint64(off) >= uint64(len(store)) {
			continue
		}
		switch tag {
		case rpmTagName:
			if typ == rpmTypeString {
				out.Name = readCString(store[off:])
			}
		case rpmTagVersion:
			if typ == rpmTypeString {
				out.Version = readCString(store[off:])
			}
		case rpmTagRelease:
			if typ == rpmTypeString {
				out.Release = readCString(store[off:])
			}
		case rpmTagVendor:
			if typ == rpmTypeString {
				out.Vendor = readCString(store[off:])
			}
		case rpmTagEpoch:
			if typ == rpmTypeInt32 && uint64(off)+4 <= uint64(len(store)) {
				out.Epoch = binary.BigEndian.Uint32(store[off : off+4])
			}
		}
	}
	return out, out.Name != ""
}

func readCString(b []byte) string {
	if i := bytes.IndexByte(b, 0); i >= 0 {
		return string(b[:i])
	}
	return string(b)
}

// --- Minimal read-only SQLite 3 Table B-Tree reader (pure Go stdlib) ---

type sqliteVal struct {
	isInt  bool
	isBlob bool
	intVal int64
	strVal string
	blob   []byte
}

type sqliteReader struct {
	data     []byte
	pageSize int
	usable   int
	maxPages uint32
}

func readSQLiteTableBlobs(data []byte, tableName string) ([][]byte, error) {
	if len(data) < 100 || string(data[:16]) != "SQLite format 3\x00" {
		return nil, errors.New("not a SQLite 3 database")
	}
	pageSize := int(binary.BigEndian.Uint16(data[16:18]))
	if pageSize == 1 {
		pageSize = 65536
	}
	if pageSize < 512 || pageSize > 65536 || (pageSize&(pageSize-1)) != 0 {
		return nil, fmt.Errorf("invalid SQLite page size %d", pageSize)
	}
	reserved := int(data[20])
	usable := pageSize - reserved
	if usable < 480 {
		return nil, fmt.Errorf("invalid SQLite usable page size %d", usable)
	}
	r := &sqliteReader{
		data:     data,
		pageSize: pageSize,
		usable:   usable,
		maxPages: uint32(len(data) / pageSize),
	}
	if r.maxPages == 0 {
		return nil, errors.New("truncated SQLite database")
	}

	// 1. Locate rootpage of tableName in sqlite_master (page 1).
	var rootPage uint32
	err := r.walkTableBTree(1, map[uint32]bool{}, func(cols []sqliteVal) error {
		if len(cols) >= 4 && cols[0].strVal == "table" && cols[1].strVal == tableName && cols[3].isInt && cols[3].intVal > 0 && cols[3].intVal <= math.MaxUint32 {
			rootPage = uint32(cols[3].intVal)
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	if rootPage == 0 {
		return nil, fmt.Errorf("table %q not found", tableName)
	}

	// 2. Walk tableName B-tree and collect the BLOB column from each row.
	var blobs [][]byte
	err = r.walkTableBTree(rootPage, map[uint32]bool{}, func(cols []sqliteVal) error {
		if len(cols) >= 2 && cols[1].isBlob && len(cols[1].blob) > 0 {
			blobs = append(blobs, cols[1].blob)
			return nil
		}
		return fmt.Errorf("table %q row has empty or non-BLOB payload", tableName)
	})
	if err != nil {
		return nil, err
	}
	return blobs, nil
}

func (r *sqliteReader) page(pgno uint32) ([]byte, error) {
	if pgno == 0 || pgno > r.maxPages {
		return nil, fmt.Errorf("page %d out of range (max %d)", pgno, r.maxPages)
	}
	start := int(pgno-1) * r.pageSize
	end := start + r.pageSize
	if end > len(r.data) {
		return nil, fmt.Errorf("page %d truncated", pgno)
	}
	return r.data[start:end], nil
}

func (r *sqliteReader) walkTableBTree(pgno uint32, visited map[uint32]bool, fn func([]sqliteVal) error) error {
	if visited[pgno] {
		return fmt.Errorf("cycle in SQLite B-tree at page %d", pgno)
	}
	visited[pgno] = true

	pg, err := r.page(pgno)
	if err != nil {
		return err
	}
	hdrOff := 0
	if pgno == 1 {
		hdrOff = 100
	}
	if hdrOff+8 > len(pg) {
		return errors.New("truncated B-tree page header")
	}
	pageType := pg[hdrOff]
	cellCount := int(binary.BigEndian.Uint16(pg[hdrOff+3 : hdrOff+5]))

	switch pageType {
	case 0x05: // Interior table B-tree page
		if hdrOff+12 > len(pg) {
			return errors.New("truncated interior B-tree page header")
		}
		rightChild := binary.BigEndian.Uint32(pg[hdrOff+8 : hdrOff+12])
		ptrBase := hdrOff + 12
		if ptrBase+cellCount*2 > r.usable {
			return errors.New("interior B-tree cell pointer array out of bounds")
		}
		for i := 0; i < cellCount; i++ {
			cellOff := int(binary.BigEndian.Uint16(pg[ptrBase+i*2 : ptrBase+i*2+2]))
			if cellOff+4 > r.usable {
				return errors.New("interior B-tree cell out of bounds")
			}
			leftChild := binary.BigEndian.Uint32(pg[cellOff : cellOff+4])
			if err := r.walkTableBTree(leftChild, visited, fn); err != nil {
				return err
			}
		}
		return r.walkTableBTree(rightChild, visited, fn)

	case 0x0d: // Leaf table B-tree page
		ptrBase := hdrOff + 8
		if ptrBase+cellCount*2 > r.usable {
			return errors.New("leaf B-tree cell pointer array out of bounds")
		}
		for i := 0; i < cellCount; i++ {
			cellOff := int(binary.BigEndian.Uint16(pg[ptrBase+i*2 : ptrBase+i*2+2]))
			if cellOff >= r.usable {
				return errors.New("leaf B-tree cell out of bounds")
			}
			payloadSize, n1 := readSQLiteVarint(pg[cellOff:r.usable])
			if n1 == 0 {
				return errors.New("invalid payload size varint")
			}
			_, n2 := readSQLiteVarint(pg[cellOff+n1 : r.usable])
			if n2 == 0 {
				return errors.New("invalid rowid varint")
			}
			payload, err := r.readCellPayload(pg, cellOff+n1+n2, payloadSize)
			if err != nil {
				return err
			}
			cols, err := parseSQLiteRecord(payload)
			if err != nil {
				return err
			}
			if err := fn(cols); err != nil {
				return err
			}
		}
		return nil

	default:
		return fmt.Errorf("unexpected SQLite B-tree page type 0x%02x on page %d", pageType, pgno)
	}
}

func (r *sqliteReader) readCellPayload(pg []byte, off int, payloadSize uint64) ([]byte, error) {
	if payloadSize > uint64(len(r.data)) {
		return nil, errors.New("SQLite cell payload exceeds database size")
	}
	pSize := int(payloadSize)
	x := r.usable - 35
	if pSize <= x {
		if off+pSize > r.usable {
			return nil, errors.New("inline SQLite payload out of bounds")
		}
		out := make([]byte, pSize)
		copy(out, pg[off:off+pSize])
		return out, nil
	}
	m := ((r.usable - 12) * 32 / 255) - 23
	k := m + ((pSize - m) % (r.usable - 4))
	local := k
	if local > x {
		local = m
	}
	if local < 0 || off+local+4 > r.usable {
		return nil, errors.New("overflow SQLite payload header out of bounds")
	}
	out := make([]byte, 0, pSize)
	out = append(out, pg[off:off+local]...)
	nextPg := binary.BigEndian.Uint32(pg[off+local : off+local+4])
	seen := map[uint32]bool{}
	for len(out) < pSize {
		if nextPg == 0 || seen[nextPg] {
			return nil, errors.New("broken SQLite overflow chain")
		}
		seen[nextPg] = true
		opg, err := r.page(nextPg)
		if err != nil {
			return nil, err
		}
		nextPg = binary.BigEndian.Uint32(opg[0:4])
		chunk := r.usable - 4
		rem := pSize - len(out)
		if chunk > rem {
			chunk = rem
		}
		out = append(out, opg[4:4+chunk]...)
	}
	return out, nil
}

func parseSQLiteRecord(payload []byte) ([]sqliteVal, error) {
	hdrSize, n := readSQLiteVarint(payload)
	if n == 0 || hdrSize < uint64(n) || hdrSize > uint64(len(payload)) {
		return nil, errors.New("invalid SQLite record header")
	}
	var serialTypes []uint64
	pos := n
	for uint64(pos) < hdrSize {
		st, m := readSQLiteVarint(payload[pos:hdrSize])
		if m == 0 {
			return nil, errors.New("invalid SQLite serial type")
		}
		serialTypes = append(serialTypes, st)
		pos += m
	}
	dataPos := int(hdrSize)
	cols := make([]sqliteVal, len(serialTypes))
	for i, st := range serialTypes {
		switch {
		case st == 0:
			// NULL
		case st == 1:
			if dataPos+1 > len(payload) {
				return nil, errors.New("truncated int8")
			}
			cols[i] = sqliteVal{isInt: true, intVal: int64(int8(payload[dataPos]))}
			dataPos++
		case st == 2:
			if dataPos+2 > len(payload) {
				return nil, errors.New("truncated int16")
			}
			cols[i] = sqliteVal{isInt: true, intVal: int64(int16(binary.BigEndian.Uint16(payload[dataPos : dataPos+2])))}
			dataPos += 2
		case st == 3:
			if dataPos+3 > len(payload) {
				return nil, errors.New("truncated int24")
			}
			v := int32(payload[dataPos])<<24 | int32(payload[dataPos+1])<<16 | int32(payload[dataPos+2])<<8
			cols[i] = sqliteVal{isInt: true, intVal: int64(v >> 8)}
			dataPos += 3
		case st == 4:
			if dataPos+4 > len(payload) {
				return nil, errors.New("truncated int32")
			}
			cols[i] = sqliteVal{isInt: true, intVal: int64(int32(binary.BigEndian.Uint32(payload[dataPos : dataPos+4])))}
			dataPos += 4
		case st == 5:
			if dataPos+6 > len(payload) {
				return nil, errors.New("truncated int48")
			}
			var u uint64
			for j := 0; j < 6; j++ {
				u = (u << 8) | uint64(payload[dataPos+j])
			}
			if u&(1<<47) != 0 {
				u |= 0xffff000000000000
			}
			cols[i] = sqliteVal{isInt: true, intVal: int64(u)}
			dataPos += 6
		case st == 6:
			if dataPos+8 > len(payload) {
				return nil, errors.New("truncated int64")
			}
			cols[i] = sqliteVal{isInt: true, intVal: int64(binary.BigEndian.Uint64(payload[dataPos : dataPos+8]))}
			dataPos += 8
		case st == 7:
			if dataPos+8 > len(payload) {
				return nil, errors.New("truncated float64")
			}
			dataPos += 8
		case st == 8:
			cols[i] = sqliteVal{isInt: true, intVal: 0}
		case st == 9:
			cols[i] = sqliteVal{isInt: true, intVal: 1}
		case st >= 12 && st%2 == 0:
			szU := (st - 12) / 2
			rem := uint64(len(payload) - dataPos)
			if szU > rem {
				return nil, errors.New("truncated blob")
			}
			sz := int(szU)
			cols[i] = sqliteVal{isBlob: true, blob: payload[dataPos : dataPos+sz]}
			dataPos += sz
		case st >= 13 && st%2 == 1:
			szU := (st - 13) / 2
			rem := uint64(len(payload) - dataPos)
			if szU > rem {
				return nil, errors.New("truncated text")
			}
			sz := int(szU)
			cols[i] = sqliteVal{strVal: string(payload[dataPos : dataPos+sz])}
			dataPos += sz
		default:
			return nil, fmt.Errorf("unsupported SQLite serial type %d", st)
		}
	}
	return cols, nil
}

func readSQLiteVarint(b []byte) (uint64, int) {
	var v uint64
	for i := 0; i < len(b) && i < 9; i++ {
		if i == 8 {
			v = (v << 8) | uint64(b[i])
			return v, 9
		}
		v = (v << 7) | uint64(b[i]&0x7f)
		if b[i]&0x80 == 0 {
			return v, i + 1
		}
	}
	return 0, 0
}
