package parsers_test

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"hash/crc32"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
	"unicode/utf16"

	"github.com/Velocidex/ordereddict"
	"github.com/stretchr/testify/require"
	"www.velocidex.com/golang/velociraptor/accessors"
	"www.velocidex.com/golang/velociraptor/acls"
	"www.velocidex.com/golang/velociraptor/constants"
	"www.velocidex.com/golang/velociraptor/utils"
	vql_subsystem "www.velocidex.com/golang/velociraptor/vql"
	"www.velocidex.com/golang/velociraptor/vql/acl_managers"
	"www.velocidex.com/golang/velociraptor/vql/parsers"
	vfilter "www.velocidex.com/golang/vfilter"
	"www.velocidex.com/golang/vfilter/types"

	_ "www.velocidex.com/golang/velociraptor/accessors/file"
	_ "www.velocidex.com/golang/velociraptor/accessors/ntfs"
	_ "www.velocidex.com/golang/velociraptor/accessors/zip"
	_ "www.velocidex.com/golang/velociraptor/vql/common"
	_ "www.velocidex.com/golang/velociraptor/vql/functions"
)

// denyFilesystemWriteACLManager verifies that leveldb() never requests
// FILESYSTEM_WRITE permission through VQL ACL checks.
type denyFilesystemWriteACLManager struct {
	acl_managers.NullACLManager
}

func (m denyFilesystemWriteACLManager) CheckAccess(
	permission ...acls.ACL_PERMISSION) (bool, error) {
	for _, p := range permission {
		if p == acls.FILESYSTEM_WRITE {
			return false, errors.New("FILESYSTEM_WRITE denied in read-only test")
		}
	}
	return true, nil
}

func makeReadOnlyTestScope(logBuf *bytes.Buffer) vfilter.Scope {
	scope := vql_subsystem.MakeScope()
	scope.AppendVars(ordereddict.NewDict().
		Set(vql_subsystem.ACL_MANAGER_VAR, denyFilesystemWriteACLManager{}))
	if logBuf != nil {
		scope.SetLogger(utils.WriteLogger{Writer: logBuf})
	} else {
		scope.SetLogger(utils.WriteLogger{Writer: os.Stderr})
	}
	return scope
}

var leveldbCastagnoliTable = crc32.MakeTable(crc32.Castagnoli)

func maskLevelDBCRC(crc uint32) uint32 {
	return ((crc >> 15) | (crc << 17)) + 0xa282ead8
}

func buildLevelDBWALFrame(recordType byte, payload []byte) []byte {
	var hdr [7]byte
	crc := crc32.Update(0, leveldbCastagnoliTable, []byte{recordType})
	crc = crc32.Update(crc, leveldbCastagnoliTable, payload)
	binary.LittleEndian.PutUint32(hdr[0:4], maskLevelDBCRC(crc))
	binary.LittleEndian.PutUint16(hdr[4:6], uint16(len(payload)))
	hdr[6] = recordType
	out := make([]byte, 0, 7+len(payload))
	out = append(out, hdr[:]...)
	out = append(out, payload...)
	return out
}

func appendVarintBytes(dst []byte, b []byte) []byte {
	var tmp [binary.MaxVarintLen64]byte
	n := binary.PutUvarint(tmp[:], uint64(len(b)))
	dst = append(dst, tmp[:n]...)
	return append(dst, b...)
}

func appendVarintU64(dst []byte, v uint64) []byte {
	var tmp [binary.MaxVarintLen64]byte
	n := binary.PutUvarint(tmp[:], v)
	return append(dst, tmp[:n]...)
}

type testBatchOp struct {
	del bool
	key []byte
	val []byte
}

func buildLevelDBWriteBatch(seq uint64, ops []testBatchOp) []byte {
	buf := make([]byte, 12)
	binary.LittleEndian.PutUint64(buf[0:8], seq)
	binary.LittleEndian.PutUint32(buf[8:12], uint32(len(ops)))
	for _, op := range ops {
		if op.del {
			buf = append(buf, 0x00)
			buf = appendVarintBytes(buf, op.key)
		} else {
			buf = append(buf, 0x01)
			buf = appendVarintBytes(buf, op.key)
			buf = appendVarintBytes(buf, op.val)
		}
	}
	return buf
}

func buildMinimalManifest(logNum, nextFileNum, lastSeq uint64) []byte {
	var edit []byte
	edit = appendVarintU64(edit, 1)
	edit = appendVarintBytes(edit, []byte("leveldb.BytewiseComparator"))
	edit = appendVarintU64(edit, 2)
	edit = appendVarintU64(edit, logNum)
	edit = appendVarintU64(edit, 3)
	edit = appendVarintU64(edit, nextFileNum)
	edit = appendVarintU64(edit, 4)
	edit = appendVarintU64(edit, lastSeq)
	return buildLevelDBWALFrame(1, edit)
}

func encodeUTF16LE(s string) []byte {
	u16 := utf16.Encode([]rune(s))
	out := make([]byte, len(u16)*2)
	for i, v := range u16 {
		binary.LittleEndian.PutUint16(out[i*2:], v)
	}
	return out
}

func evalVQLRows(t *testing.T, scope vfilter.Scope, query string) []*ordereddict.Dict {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	stmts, err := vfilter.MultiParse(query)
	require.NoError(t, err)
	var rows []*ordereddict.Dict
	for _, stmt := range stmts {
		ch := stmt.Eval(ctx, scope)
		for row := range ch {
			if d, ok := row.(*ordereddict.Dict); ok {
				rows = append(rows, d)
			}
		}
	}
	require.NoError(t, ctx.Err())
	return rows
}

func TestLevelDBPluginMetadataPermissions(t *testing.T) {
	scope := makeReadOnlyTestScope(nil)
	defer scope.Close()

	typeMap := types.NewTypeMap()
	info := parsers.LevelDBPlugin{}.Info(scope, typeMap)
	require.Equal(t, "leveldb", info.Name)
	require.Equal(t, 2, info.Version)

	permsAny, ok := info.Metadata.Get("permissions")
	require.True(t, ok)
	require.Equal(t, acls.FILESYSTEM_READ.String(), permsAny)
}

type trackingReadSeekCloser struct {
	accessors.ReadSeekCloser
	inFlight *atomic.Int64
	closed   atomic.Bool
}

func (t *trackingReadSeekCloser) Close() error {
	if t.closed.CompareAndSwap(false, true) {
		t.inFlight.Add(-1)
	}
	return t.ReadSeekCloser.Close()
}

type trackingZipAccessor struct {
	accessors.FileSystemAccessor
	opens    *atomic.Int64
	inFlight *atomic.Int64
}

func (a *trackingZipAccessor) New(scope vfilter.Scope) (accessors.FileSystemAccessor, error) {
	inner, err := a.FileSystemAccessor.New(scope)
	if err != nil {
		return nil, err
	}
	return &trackingZipAccessor{
		FileSystemAccessor: inner,
		opens:              a.opens,
		inFlight:           a.inFlight,
	}, nil
}

func (a *trackingZipAccessor) OpenWithOSPath(path *accessors.OSPath) (accessors.ReadSeekCloser, error) {
	fd, err := a.FileSystemAccessor.OpenWithOSPath(path)
	if err != nil {
		return nil, err
	}
	a.opens.Add(1)
	a.inFlight.Add(1)
	return &trackingReadSeekCloser{ReadSeekCloser: fd, inFlight: a.inFlight}, nil
}

func TestLevelDBOfficialSessionStorageZip(t *testing.T) {
	zipAbs, err := filepath.Abs(filepath.Join(
		"..", "..", "artifacts", "testdata", "files", "Session Storage.zip"))
	require.NoError(t, err)
	require.FileExists(t, zipAbs)

	zipSpec := fmt.Sprintf(
		`{"DelegateAccessor":"file","DelegatePath":%q,"Path":"/Session Storage"}`,
		zipAbs)

	logBuf := &bytes.Buffer{}
	scope := makeReadOnlyTestScope(logBuf)
	defer scope.Close()

	baseZip, err := accessors.GetAccessor("zip", scope)
	require.NoError(t, err)
	var opens, inFlight atomic.Int64
	dm := accessors.GetManager(scope)
	dm.Register(accessors.DescribeAccessor(&trackingZipAccessor{
		FileSystemAccessor: baseZip,
		opens:              &opens,
		inFlight:           &inFlight,
	}, accessors.AccessorDescriptor{Name: "tracking_zip_test"}))

	scope.AppendVars(ordereddict.NewDict().
		Set(constants.SCOPE_DEVICE_MANAGER, dm).
		Set("ZipStoreSpec", zipSpec))

	rows := evalVQLRows(t, scope, `
		SELECT Key, Value, Status, Type, Sequence, SequenceValid,
		       File, FileNumber, Offset, BatchIndex, Level, InManifest, CRCValid
		FROM leveldb(file=ZipStoreSpec, accessor="tracking_zip_test")
	`)
	require.Len(t, rows, 865, "logs: %s", logBuf.String())
	require.Greater(t, opens.Load(), int64(0))
	require.Zero(t, inFlight.Load(), "all opened file handles must be closed after WalkStore")

	counts := map[string]int{}
	for _, r := range rows {
		st, _ := r.GetString("Status")
		counts[st]++

		fileCol, _ := r.GetString("File")
		require.False(t, strings.ContainsAny(fileCol, "/\\"),
			"File column must be basename-only for cross-OS determinism: %q", fileCol)

		typ, _ := r.GetString("Type")
		if typ == "Deletion" {
			valAny, pres := r.Get("Value")
			require.True(t, pres)
			require.Equal(t, "", valAny,
				"Deletion tombstones must emit empty string Value so utf16() does not error on NULL")
		}
	}
	require.Equal(t, 16, counts["Live"])
	require.Equal(t, 103, counts["Superseded"])
	require.Equal(t, 746, counts["Deleted"])

	// Verify LIMIT cancels WalkStore cleanly without leaking open file handles.
	limited := evalVQLRows(t, scope, `
		SELECT Key, Status FROM leveldb(file=ZipStoreSpec, accessor="tracking_zip_test") LIMIT 3
	`)
	require.Len(t, limited, 3)
	require.Eventually(t, func() bool {
		return inFlight.Load() == 0
	}, 2*time.Second, 10*time.Millisecond, "all opened file handles must close promptly on LIMIT cancel")
}

func TestLevelDBHotTruncatedWALAndManifestFallback(t *testing.T) {
	baseDir := t.TempDir()
	storeDir := filepath.Join(baseDir, "real_store")
	require.NoError(t, os.MkdirAll(storeDir, 0o755))

	closedGUID := "11111111_2222_3333_4444_555555555555"
	activeGUID := "aaaaaaaa_bbbb_cccc_dddd_eeeeeeeeeeee"

	require.NoError(t, os.WriteFile(
		filepath.Join(storeDir, "CURRENT"), []byte("MANIFEST-000001\n"), 0o644))
	require.NoError(t, os.WriteFile(
		filepath.Join(storeDir, "MANIFEST-000001"),
		buildMinimalManifest(3, 4, 10), 0o644))

	var wal bytes.Buffer
	// Batch 1 (seq 1..3): closed tab written earlier, plus map-10 to test prefix isolation.
	b1 := buildLevelDBWriteBatch(1, []testBatchOp{
		{key: []byte("namespace-" + closedGUID + "-https://closed.example/"), val: []byte("1")},
		{key: []byte("map-1-secret"), val: encodeUTF16LE("old-token")},
		{key: []byte("map-10-other"), val: encodeUTF16LE("must-not-collide-with-map-1")},
	})
	wal.Write(buildLevelDBWALFrame(1, b1))

	// Batch 2 (seq 5..8): close tab 1 with tombstones, open active tab 2.
	b2 := buildLevelDBWriteBatch(5, []testBatchOp{
		{del: true, key: []byte("namespace-" + closedGUID + "-https://closed.example/")},
		{del: true, key: []byte("map-1-secret")},
		{key: []byte("namespace-" + activeGUID + "-https://active.example/"), val: []byte("2")},
		{key: []byte("map-2-user"), val: encodeUTF16LE("alice")},
	})
	wal.Write(buildLevelDBWALFrame(1, b2))

	// Append an 11-byte truncated WAL frame tail simulating a live running browser.
	wal.Write([]byte{0x12, 0x34, 0x56, 0x78, 0x20, 0x00, 0x01, 't', 'a', 'i', 'l'})

	walPath := filepath.Join(storeDir, "000003.log")
	require.NoError(t, os.WriteFile(walPath, wal.Bytes(), 0o644))

	// Unreferenced older WAL file (000002.log < LogNumber 3) with higher stale sequence (seq=50)
	// than a compacted base-level sequence=0 entry, verifying InManifest rank priority.
	orphanBatch := buildLevelDBWriteBatch(50, []testBatchOp{
		{key: []byte("compacted-key"), val: []byte("stale-orphan-v1")},
	})
	require.NoError(t, os.WriteFile(
		filepath.Join(storeDir, "000002.log"),
		buildLevelDBWALFrame(1, orphanBatch), 0o644))

	// Add sequence=0 entry in active 000003.log to verify InManifest outranks Orphaned in _Rank.
	var walWithBase bytes.Buffer
	walWithBase.Write(buildLevelDBWALFrame(1, buildLevelDBWriteBatch(0, []testBatchOp{
		{key: []byte("compacted-key"), val: []byte("active-manifest-v2")},
	})))
	walWithBase.Write(wal.Bytes())
	require.NoError(t, os.WriteFile(walPath, walWithBase.Bytes(), 0o644))

	logBuf := &bytes.Buffer{}
	scope := makeReadOnlyTestScope(logBuf)
	defer scope.Close()
	scope.AppendVars(ordereddict.NewDict().
		Set("StoreDir", storeDir).
		Set("WalPath", walPath))

	// 1. Hot truncated-WAL directory walk (runs unconditionally on all OSes including Windows).
	rows := evalVQLRows(t, scope, `
		SELECT Key, Value, Status, Type, Sequence, InManifest, File, FileNumber, Offset, BatchIndex
		FROM leveldb(file=StoreDir)
	`)
	statusCounts := map[string]int{}
	for _, r := range rows {
		st, _ := r.GetString("Status")
		statusCounts[st]++
	}
	require.Equal(t, 0, statusCounts["Live"])
	require.Equal(t, 4, statusCounts["Indeterminate"], "logs: %s", logBuf.String())
	require.Equal(t, 4, statusCounts["Deleted"])
	require.Equal(t, 1, statusCounts["Orphaned"])
	require.Contains(t, logBuf.String(), "WAL_TRUNCATED_FRAME")

	// Verify InManifest rank priority prevents stale Orphaned (seq=50) from clobbering
	// an InManifest record with compacted sequence=0.
	rankedWinner := evalVQLRows(t, scope, `
		LET Latest <= to_dict(item={
		  SELECT Key AS _key,
		         Value AS _value,
		         format(format="%01d|%01d|%020d|%020d|%012d|%010d",
		                args=[if(condition=SequenceValid, then=1, else=0),
		                      if(condition=InManifest, then=1, else=0),
		                      Sequence, FileNumber, Offset, BatchIndex]) AS _Rank
		  FROM leveldb(file=StoreDir)
		  WHERE Key = "compacted-key" AND Type = "Value"
		  ORDER BY _Rank
		})
		SELECT get(item=Latest, field="compacted-key") AS Winner FROM scope()
	`)
	require.Len(t, rankedWinner, 1)
	winVal, _ := rankedWinner[0].GetString("Winner")
	require.Equal(t, "active-manifest-v2", winVal)

	// skip_orphans=TRUE excludes 000002.log.
	noOrphanRows := evalVQLRows(t, scope, `
		SELECT Key, File, Status FROM leveldb(file=StoreDir, skip_orphans=TRUE)
	`)
	require.Len(t, noOrphanRows, 8)
	for _, r := range noOrphanRows {
		f, _ := r.GetString("File")
		require.Equal(t, "000003.log", f)
	}

	// raw=TRUE emits single-pass Unclassified records for every entry.
	rawRows := evalVQLRows(t, scope, `
		SELECT Key, Status FROM leveldb(file=StoreDir, raw=TRUE)
	`)
	require.Len(t, rawRows, 9)
	for _, r := range rawRows {
		st, _ := r.GetString("Status")
		require.Equal(t, "Unclassified", st)
	}

	// 2. Direct single-file ScanFile mode (unconditional cross-OS coverage including Windows).
	logBuf.Reset()
	directSingle := evalVQLRows(t, scope, `
		SELECT Key, Status, File, FileNumber FROM leveldb(file=WalPath, active_only=TRUE)
	`)
	require.Len(t, directSingle, 8)
	require.Contains(t, logBuf.String(), "WARN:leveldb: active_only ignored")
	for _, r := range directSingle {
		st, _ := r.GetString("Status")
		f, _ := r.GetString("File")
		require.Equal(t, "Unclassified", st)
		require.Equal(t, "000003.log", f)
	}

	// 3. active_only=TRUE filters tombstones and orphans before counting max_records.
	logBuf.Reset()
	activeOnly := evalVQLRows(t, scope, `
		SELECT Key, Status FROM leveldb(file=StoreDir, active_only=TRUE, max_records=4)
	`)
	require.Len(t, activeOnly, 4)
	require.NotContains(t, logBuf.String(), "truncated output after max_records")
	for _, r := range activeOnly {
		st, _ := r.GetString("Status")
		require.Equal(t, "Indeterminate", st)
	}

	// 4. Corrupt MANIFEST degrades all records to Indeterminate; active rank-ordered
	// reconstruction still excludes tombstoned closed.example and rescues active.example.
	corruptStore := filepath.Join(baseDir, "corrupt_manifest_store")
	require.NoError(t, os.MkdirAll(corruptStore, 0o755))
	require.NoError(t, os.WriteFile(
		filepath.Join(corruptStore, "CURRENT"), []byte("MANIFEST-000099\n"), 0o644))
	require.NoError(t, os.WriteFile(
		filepath.Join(corruptStore, "000003.log"), wal.Bytes(), 0o644))
	scope.AppendVars(ordereddict.NewDict().Set("CorruptStore", corruptStore))

	activeTabs := evalVQLRows(t, scope, `
		LET ActiveDict <= to_dict(item={
		  SELECT Key AS _key,
		         dict(Value=Value, Type=Type, Status=Status) AS _value,
		         format(format="%01d|%01d|%020d|%020d|%012d|%010d",
		                args=[if(condition=SequenceValid, then=1, else=0),
		                      if(condition=InManifest, then=1, else=0),
		                      Sequence, FileNumber, Offset, BatchIndex]) AS _Rank
		  FROM leveldb(file=CorruptStore)
		  WHERE Status IN ("Live", "Indeterminate")
		  ORDER BY _Rank
		})
		SELECT _value.Status AS Status,
		       parse_string_with_regex(
		         string=_key,
		         regex='^namespace-(?P<GUID>[0-9A-Za-z_]{36})-(?P<URL>.+)$').URL AS URL
		FROM items(item=ActiveDict)
		WHERE _value.Type = "Value" AND URL
	`)
	require.Len(t, activeTabs, 1)
	urlVal, _ := activeTabs[0].GetString("URL")
	stVal, _ := activeTabs[0].GetString("Status")
	require.Equal(t, "https://active.example/", urlVal)
	require.Equal(t, "Indeterminate", stVal)

	// 5. Reject non-regular files (such as character devices or FIFOs) in single-file mode.
	t.Run("RefuseNonRegularSingleFile", func(t *testing.T) {
		if runtime.GOOS == "windows" {
			t.Skip("Windows file accessor treats single-component NUL as a drive lookup")
		}
		st, err := os.Stat(os.DevNull)
		if err != nil || st.Mode().IsRegular() {
			t.Skip("os.DevNull is not a non-regular file on this host")
		}
		var devLog bytes.Buffer
		devScope := makeReadOnlyTestScope(&devLog)
		defer devScope.Close()
		devScope.AppendVars(ordereddict.NewDict().Set("DevNullPath", os.DevNull))

		devRows := evalVQLRows(t, devScope, `SELECT * FROM leveldb(file=DevNullPath)`)
		require.Empty(t, devRows)
		require.Contains(t, devLog.String(), "refusing non-regular file")
	})

	// 6. Follow relative and extensionless symlinks where supported by the host OS.
	t.Run("RelativeAndExtensionlessSymlinks", func(t *testing.T) {
		linkDir := filepath.Join(baseDir, "links")
		require.NoError(t, os.MkdirAll(linkDir, 0o755))

		relStoreLink := filepath.Join(linkDir, "profile_rel_link")
		if err := os.Symlink(filepath.Join("..", "real_store"), relStoreLink); err != nil {
			t.Skipf("os.Symlink unavailable in current environment: %v", err)
		}

		extlessFileLink := filepath.Join(linkDir, "wal_link_without_ext")
		require.NoError(t, os.Symlink(filepath.Join("..", "real_store", "000003.log"), extlessFileLink))

		scope.AppendVars(ordereddict.NewDict().
			Set("RelStoreLink", relStoreLink).
			Set("ExtlessFileLink", extlessFileLink))

		viaDirLink := evalVQLRows(t, scope, `SELECT Key, Status FROM leveldb(file=RelStoreLink, accessor="auto")`)
		require.Len(t, viaDirLink, len(rows))

		singleRows := evalVQLRows(t, scope, `
			SELECT Key, Status, File, FileNumber FROM leveldb(file=ExtlessFileLink)
		`)
		require.Len(t, singleRows, 8)
		for _, r := range singleRows {
			st, _ := r.GetString("Status")
			f, _ := r.GetString("File")
			fnum, _ := r.Get("FileNumber")
			require.Equal(t, "Unclassified", st)
			require.Equal(t, "000003.log", f)
			require.EqualValues(t, 3, fnum)
		}
	})
}

func TestLevelDBBinaryHexAndMaxRecords(t *testing.T) {
	storeDir := t.TempDir()
	require.NoError(t, os.WriteFile(
		filepath.Join(storeDir, "CURRENT"), []byte("MANIFEST-000001\n"), 0o644))
	require.NoError(t, os.WriteFile(
		filepath.Join(storeDir, "MANIFEST-000001"), buildMinimalManifest(2, 3, 10), 0o644))

	binKey := []byte{0x00, 0xff, 0xfe, 0x01}
	binVal := []byte{0x80, 0x90, 0xa0}
	wal := buildLevelDBWALFrame(1, buildLevelDBWriteBatch(1, []testBatchOp{
		{key: binKey, val: binVal},
		{key: []byte("utf8-key"), val: []byte("utf8-val")},
		{key: []byte("third-key"), val: []byte("third-val")},
	}))
	require.NoError(t, os.WriteFile(filepath.Join(storeDir, "000002.log"), wal, 0o644))

	var logBuf bytes.Buffer
	scope := makeReadOnlyTestScope(&logBuf)
	defer scope.Close()
	scope.AppendVars(ordereddict.NewDict().Set("StoreDir", storeDir))

	rows := evalVQLRows(t, scope, `
		SELECT KeyHex, ValueHex, Status FROM leveldb(file=StoreDir) ORDER BY BatchIndex
	`)
	require.Len(t, rows, 3)

	kh0, _ := rows[0].GetString("KeyHex")
	vh0, _ := rows[0].GetString("ValueHex")
	require.Equal(t, "00fffe01", kh0)
	require.Equal(t, "8090a0", vh0)

	kh1, ok1 := rows[1].Get("KeyHex")
	vh1, ok2 := rows[1].Get("ValueHex")
	require.True(t, ok1)
	require.True(t, ok2)
	require.True(t, types.IsNil(kh1))
	require.True(t, types.IsNil(vh1))

	logBuf.Reset()
	capped := evalVQLRows(t, scope, `
		SELECT Key FROM leveldb(file=StoreDir, max_records=2)
	`)
	require.Len(t, capped, 2)
	require.Contains(t, logBuf.String(), "WARN:leveldb: truncated output after max_records=2")
}

type virtualLinkFileInfo struct {
	accessors.FileInfo
	resolvedTarget *accessors.OSPath
}

func (fi *virtualLinkFileInfo) IsLink() bool      { return true }
func (fi *virtualLinkFileInfo) IsDir() bool       { return false }
func (fi *virtualLinkFileInfo) Mode() os.FileMode { return os.ModeSymlink | 0o777 }
func (fi *virtualLinkFileInfo) GetLink() (*accessors.OSPath, error) {
	return fi.resolvedTarget, nil
}

type virtualNonRegularFileInfo struct {
	accessors.FileInfo
}

func (fi *virtualNonRegularFileInfo) IsLink() bool      { return false }
func (fi *virtualNonRegularFileInfo) IsDir() bool       { return false }
func (fi *virtualNonRegularFileInfo) Mode() os.FileMode { return os.ModeNamedPipe | 0o600 }

type virtualSymlinkAccessor struct {
	accessors.FileSystemAccessor
	links map[string]string
	fifos map[string]bool
}

func (a *virtualSymlinkAccessor) New(scope vfilter.Scope) (accessors.FileSystemAccessor, error) {
	in, err := a.FileSystemAccessor.New(scope)
	if err != nil {
		return nil, err
	}
	return &virtualSymlinkAccessor{FileSystemAccessor: in, links: a.links, fifos: a.fifos}, nil
}

func (a *virtualSymlinkAccessor) Lstat(filename string) (accessors.FileInfo, error) {
	p, err := a.ParsePath(filename)
	if err != nil {
		return nil, err
	}
	return a.LstatWithOSPath(p)
}

func (a *virtualSymlinkAccessor) LstatWithOSPath(p *accessors.OSPath) (accessors.FileInfo, error) {
	cleanSelf := filepath.Clean(p.PathSpec().Path)
	if a.fifos[cleanSelf] {
		baseFi, err := a.FileSystemAccessor.LstatWithOSPath(p.Dirname())
		if err != nil {
			return nil, err
		}
		return &virtualNonRegularFileInfo{FileInfo: baseFi}, nil
	}
	if target, ok := a.links[cleanSelf]; ok {
		baseFi, err := a.FileSystemAccessor.LstatWithOSPath(p.Dirname())
		if err != nil {
			return nil, err
		}
		targetStr := target
		if !filepath.IsAbs(targetStr) {
			targetStr = filepath.Join(filepath.Dir(cleanSelf), targetStr)
		}
		targetOSPath, err := a.FileSystemAccessor.ParsePath(filepath.Clean(targetStr))
		if err != nil {
			return nil, err
		}
		return &virtualLinkFileInfo{FileInfo: baseFi, resolvedTarget: targetOSPath}, nil
	}
	return a.FileSystemAccessor.LstatWithOSPath(p)
}

func TestLevelDBVirtualAccessorSymlinksAndCycle(t *testing.T) {
	baseDir := t.TempDir()
	realDir := filepath.Join(baseDir, "real_store")
	subDir := filepath.Join(baseDir, "nested", "links")
	require.NoError(t, os.MkdirAll(realDir, 0o755))
	require.NoError(t, os.MkdirAll(subDir, 0o755))

	wal := buildLevelDBWALFrame(1, buildLevelDBWriteBatch(1, []testBatchOp{
		{key: []byte("vfs-key"), val: []byte("vfs-val")},
	}))
	require.NoError(t, os.WriteFile(filepath.Join(realDir, "000001.log"), wal, 0o644))

	relWalLink := filepath.Clean(filepath.Join(subDir, "virtual_wal_link"))
	cycleA := filepath.Clean(filepath.Join(subDir, "cycle_a"))
	cycleB := filepath.Clean(filepath.Join(subDir, "cycle_b"))
	virtualFifo := filepath.Clean(filepath.Join(subDir, "virtual_fifo"))

	var logBuf bytes.Buffer
	scope := makeReadOnlyTestScope(&logBuf)
	defer scope.Close()

	baseFile, err := accessors.GetAccessor("file", scope)
	require.NoError(t, err)

	vfs := &virtualSymlinkAccessor{
		FileSystemAccessor: baseFile,
		links: map[string]string{
			relWalLink: "../../real_store/000001.log",
			cycleA:     "cycle_b",
			cycleB:     "cycle_a",
		},
		fifos: map[string]bool{
			virtualFifo: true,
		},
	}
	_, implementsRaw := any(vfs).(accessors.RawFileAPIAccessor)
	require.False(t, implementsRaw, "virtualSymlinkAccessor must exercise pure VFS GetLink resolution")

	dm := accessors.GetManager(scope)
	dm.Register(accessors.DescribeAccessor(vfs, accessors.AccessorDescriptor{Name: "vfs_link_test"}))
	scope.AppendVars(ordereddict.NewDict().
		Set(constants.SCOPE_DEVICE_MANAGER, dm).
		Set("RelWalLink", relWalLink).
		Set("CycleLink", cycleA).
		Set("VirtualFifo", virtualFifo))

	rows := evalVQLRows(t, scope, `
		SELECT Key, Value, Status FROM leveldb(file=RelWalLink, accessor="vfs_link_test")
	`)
	require.Len(t, rows, 1, "logs: %s", logBuf.String())
	k, _ := rows[0].GetString("Key")
	require.Equal(t, "vfs-key", k)

	logBuf.Reset()
	cycleRows := evalVQLRows(t, scope, `
		SELECT Key FROM leveldb(file=CycleLink, accessor="vfs_link_test")
	`)
	require.Empty(t, cycleRows)
	require.Contains(t, logBuf.String(), "too many levels of symbolic links")

	logBuf.Reset()
	fifoRows := evalVQLRows(t, scope, `
		SELECT Key FROM leveldb(file=VirtualFifo, accessor="vfs_link_test")
	`)
	require.Empty(t, fifoRows)
	require.Contains(t, logBuf.String(), "refusing non-regular file")
}

func snapshotDirDigests(t *testing.T, root string) map[string]string {
	t.Helper()
	digests := make(map[string]string)
	err := filepath.WalkDir(root, func(p string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		rel, err := filepath.Rel(root, p)
		if err != nil {
			return err
		}
		if rel == "." {
			return nil
		}
		if d.IsDir() {
			digests[rel] = "dir"
			return nil
		}
		data, err := os.ReadFile(p)
		if err != nil {
			return err
		}
		sum := sha256.Sum256(data)
		digests[rel] = hex.EncodeToString(sum[:])
		return nil
	})
	require.NoError(t, err)
	return digests
}

func TestLevelDBZeroWriteDirectoryProof(t *testing.T) {
	storeDir := t.TempDir()
	require.NoError(t, os.WriteFile(
		filepath.Join(storeDir, "CURRENT"), []byte("MANIFEST-000001\n"), 0o644))
	require.NoError(t, os.WriteFile(
		filepath.Join(storeDir, "MANIFEST-000001"), buildMinimalManifest(2, 3, 10), 0o644))

	wal := buildLevelDBWALFrame(1, buildLevelDBWriteBatch(1, []testBatchOp{
		{key: []byte("alpha"), val: []byte("one")},
		{key: []byte("beta"), val: []byte("two")},
		{key: []byte("beta"), del: true},
	}))
	require.NoError(t, os.WriteFile(filepath.Join(storeDir, "000002.log"), wal, 0o644))

	before := snapshotDirDigests(t, storeDir)

	var logBuf bytes.Buffer
	scope := makeReadOnlyTestScope(&logBuf)
	defer scope.Close()
	scope.AppendVars(ordereddict.NewDict().Set("StoreDir", storeDir))

	allRows := evalVQLRows(t, scope, `SELECT Key, Value, Status FROM leveldb(file=StoreDir)`)
	require.Len(t, allRows, 3, "logs: %s", logBuf.String())

	activeRows := evalVQLRows(t, scope, `SELECT Key, Value FROM leveldb(file=StoreDir, active_only=TRUE)`)
	require.Len(t, activeRows, 1)

	rawRows := evalVQLRows(t, scope, `SELECT Key FROM leveldb(file=StoreDir, raw=TRUE)`)
	require.Len(t, rawRows, 3)

	after := snapshotDirDigests(t, storeDir)
	require.Equal(t, before, after, "read-only scan must never create LOCK/LOG/MANIFEST or alter any byte")
}

type staleSizeFileInfo struct {
	accessors.FileInfo
	forcedSize int64
}

func (fi *staleSizeFileInfo) Size() int64 {
	return fi.forcedSize
}

// liveMutatingWALAccessor wraps the native file accessor to simulate:
//   - stale cached directory sizes from ReadDir (as on active Windows handles),
//   - live appends to a WAL file after directory listing, and
//   - optional file truncation between Pass 1 and Pass 2 of WalkStore.
type liveMutatingWALAccessor struct {
	accessors.FileSystemAccessor
	staleSizeByName map[string]int64
	onOpen          func(base string, openCount int)
	mu              *sync.Mutex
	openCounts      map[string]int
}

func (a *liveMutatingWALAccessor) New(scope vfilter.Scope) (accessors.FileSystemAccessor, error) {
	in, err := a.FileSystemAccessor.New(scope)
	if err != nil {
		return nil, err
	}
	return &liveMutatingWALAccessor{
		FileSystemAccessor: in,
		staleSizeByName:    a.staleSizeByName,
		onOpen:             a.onOpen,
		mu:                 a.mu,
		openCounts:         a.openCounts,
	}, nil
}

func (a *liveMutatingWALAccessor) ReadDirWithOSPath(
	p *accessors.OSPath) ([]accessors.FileInfo, error) {
	entries, err := a.FileSystemAccessor.ReadDirWithOSPath(p)
	if err != nil {
		return nil, err
	}
	out := make([]accessors.FileInfo, len(entries))
	for i, fi := range entries {
		if forced, ok := a.staleSizeByName[fi.Name()]; ok {
			out[i] = &staleSizeFileInfo{FileInfo: fi, forcedSize: forced}
		} else {
			out[i] = fi
		}
	}
	return out, nil
}

func (a *liveMutatingWALAccessor) LstatWithOSPath(
	p *accessors.OSPath) (accessors.FileInfo, error) {
	fi, err := a.FileSystemAccessor.LstatWithOSPath(p)
	if err != nil {
		return nil, err
	}
	if forced, ok := a.staleSizeByName[fi.Name()]; ok {
		return &staleSizeFileInfo{FileInfo: fi, forcedSize: forced}, nil
	}
	return fi, nil
}

func (a *liveMutatingWALAccessor) OpenWithOSPath(
	p *accessors.OSPath) (accessors.ReadSeekCloser, error) {
	base := p.Basename()
	a.mu.Lock()
	if a.openCounts == nil {
		a.openCounts = make(map[string]int)
	}
	a.openCounts[base]++
	cnt := a.openCounts[base]
	a.mu.Unlock()
	if a.onOpen != nil {
		a.onOpen(base, cnt)
	}
	return a.FileSystemAccessor.OpenWithOSPath(p)
}

type nonStatReader struct {
	accessors.ReadSeekCloser
}

type nonStatLiveAccessor struct {
	accessors.FileSystemAccessor
	staleReadDirSize map[string]int64
}

func (a *nonStatLiveAccessor) New(scope vfilter.Scope) (accessors.FileSystemAccessor, error) {
	in, err := a.FileSystemAccessor.New(scope)
	if err != nil {
		return nil, err
	}
	return &nonStatLiveAccessor{
		FileSystemAccessor: in,
		staleReadDirSize:   a.staleReadDirSize,
	}, nil
}

func (a *nonStatLiveAccessor) ReadDirWithOSPath(
	p *accessors.OSPath) ([]accessors.FileInfo, error) {
	entries, err := a.FileSystemAccessor.ReadDirWithOSPath(p)
	if err != nil {
		return nil, err
	}
	out := make([]accessors.FileInfo, len(entries))
	for i, fi := range entries {
		if forced, ok := a.staleReadDirSize[fi.Name()]; ok {
			out[i] = &staleSizeFileInfo{FileInfo: fi, forcedSize: forced}
		} else {
			out[i] = fi
		}
	}
	return out, nil
}

func (a *nonStatLiveAccessor) OpenWithOSPath(
	p *accessors.OSPath) (accessors.ReadSeekCloser, error) {
	fd, err := a.FileSystemAccessor.OpenWithOSPath(p)
	if err != nil {
		return nil, err
	}
	return nonStatReader{ReadSeekCloser: fd}, nil
}

func TestLevelDBLiveAppendVisibilityAndShrinkDetection(t *testing.T) {
	t.Run("LiveAppendVisibleBeyondStaleDirectorySize", func(t *testing.T) {
		storeDir := t.TempDir()
		require.NoError(t, os.WriteFile(
			filepath.Join(storeDir, "CURRENT"), []byte("MANIFEST-000001\n"), 0o644))
		require.NoError(t, os.WriteFile(
			filepath.Join(storeDir, "MANIFEST-000001"), buildMinimalManifest(2, 3, 10), 0o644))

		walPath := filepath.Join(storeDir, "000002.log")
		initialFrame := buildLevelDBWALFrame(1, buildLevelDBWriteBatch(1, []testBatchOp{
			{key: []byte("initial"), val: []byte("v1")},
			{key: []byte("ephemeral"), val: []byte("before_delete")},
		}))
		require.NoError(t, os.WriteFile(walPath, initialFrame, 0o644))

		appendedFrame := buildLevelDBWALFrame(1, buildLevelDBWriteBatch(3, []testBatchOp{
			{key: []byte("appended"), val: []byte("v2_live")},
			{key: []byte("ephemeral"), del: true},
		}))

		var logBuf bytes.Buffer
		scope := makeReadOnlyTestScope(&logBuf)
		defer scope.Close()

		baseFile, err := accessors.GetAccessor("file", scope)
		require.NoError(t, err)

		var appendedOnce atomic.Bool
		acc := &liveMutatingWALAccessor{
			FileSystemAccessor: baseFile,
			mu:                 &sync.Mutex{},
			openCounts:         make(map[string]int),
			// Simulate ReadDir caching initial size (stale once WAL grows).
			staleSizeByName: map[string]int64{
				"000002.log": int64(len(initialFrame)),
			},
			onOpen: func(base string, openCount int) {
				if base == "000002.log" && openCount == 1 && appendedOnce.CompareAndSwap(false, true) {
					f, openErr := os.OpenFile(walPath, os.O_WRONLY|os.O_APPEND, 0o644)
					if openErr == nil {
						_, _ = f.Write(appendedFrame)
						_ = f.Close()
					}
				}
			},
		}

		dm := accessors.GetManager(scope)
		dm.Register(accessors.DescribeAccessor(acc, accessors.AccessorDescriptor{Name: "live_append_test"}))
		scope.AppendVars(ordereddict.NewDict().
			Set(constants.SCOPE_DEVICE_MANAGER, dm).
			Set("StoreDir", storeDir).
			Set("WalPath", walPath))

		rows := evalVQLRows(t, scope, `
			SELECT Key, Value, Type, Status
			FROM leveldb(file=StoreDir, accessor="live_append_test")
			ORDER BY Sequence
		`)
		require.Len(t, rows, 4, "logs: %s", logBuf.String())

		byKey := make(map[string][]string)
		for _, r := range rows {
			k, _ := r.GetString("Key")
			v, _ := r.GetString("Value")
			ty, _ := r.GetString("Type")
			st, _ := r.GetString("Status")
			byKey[k] = append(byKey[k], fmt.Sprintf("%s:%s:%s", ty, v, st))
		}
		require.Equal(t, []string{"Value:v1:Live"}, byKey["initial"])
		require.Equal(t, []string{"Value:v2_live:Live"}, byKey["appended"])
		require.Equal(t, []string{
			"Value:before_delete:Deleted",
			"Deletion::Deleted",
		}, byKey["ephemeral"])

		// Also verify single-file scan refreshes beyond a stale 0-byte Lstat size.
		acc.staleSizeByName["000002.log"] = 0
		singleRows := evalVQLRows(t, scope, `
			SELECT Key FROM leveldb(file=WalPath, accessor="live_append_test")
		`)
		require.Len(t, singleRows, 4)
	})

	t.Run("NonStatReaderRefreshesViaLstatFallback", func(t *testing.T) {
		storeDir := t.TempDir()
		require.NoError(t, os.WriteFile(
			filepath.Join(storeDir, "CURRENT"), []byte("MANIFEST-000001\n"), 0o644))
		require.NoError(t, os.WriteFile(
			filepath.Join(storeDir, "MANIFEST-000001"), buildMinimalManifest(2, 3, 10), 0o644))

		walPath := filepath.Join(storeDir, "000002.log")
		frame1 := buildLevelDBWALFrame(1, buildLevelDBWriteBatch(1, []testBatchOp{
			{key: []byte("k1"), val: []byte("v1")},
		}))
		frame2 := buildLevelDBWALFrame(1, buildLevelDBWriteBatch(2, []testBatchOp{
			{key: []byte("k2"), val: []byte("v2")},
		}))
		require.NoError(t, os.WriteFile(walPath, append(append([]byte(nil), frame1...), frame2...), 0o644))

		var logBuf bytes.Buffer
		scope := makeReadOnlyTestScope(&logBuf)
		defer scope.Close()

		baseFile, err := accessors.GetAccessor("file", scope)
		require.NoError(t, err)

		// Hide Stat() on opened handles while ReadDir reports stale initial size
		// and LstatWithOSPath reflects live size (matching ntfs/custom accessors).
		acc := &nonStatLiveAccessor{
			FileSystemAccessor: baseFile,
			staleReadDirSize:   map[string]int64{"000002.log": int64(len(frame1))},
		}
		dm := accessors.GetManager(scope)
		dm.Register(accessors.DescribeAccessor(acc, accessors.AccessorDescriptor{Name: "non_stat_live_test"}))
		scope.AppendVars(ordereddict.NewDict().
			Set(constants.SCOPE_DEVICE_MANAGER, dm).
			Set("StoreDir", storeDir))

		rows := evalVQLRows(t, scope, `
			SELECT Key, Status FROM leveldb(file=StoreDir, accessor="non_stat_live_test") ORDER BY Sequence
		`)
		require.Len(t, rows, 2, "logs: %s", logBuf.String())
	})

	t.Run("Pass2ShrinkDetectedViaLiveSizeRefresh", func(t *testing.T) {
		storeDir := t.TempDir()
		require.NoError(t, os.WriteFile(
			filepath.Join(storeDir, "CURRENT"), []byte("MANIFEST-000001\n"), 0o644))
		require.NoError(t, os.WriteFile(
			filepath.Join(storeDir, "MANIFEST-000001"), buildMinimalManifest(2, 3, 10), 0o644))

		walPath := filepath.Join(storeDir, "000002.log")
		frame1 := buildLevelDBWALFrame(1, buildLevelDBWriteBatch(1, []testBatchOp{
			{key: []byte("k1"), val: []byte("v1")},
		}))
		frame2 := buildLevelDBWALFrame(1, buildLevelDBWriteBatch(2, []testBatchOp{
			{key: []byte("k2"), val: []byte("v2")},
		}))
		full := append(append([]byte(nil), frame1...), frame2...)
		require.NoError(t, os.WriteFile(walPath, full, 0o644))

		var logBuf bytes.Buffer
		scope := makeReadOnlyTestScope(&logBuf)
		defer scope.Close()

		baseFile, err := accessors.GetAccessor("file", scope)
		require.NoError(t, err)

		var shrankOnce atomic.Bool
		acc := &liveMutatingWALAccessor{
			FileSystemAccessor: baseFile,
			mu:                 &sync.Mutex{},
			openCounts:         make(map[string]int),
			staleSizeByName: map[string]int64{
				"000002.log": int64(len(full)),
			},
			onOpen: func(base string, openCount int) {
				if base == "000002.log" && openCount == 2 && shrankOnce.CompareAndSwap(false, true) {
					_ = os.WriteFile(walPath, frame1, 0o644)
				}
			},
		}

		dm := accessors.GetManager(scope)
		dm.Register(accessors.DescribeAccessor(acc, accessors.AccessorDescriptor{Name: "live_shrink_test"}))
		scope.AppendVars(ordereddict.NewDict().
			Set(constants.SCOPE_DEVICE_MANAGER, dm).
			Set("StoreDir", storeDir))

		rows := evalVQLRows(t, scope, `
			SELECT Key, Status FROM leveldb(file=StoreDir, accessor="live_shrink_test")
		`)
		require.Len(t, rows, 1)
		st, _ := rows[0].GetString("Status")
		require.Equal(t, "Indeterminate", st)
		require.Contains(t, logBuf.String(), "ACTIVE_FILE_MODIFIED_DURING_SCAN")
	})
}

func TestLevelDBTornFinalRecordGracefulEOF(t *testing.T) {
	validPrefix := buildLevelDBWALFrame(1, buildLevelDBWriteBatch(1, []testBatchOp{
		{key: []byte("committed_1"), val: []byte("ok_1")},
		{key: []byte("committed_2"), val: []byte("ok_2")},
	}))

	fullTail := buildLevelDBWALFrame(1, buildLevelDBWriteBatch(3, []testBatchOp{
		{key: []byte("in_flight_key"), val: []byte("in_flight_value_payload")},
	}))
	firstFragTail := buildLevelDBWALFrame(2, buildLevelDBWriteBatch(3, []testBatchOp{
		{key: []byte("partial_frag"), val: []byte("frag_data")},
	}))

	cases := []struct {
		name string
		tail []byte
	}{
		{name: "TruncatedHeader3Bytes", tail: fullTail[:3]},
		{name: "TruncatedHeaderAndShortPayload", tail: fullTail[:14]},
		{name: "TruncatedMidValuePayload", tail: fullTail[:len(fullTail)-5]},
		{name: "UnterminatedFirstFragment", tail: firstFragTail},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			storeDir := t.TempDir()
			require.NoError(t, os.WriteFile(
				filepath.Join(storeDir, "CURRENT"), []byte("MANIFEST-000001\n"), 0o644))
			require.NoError(t, os.WriteFile(
				filepath.Join(storeDir, "MANIFEST-000001"), buildMinimalManifest(2, 3, 10), 0o644))

			walBytes := append(append([]byte(nil), validPrefix...), tc.tail...)
			require.NoError(t, os.WriteFile(filepath.Join(storeDir, "000002.log"), walBytes, 0o644))

			var logBuf bytes.Buffer
			scope := makeReadOnlyTestScope(&logBuf)
			defer scope.Close()
			scope.AppendVars(ordereddict.NewDict().Set("StoreDir", storeDir))

			rows := evalVQLRows(t, scope, `
				SELECT Key, Value, CRCValid, Status
				FROM leveldb(file=StoreDir)
				ORDER BY Sequence
			`)
			require.NotContains(t, logBuf.String(), "ERROR:leveldb:")

			got := make(map[string]string)
			for _, r := range rows {
				k, _ := r.GetString("Key")
				v, _ := r.GetString("Value")
				crcOK, _ := r.Get("CRCValid")
				if b, ok := crcOK.(bool); ok && b {
					got[k] = v
				}
			}
			require.Equal(t, "ok_1", got["committed_1"])
			require.Equal(t, "ok_2", got["committed_2"])
		})
	}
}

func appendLevelDBBlockTrailer(dst, block []byte) []byte {
	dst = append(dst, block...)
	dst = append(dst, 0x00) // uncompressed
	crc := crc32.Update(0, leveldbCastagnoliTable, block)
	crc = crc32.Update(crc, leveldbCastagnoliTable, []byte{0x00})
	var tail [4]byte
	binary.LittleEndian.PutUint32(tail[:], maskLevelDBCRC(crc))
	return append(dst, tail[:]...)
}

func buildMinimalSSTable(key, val []byte, seq uint64) []byte {
	ikey := make([]byte, len(key)+8)
	copy(ikey, key)
	binary.LittleEndian.PutUint64(ikey[len(key):], (seq<<8)|1)

	var dataBlk []byte
	dataBlk = appendVarintU64(dataBlk, 0)
	dataBlk = appendVarintU64(dataBlk, uint64(len(ikey)))
	dataBlk = appendVarintU64(dataBlk, uint64(len(val)))
	dataBlk = append(dataBlk, ikey...)
	dataBlk = append(dataBlk, val...)
	dataBlk = binary.LittleEndian.AppendUint32(dataBlk, 0)
	dataBlk = binary.LittleEndian.AppendUint32(dataBlk, 1)

	var handle []byte
	handle = appendVarintU64(handle, 0)
	handle = appendVarintU64(handle, uint64(len(dataBlk)))

	var idxBlk []byte
	idxBlk = appendVarintU64(idxBlk, 0)
	idxBlk = appendVarintU64(idxBlk, uint64(len(ikey)))
	idxBlk = appendVarintU64(idxBlk, uint64(len(handle)))
	idxBlk = append(idxBlk, ikey...)
	idxBlk = append(idxBlk, handle...)
	idxBlk = binary.LittleEndian.AppendUint32(idxBlk, 0)
	idxBlk = binary.LittleEndian.AppendUint32(idxBlk, 1)

	var out []byte
	out = appendLevelDBBlockTrailer(out, dataBlk)
	metaOff := uint64(len(out))
	metaBlk := binary.LittleEndian.AppendUint32(nil, 0)
	out = appendLevelDBBlockTrailer(out, metaBlk)
	idxOff := uint64(len(out))
	out = appendLevelDBBlockTrailer(out, idxBlk)

	var footer [48]byte
	var fhandles []byte
	fhandles = appendVarintU64(fhandles, metaOff)
	fhandles = appendVarintU64(fhandles, uint64(len(metaBlk)))
	fhandles = appendVarintU64(fhandles, idxOff)
	fhandles = appendVarintU64(fhandles, uint64(len(idxBlk)))
	copy(footer[:], fhandles)
	binary.LittleEndian.PutUint64(footer[40:48], 0xdb4775248b80fb57)
	return append(out, footer[:]...)
}

func buildManifestWithSST(logNum, nextFileNum, lastSeq, sstNum, sstSize uint64, key []byte, sstSeq uint64) []byte {
	ikey := make([]byte, len(key)+8)
	copy(ikey, key)
	binary.LittleEndian.PutUint64(ikey[len(key):], (sstSeq<<8)|1)

	var edit []byte
	edit = appendVarintU64(edit, 1)
	edit = appendVarintBytes(edit, []byte("leveldb.BytewiseComparator"))
	edit = appendVarintU64(edit, 2)
	edit = appendVarintU64(edit, logNum)
	edit = appendVarintU64(edit, 3)
	edit = appendVarintU64(edit, nextFileNum)
	edit = appendVarintU64(edit, 4)
	edit = appendVarintU64(edit, lastSeq)
	edit = appendVarintU64(edit, 7) // kNewFile
	edit = appendVarintU64(edit, 0) // level 0
	edit = appendVarintU64(edit, sstNum)
	edit = appendVarintU64(edit, sstSize)
	edit = appendVarintBytes(edit, ikey)
	edit = appendVarintBytes(edit, ikey)
	return buildLevelDBWALFrame(1, edit)
}

type customLStatFileInfo struct {
	accessors.FileInfo
	sizeOverride int64
	modeOverride os.FileMode
}

func (c customLStatFileInfo) Size() int64 { return c.sizeOverride }
func (c customLStatFileInfo) Mode() os.FileMode {
	if c.modeOverride != 0 {
		return c.modeOverride
	}
	return c.FileInfo.Mode()
}
func (c customLStatFileInfo) IsLink() bool { return c.Mode()&os.ModeSymlink != 0 }

type lstatOverrideHandle struct {
	inner accessors.ReadSeekCloser
	info  accessors.FileInfo
}

func (h lstatOverrideHandle) Read(p []byte) (int, error)         { return h.inner.Read(p) }
func (h lstatOverrideHandle) Seek(o int64, w int) (int64, error) { return h.inner.Seek(o, w) }
func (h lstatOverrideHandle) Close() error                       { return h.inner.Close() }
func (h lstatOverrideHandle) LStat() (accessors.FileInfo, error) { return h.info, nil }

type inflatedLStatAccessor struct {
	accessors.FileSystemAccessor
	staleReadDirSize map[string]int64
	lstatSizeByName  map[string]int64
	lstatModeByName  map[string]os.FileMode
}

func (a *inflatedLStatAccessor) New(scope vfilter.Scope) (accessors.FileSystemAccessor, error) {
	return a, nil
}

func (a *inflatedLStatAccessor) ReadDirWithOSPath(path *accessors.OSPath) ([]accessors.FileInfo, error) {
	entries, err := a.FileSystemAccessor.ReadDirWithOSPath(path)
	if err != nil {
		return nil, err
	}
	for i, fi := range entries {
		if stale, ok := a.staleReadDirSize[fi.Name()]; ok {
			entries[i] = customLStatFileInfo{FileInfo: fi, sizeOverride: stale}
		}
	}
	return entries, nil
}

func (a *inflatedLStatAccessor) OpenWithOSPath(path *accessors.OSPath) (accessors.ReadSeekCloser, error) {
	fd, err := a.FileSystemAccessor.OpenWithOSPath(path)
	if err != nil {
		return nil, err
	}
	fi, err := a.FileSystemAccessor.LstatWithOSPath(path)
	if err != nil {
		_ = fd.Close()
		return nil, err
	}
	base := path.Basename()
	sz := fi.Size()
	if ov, ok := a.lstatSizeByName[base]; ok {
		sz = ov
	}
	return lstatOverrideHandle{
		inner: fd,
		info:  customLStatFileInfo{FileInfo: fi, sizeOverride: sz, modeOverride: a.lstatModeByName[base]},
	}, nil
}

func TestLevelDBStaticSSTableIgnoresOversizedLStatWhileLiveWALRefreshes(t *testing.T) {
	storeDir := t.TempDir()
	sstBytes := buildMinimalSSTable([]byte("sst_key"), []byte("sst_val"), 1)
	require.NoError(t, os.WriteFile(filepath.Join(storeDir, "000003.ldb"), sstBytes, 0o644))

	frame1 := buildLevelDBWALFrame(1, buildLevelDBWriteBatch(2, []testBatchOp{
		{key: []byte("wal_initial"), val: []byte("v1")},
	}))
	frame2 := buildLevelDBWALFrame(1, buildLevelDBWriteBatch(3, []testBatchOp{
		{key: []byte("wal_appended"), val: []byte("v2")},
	}))
	walBytes := append(append([]byte(nil), frame1...), frame2...)
	require.NoError(t, os.WriteFile(filepath.Join(storeDir, "000002.log"), walBytes, 0o644))
	require.NoError(t, os.WriteFile(filepath.Join(storeDir, "CURRENT"), []byte("MANIFEST-000001\n"), 0o644))
	require.NoError(t, os.WriteFile(
		filepath.Join(storeDir, "MANIFEST-000001"),
		buildManifestWithSST(2, 4, 3, 3, uint64(len(sstBytes)), []byte("sst_key"), 1), 0o644))

	var logBuf bytes.Buffer
	scope := makeReadOnlyTestScope(&logBuf)
	defer scope.Close()
	baseFile, err := accessors.GetAccessor("file", scope)
	require.NoError(t, err)

	// Simulate a nested virtual accessor (e.g., offset) whose LStat reports an
	// outer container size (+4096) for the static .ldb file while reporting the
	// live grown size for the active .log WAL.
	acc := &inflatedLStatAccessor{
		FileSystemAccessor: baseFile,
		staleReadDirSize:   map[string]int64{"000002.log": int64(len(frame1))},
		lstatSizeByName: map[string]int64{
			"000003.ldb": int64(len(sstBytes)) + 4096,
			"000002.log": int64(len(walBytes)),
		},
	}
	dm := accessors.GetManager(scope)
	dm.Register(accessors.DescribeAccessor(acc, accessors.AccessorDescriptor{Name: "inflated_lstat_test"}))
	scope.AppendVars(ordereddict.NewDict().
		Set(constants.SCOPE_DEVICE_MANAGER, dm).
		Set("StoreDir", storeDir))

	rows := evalVQLRows(t, scope, `
		SELECT Key, Value, Status FROM leveldb(file=StoreDir, accessor="inflated_lstat_test") ORDER BY Sequence
	`)
	require.NotContains(t, logBuf.String(), "ERROR:leveldb:")
	got := make(map[string]string)
	for _, r := range rows {
		k, _ := r.GetString("Key")
		v, _ := r.GetString("Value")
		got[k] = v
	}
	require.Equal(t, map[string]string{
		"sst_key":      "sst_val",
		"wal_initial":  "v1",
		"wal_appended": "v2",
	}, got)

	// Non-regular LStat entry (symlink mode) on .log must be ignored, keeping the
	// caller-supplied directory size safely without trusting the spoofed LStat.
	accNonReg := &inflatedLStatAccessor{
		FileSystemAccessor: baseFile,
		staleReadDirSize:   map[string]int64{"000002.log": int64(len(frame1))},
		lstatSizeByName:    map[string]int64{"000002.log": int64(len(walBytes))},
		lstatModeByName:    map[string]os.FileMode{"000002.log": os.ModeSymlink | 0o777},
	}
	dm.Register(accessors.DescribeAccessor(accNonReg, accessors.AccessorDescriptor{Name: "nonreg_lstat_test"}))
	nonRegRows := evalVQLRows(t, scope, `
		SELECT Key, Sequence FROM leveldb(file=StoreDir, accessor="nonreg_lstat_test") ORDER BY Sequence
	`)
	var keys []string
	for _, r := range nonRegRows {
		k, _ := r.GetString("Key")
		keys = append(keys, k)
	}
	require.Equal(t, []string{"sst_key", "wal_initial"}, keys)
}
