package parsers_test

import (
	"bytes"
	"encoding/binary"
	"encoding/hex"
	"math"
	"os"
	"path/filepath"
	"testing"
	"unicode/utf16"

	"github.com/Velocidex/ordereddict"
	"github.com/stretchr/testify/require"
	"go.yaml.in/yaml/v4"
	"www.velocidex.com/golang/vfilter/types"

	_ "www.velocidex.com/golang/velociraptor/vql/common"
	_ "www.velocidex.com/golang/velociraptor/vql/functions"
	_ "www.velocidex.com/golang/velociraptor/vql/parsers"
	_ "www.velocidex.com/golang/velociraptor/vql/tools"
)

type parsedArtifactDef struct {
	Name    string `yaml:"name"`
	Sources []struct {
		Precondition string `yaml:"precondition"`
		Query        string `yaml:"query"`
	} `yaml:"sources"`
}

func loadArtifactDef(t *testing.T, relPath string) parsedArtifactDef {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join("..", "..", relPath))
	require.NoError(t, err)
	var def parsedArtifactDef
	require.NoError(t, yaml.Unmarshal(raw, &def))
	require.NotEmpty(t, def.Sources)
	return def
}

func encodeIDBTestUTF16BEWithLen(s string) []byte {
	u16 := utf16.Encode([]rune(s))
	out := appendVarintU64(nil, uint64(len(u16)))
	for _, c := range u16 {
		out = append(out, byte(c>>8), byte(c))
	}
	return out
}

func encodeIDBTestPrefix(db, osID, idx byte) []byte {
	return []byte{0x00, db, osID, idx}
}

func encodeIDBTestNumber(v float64) []byte {
	var b [9]byte
	b[0] = 3
	binary.LittleEndian.PutUint64(b[1:], math.Float64bits(v))
	return b[:]
}

func encodeIDBTestString(s string) []byte {
	return append([]byte{1}, encodeIDBTestUTF16BEWithLen(s)...)
}

func buildIDBTestManifest(logNum, nextFile, lastSeq uint64) []byte {
	var ve []byte
	ve = appendVarintU64(ve, 1) // comparator
	ve = appendVarintBytes(ve, []byte("idb_cmp1"))
	ve = appendVarintU64(ve, 2) // log_number
	ve = appendVarintU64(ve, logNum)
	ve = appendVarintU64(ve, 3) // next_file_number
	ve = appendVarintU64(ve, nextFile)
	ve = appendVarintU64(ve, 4) // last_sequence
	ve = appendVarintU64(ve, lastSeq)
	return buildLevelDBWALFrame(1, ve)
}

func TestParseIDBKeyVQLFunction(t *testing.T) {
	var logBuf bytes.Buffer
	scope := makeReadOnlyTestScope(&logBuf)
	defer scope.Close()

	dbKey := append(encodeIDBTestPrefix(0, 0, 0), 201)
	dbKey = append(dbKey, encodeIDBTestUTF16BEWithLen("https_example.com_0")...)
	dbKey = append(dbKey, encodeIDBTestUTF16BEWithLen("NotesDB")...)
	objKey := append(encodeIDBTestPrefix(1, 2, 1), encodeIDBTestString("item-42")...)
	idxKey := append(encodeIDBTestPrefix(1, 2, 30), encodeIDBTestString("alice")...)
	idxKey = appendVarintU64(idxKey, 9)
	idxKey = append(idxKey, encodeIDBTestNumber(7)...)

	scope.AppendVars(ordereddict.NewDict().
		Set("DBKey", string(dbKey)).
		Set("ObjKeyHex", hex.EncodeToString(objKey)).
		Set("IdxKey", string(idxKey)).
		Set("BadKey", "\xff"))

	rows := evalVQLRows(t, scope, `
		SELECT parse_idb_key(key=DBKey) AS DB,
		       parse_idb_key(hex=ObjKeyHex) AS Obj,
		       parse_idb_key(key=IdxKey) AS Idx,
		       parse_idb_key(key=BadKey) AS Bad
		FROM scope()
	`)
	require.Len(t, rows, 1, "logs: %s", logBuf.String())

	dbVal, _ := rows[0].Get("DB")
	dbDict := dbVal.(*ordereddict.Dict)
	kind, _ := dbDict.GetString("Kind")
	origin, _ := dbDict.GetString("Origin")
	dbName, _ := dbDict.GetString("DatabaseName")
	require.Equal(t, "GlobalMetadata", kind)
	require.Equal(t, "https_example.com_0", origin)
	require.Equal(t, "NotesDB", dbName)

	objVal, _ := rows[0].Get("Obj")
	objDict := objVal.(*ordereddict.Dict)
	objPK, _ := objDict.GetString("PrimaryKey")
	objTyp, _ := objDict.GetString("PrimaryKeyType")
	require.Equal(t, "item-42", objPK)
	require.Equal(t, "String", objTyp)

	idxVal, _ := rows[0].Get("Idx")
	idxDict := idxVal.(*ordereddict.Dict)
	idxUK, _ := idxDict.GetString("UserKey")
	idxPK, _ := idxDict.GetString("PrimaryKey")
	idxSeq, _ := idxDict.Get("SequenceNumber")
	require.Equal(t, "alice", idxUK)
	require.Equal(t, "7", idxPK)
	require.EqualValues(t, 9, idxSeq)

	badVal, _ := rows[0].Get("Bad")
	require.True(t, types.IsNil(badVal))
}

func makeIndexedDBFixture(t *testing.T) string {
	t.Helper()
	storeDir := filepath.Join(t.TempDir(), "IndexedDB", "https_app.example_0.indexeddb.leveldb")
	require.NoError(t, os.MkdirAll(storeDir, 0o755))
	require.NoError(t, os.WriteFile(
		filepath.Join(storeDir, "CURRENT"), []byte("MANIFEST-000001\n"), 0o644))
	require.NoError(t, os.WriteFile(
		filepath.Join(storeDir, "MANIFEST-000001"), buildIDBTestManifest(2, 3, 20), 0o644))

	kDBName := append(encodeIDBTestPrefix(0, 0, 0), 201)
	kDBName = append(kDBName, encodeIDBTestUTF16BEWithLen("https_app.example_0")...)
	kDBName = append(kDBName, encodeIDBTestUTF16BEWithLen("AppDB")...)

	kStoreName := append(encodeIDBTestPrefix(1, 0, 0), 200)
	kStoreName = append(kStoreName, encodeIDBTestUTF16BEWithLen("items")...)

	kNegZero := append(encodeIDBTestPrefix(1, 2, 1), encodeIDBTestNumber(math.Copysign(0, -1))...)
	kPosZero := append(encodeIDBTestPrefix(1, 2, 1), encodeIDBTestNumber(0)...)
	kDeleted := append(encodeIDBTestPrefix(1, 2, 1), encodeIDBTestString("old_entry")...)

	wal := buildLevelDBWALFrame(1, buildLevelDBWriteBatch(1, []testBatchOp{
		{key: kDBName, val: []byte{1}},
		{key: kStoreName, val: []byte{2}},
		{key: kNegZero, val: []byte("old_zero")},
		{key: kPosZero, val: []byte("new_zero")},
		{key: kDeleted, val: []byte("deleted_payload")},
		{key: kDeleted, del: true},
	}))
	require.NoError(t, os.WriteFile(filepath.Join(storeDir, "000002.log"), wal, 0o644))
	resolved, err := filepath.EvalSymlinks(storeDir)
	require.NoError(t, err)
	return resolved
}

func TestChromeIndexedDBArtifactReadOnly(t *testing.T) {
	storeDir := makeIndexedDBFixture(t)
	before := snapshotDirDigests(t, storeDir)
	def := loadArtifactDef(t, "artifacts/definitions/Generic/Applications/Chrome/IndexedDB.yaml")
	require.Equal(t, "Generic.Applications.Chrome.IndexedDB", def.Name)

	runQuery := func(includeHist, includeMeta bool) []*ordereddict.Dict {
		var logBuf bytes.Buffer
		scope := makeReadOnlyTestScope(&logBuf)
		defer scope.Close()
		preRows := evalVQLRows(t, scope, def.Sources[0].Precondition)
		require.NotEmpty(t, preRows, "precondition failed: %s", logBuf.String())

		globs := []*ordereddict.Dict{ordereddict.NewDict().Set("Glob", filepath.ToSlash(storeDir))}
		scope.AppendVars(ordereddict.NewDict().
			Set("IndexedDBGlobs", globs).
			Set("Accessor", "").
			Set("IncludeHistorical", includeHist).
			Set("IncludeMetadata", includeMeta).
			Set("MaxRecords", 200000).
			Set("AlsoUpload", false))
		rows := evalVQLRows(t, scope, def.Sources[0].Query)
		require.NotContains(t, logBuf.String(), "ERROR:")
		return rows
	}

	activeRows := runQuery(false, false)
	require.Len(t, activeRows, 1)
	origin, _ := activeRows[0].GetString("Origin")
	dbName, _ := activeRows[0].GetString("DatabaseName")
	osName, _ := activeRows[0].GetString("ObjectStoreName")
	pk, _ := activeRows[0].GetString("PrimaryKey")
	val, _ := activeRows[0].GetString("Value")
	require.Equal(t, "https_app.example_0", origin)
	require.Equal(t, "AppDB", dbName)
	require.Equal(t, "items", osName)
	require.Equal(t, "0", pk)
	require.Equal(t, "new_zero", val)

	histRows := runQuery(true, false)
	statuses := make(map[string]string)
	for _, r := range histRows {
		ty, _ := r.GetString("Type")
		if ty != "Value" {
			continue
		}
		v, _ := r.GetString("Value")
		st, _ := r.GetString("Status")
		statuses[v] = st
	}
	require.Equal(t, map[string]string{
		"old_zero":        "Superseded",
		"new_zero":        "Live",
		"deleted_payload": "Deleted",
	}, statuses)

	require.Equal(t, before, snapshotDirDigests(t, storeDir))
}
