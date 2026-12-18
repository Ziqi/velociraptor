package parsers_test

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"io/fs"
	"os"
	"path/filepath"
	"testing"

	"github.com/Velocidex/ordereddict"
	"github.com/stretchr/testify/require"
	"go.yaml.in/yaml/v4"

	_ "www.velocidex.com/golang/velociraptor/vql/common"
	_ "www.velocidex.com/golang/velociraptor/vql/functions"
	_ "www.velocidex.com/golang/velociraptor/vql/parsers"
	_ "www.velocidex.com/golang/velociraptor/vql/tools"
)

type localStorageArtifactDef struct {
	Name    string `yaml:"name"`
	Sources []struct {
		Precondition string `yaml:"precondition"`
		Query        string `yaml:"query"`
	} `yaml:"sources"`
}

func loadLocalStorageArtifactDef(t *testing.T) localStorageArtifactDef {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join(
		"..", "..", "artifacts/definitions/Generic/Applications/Chrome/LocalStorage.yaml"))
	require.NoError(t, err)
	var def localStorageArtifactDef
	require.NoError(t, yaml.Unmarshal(raw, &def))
	require.Equal(t, "Generic.Applications.Chrome.LocalStorage", def.Name)
	require.NotEmpty(t, def.Sources)
	return def
}

func hashLocalStorageDir(t *testing.T, root string) map[string]string {
	t.Helper()
	digests := make(map[string]string)
	err := filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		require.NoError(t, err)
		if d.IsDir() {
			return nil
		}
		rel, err := filepath.Rel(root, p)
		require.NoError(t, err)
		data, err := os.ReadFile(p)
		require.NoError(t, err)
		sum := sha256.Sum256(data)
		digests[filepath.ToSlash(rel)] = hex.EncodeToString(sum[:])
		return nil
	})
	require.NoError(t, err)
	return digests
}

func makeLocalStorageFixture(t *testing.T) (storeDir string, poundKey, poundVal []byte) {
	t.Helper()
	storeDir = filepath.Join(t.TempDir(), "Local Storage", "leveldb")
	require.NoError(t, os.MkdirAll(storeDir, 0o755))
	require.NoError(t, os.WriteFile(
		filepath.Join(storeDir, "CURRENT"), []byte("MANIFEST-000001\n"), 0o644))
	require.NoError(t, os.WriteFile(
		filepath.Join(storeDir, "MANIFEST-000001"), buildMinimalManifest(2, 3, 10), 0o644))

	kLatin := append([]byte("_https://example.com\x00\x01"), []byte("theme")...)
	vLatin := append([]byte{0x01}, []byte("dark")...)
	poundKey = append([]byte("_https://example.com\x00\x01"), []byte{'p', 'r', 'i', 'c', 'e', '_', 0xa3}...)
	poundVal = append([]byte{0x01, 0xa3}, []byte("12,500")...)
	kTwoHigh := append([]byte("_https://example.com\x00\x01"), []byte("latin1_pair")...)
	vTwoHigh := []byte{0x01, 0xc2, 0xa3} // ISO-8859-1 "Â£", must not be read as UTF-8 "£"
	kUTF16 := append([]byte("_https://example.com\x00\x00"), encodeUTF16LE("user")...)
	vUTF16 := append([]byte{0x00}, encodeUTF16LE("alice")...)
	kDel := append([]byte("_https://example.com\x00\x01"), []byte("ephemeral")...)
	vDel := append([]byte{0x01}, []byte("secret_deleted")...)

	wal := buildLevelDBWALFrame(1, buildLevelDBWriteBatch(1, []testBatchOp{
		{key: []byte("VERSION"), val: []byte("1")},
		{key: kLatin, val: vLatin},
		{key: poundKey, val: poundVal},
		{key: kTwoHigh, val: vTwoHigh},
		{key: kUTF16, val: vUTF16},
		{key: kDel, val: vDel},
		{key: kDel, del: true},
	}))
	require.NoError(t, os.WriteFile(filepath.Join(storeDir, "000002.log"), wal, 0o644))
	resolved, err := filepath.EvalSymlinks(storeDir)
	require.NoError(t, err)
	return resolved, poundKey, poundVal
}

func runLocalStorageArtifactQuery(
	t *testing.T, def localStorageArtifactDef, storeDir string, includeHist bool) []*ordereddict.Dict {
	t.Helper()
	var logBuf bytes.Buffer
	scope := makeReadOnlyTestScope(&logBuf)
	defer scope.Close()
	preRows := evalVQLRows(t, scope, def.Sources[0].Precondition)
	require.NotEmpty(t, preRows, "precondition failed: %s", logBuf.String())

	globs := []*ordereddict.Dict{ordereddict.NewDict().Set("Glob", filepath.ToSlash(storeDir))}
	scope.AppendVars(ordereddict.NewDict().
		Set("LocalStorageGlobs", globs).
		Set("Accessor", "").
		Set("IncludeHistorical", includeHist).
		Set("OriginRegex", ".").
		Set("KeyRegex", ".").
		Set("MaxRecords", 200000).
		Set("AlsoUpload", false))
	rows := evalVQLRows(t, scope, def.Sources[0].Query)
	require.NotContains(t, logBuf.String(), "ERROR:")
	return rows
}

func TestChromeLocalStorageArtifactReadOnly(t *testing.T) {
	storeDir, poundKey, poundVal := makeLocalStorageFixture(t)
	before := hashLocalStorageDir(t, storeDir)
	def := loadLocalStorageArtifactDef(t)

	activeRows := runLocalStorageArtifactQuery(t, def, storeDir, false)
	require.Len(t, activeRows, 4)
	got := make(map[string]string)
	for _, r := range activeRows {
		k, _ := r.GetString("Key")
		v, _ := r.GetString("Value")
		orig, _ := r.GetString("Origin")
		require.Equal(t, "https://example.com", orig)
		require.NotContains(t, k, "\uFFFD")
		require.NotContains(t, v, "\uFFFD")
		got[k] = v
		if k == "price_£" {
			kh, _ := r.GetString("KeyHex")
			vh, _ := r.GetString("ValueHex")
			require.Equal(t, hex.EncodeToString(poundKey), kh)
			require.Equal(t, hex.EncodeToString(poundVal), vh)
		}
	}
	require.Equal(t, map[string]string{
		"theme":       "dark",
		"price_£":     "£12,500",
		"latin1_pair": "Â£",
		"user":        "alice",
	}, got)

	histRows := runLocalStorageArtifactQuery(t, def, storeDir, true)
	foundDeletedVal, foundTombstone := false, false
	for _, r := range histRows {
		k, _ := r.GetString("Key")
		v, _ := r.GetString("Value")
		st, _ := r.GetString("Status")
		ty, _ := r.GetString("Type")
		kh, _ := r.GetString("KeyHex")
		if k == "ephemeral" && ty == "Value" {
			foundDeletedVal = true
			require.Equal(t, "secret_deleted", v)
			require.Equal(t, "Deleted", st)
			require.NotEmpty(t, kh)
		}
		if k == "ephemeral" && ty == "Deletion" {
			foundTombstone = true
			require.Empty(t, v)
			require.NotEmpty(t, kh)
		}
	}
	require.True(t, foundDeletedVal)
	require.True(t, foundTombstone)
	require.Equal(t, before, hashLocalStorageDir(t, storeDir))
}
