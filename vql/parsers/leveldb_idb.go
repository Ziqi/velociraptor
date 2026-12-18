package parsers

import (
	"context"
	"encoding/hex"

	leveldb_parser "github.com/Velocidex/go-leveldb/parser"
	"github.com/Velocidex/ordereddict"
	vql_subsystem "www.velocidex.com/golang/velociraptor/vql"
	"www.velocidex.com/golang/vfilter"
	"www.velocidex.com/golang/vfilter/arg_parser"
)

type _ParseIDBKeyArgs struct {
	Key string `vfilter:"optional,field=key,doc=Raw binary Chromium IndexedDB LevelDB key bytes."`
	Hex string `vfilter:"optional,field=hex,doc=Hex-encoded Chromium IndexedDB LevelDB key bytes."`
}

type _ParseIDBKeyFunction struct{}

func (self _ParseIDBKeyFunction) Call(
	ctx context.Context,
	scope vfilter.Scope,
	args *ordereddict.Dict) vfilter.Any {
	defer vql_subsystem.RegisterMonitor(ctx, "parse_idb_key", args)()

	arg := &_ParseIDBKeyArgs{}
	if err := arg_parser.ExtractArgsWithContext(ctx, scope, args, arg); err != nil {
		scope.Log("ERROR:parse_idb_key: %v", err)
		return vfilter.Null{}
	}

	var raw []byte
	if arg.Hex != "" {
		decoded, err := hex.DecodeString(arg.Hex)
		if err != nil {
			scope.Log("WARN:parse_idb_key: invalid hex input: %v", err)
			return vfilter.Null{}
		}
		raw = decoded
	} else {
		raw = []byte(arg.Key)
	}

	info, ok := leveldb_parser.DecodeIDBKey(raw)
	if !ok || info == nil {
		return vfilter.Null{}
	}

	var seq interface{}
	if info.SequenceNumber >= 0 {
		seq = info.SequenceNumber
	}

	return ordereddict.NewDict().
		Set("Kind", info.Kind).
		Set("SubType", info.SubType).
		Set("DatabaseID", info.DatabaseID).
		Set("ObjectStoreID", info.ObjectStoreID).
		Set("IndexID", info.IndexID).
		Set("Origin", info.Origin).
		Set("DatabaseName", info.DatabaseName).
		Set("ObjectStoreName", info.ObjectStoreName).
		Set("IndexName", info.IndexName).
		Set("UserKey", info.UserKey).
		Set("UserKeyType", info.UserKeyType).
		Set("PrimaryKey", info.PrimaryKey).
		Set("PrimaryKeyType", info.PrimaryKeyType).
		Set("SequenceNumber", seq)
}

func (self _ParseIDBKeyFunction) Info(
	scope vfilter.Scope, type_map *vfilter.TypeMap) *vfilter.FunctionInfo {
	return &vfilter.FunctionInfo{
		Name: "parse_idb_key",
		Doc: "Decode a raw Chromium IndexedDB (idb_cmp1) LevelDB key into its " +
			"database, object store, index, metadata, and primary key fields.",
		ArgType:  type_map.AddType(scope, &_ParseIDBKeyArgs{}),
		Metadata: vql_subsystem.VQLMetadata().Build(),
		Version:  1,
	}
}

func init() {
	vql_subsystem.RegisterFunction(&_ParseIDBKeyFunction{})
}
