package wire

import (
	"bytes"
	"encoding/json"
	"reflect"
	"testing"
)

func TestWatchDataSchemas(t *testing.T) {
	id := NewID()
	for _, data := range []WatchData{
		&PathTransition{Kind: "path_transition", ObservationGeneration: mathMax},
		&ControlUpdate{Kind: "control_update", ControlConnected: new(false)},
		&RelayUpdate{Kind: "relay_update", DirectionalDeltas: &DirectionalDeltas{}},
		&GateUpdate{Kind: "gate_update", State: "closed", Counts: GateCounts{RejectedByCode: map[string]uint64{}}},
		&PeerDirectoryUpdate{Kind: "peer_directory_update", Action: "upsert", PeerStableID: "peer", Peer: &PeerSnapshot{PeerStableID: "peer"}},
		&PeerDirectoryUpdate{Kind: "peer_directory_update", Action: "remove", PeerStableID: "peer"},
	} {
		f := WatchFrame{Type: "event", Seq: new(uint64(12)), InstanceID: id, Data: data}
		raw, err := json.Marshal(f)
		if err != nil {
			t.Fatal(err)
		}
		var decoded WatchFrame
		if err := json.Unmarshal(raw, &decoded); err != nil || !reflect.DeepEqual(f, decoded) {
			t.Fatalf("schema %T: %v", data, err)
		}
		f.WatermarkSeq = new(uint64(11))
		raw, _ = json.Marshal(f)
		if json.Unmarshal(raw, &decoded) == nil {
			t.Fatal("accepted watermark on event")
		}
	}
	raw, _ := json.Marshal(WatchFrame{Type: "event", Seq: new(uint64(1)), InstanceID: id, Data: ControlUpdate{Kind: "control_update"}})
	for _, bad := range [][]byte{
		bytes.Replace(raw, []byte(`"control_connected":null,`), nil, 1),
		bytes.Replace(raw, []byte(`"backend_state":""`), []byte(`"backend_state":null`), 1),
		bytes.Replace(raw, []byte("control_update"), []byte("gate_expiring"), 1),
		bytes.Replace(raw, []byte(`"observation_generation":0`), []byte(`"observation_generation":18446744073709551616`), 1),
		append(raw, bytes.Repeat([]byte{' '}, MaxWatchLine)...),
	} {
		if _, err := decodeFrame(bad); err == nil {
			t.Fatal("accepted invalid watch data")
		}
	}
}

func TestWatchSequence(t *testing.T) {
	id := NewID()
	w := WatchStream{instance: id}
	nonEvent := func(head uint64, data WatchData) WatchFrame {
		return WatchFrame{InstanceID: id, WatermarkSeq: &head, Data: data}
	}
	if !w.accept(nonEvent(10, &SnapshotBegin{PeerTotal: 1, ChunkCount: 1})) {
		t.Fatal("snapshot begin")
	}
	chunk := &SnapshotPeers{Peers: []PeerSnapshot{{PeerStableID: "p1"}}}
	if w.accept(nonEvent(11, chunk)) || w.accept(nonEvent(10, &SnapshotEnd{PeerTotal: 1})) {
		t.Fatal("snapshot discontinuity")
	}
	if !w.accept(nonEvent(10, chunk)) || w.accept(nonEvent(10, chunk)) || !w.accept(nonEvent(10, &SnapshotEnd{PeerTotal: 1})) {
		t.Fatal("chunk sequence")
	}
	if !w.accept(nonEvent(10, &Heartbeat{})) {
		t.Fatal("heartbeat")
	}
	event := WatchFrame{InstanceID: id, Seq: new(uint64(11))}
	if !w.accept(event) || w.accept(event) {
		t.Fatal("event replay")
	}
	if !w.accept(nonEvent(13, &Gap{HeadSeq: 13, MissingFrom: new(uint64(12)), MissingTo: new(uint64(13))})) || w.accept(nonEvent(13, &Heartbeat{})) {
		t.Fatal("gap")
	}
	if !w.accept(nonEvent(13, &SnapshotBegin{})) || !w.accept(nonEvent(13, &SnapshotEnd{})) {
		t.Fatal("zero-peer resync")
	}
}

func TestWatchInstanceReset(t *testing.T) {
	old, id := NewID(), NewID()
	w := WatchStream{instance: id, previous: old}
	next := WatchFrame{InstanceID: id, WatermarkSeq: new(uint64(2)), Data: &SnapshotBegin{}}
	if w.accept(next) {
		t.Fatal("missing instance gap")
	}
	gap := WatchFrame{InstanceID: id, WatermarkSeq: new(uint64(2)), Data: &Gap{HeadSeq: 2, PreviousInstanceID: old}}
	if !w.accept(gap) || !w.accept(next) {
		t.Fatal("instance reset")
	}
}
