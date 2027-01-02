package store

import (
	"bytes"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"
)

func sampleServiceRecord() RingServiceState {
	d := SHA256Hex([]byte("synthetic"))
	a := RingApproval{Revision: 2, ID: strings.Repeat("b", 32), PolicyDigest: d, IdentityDigest: d, TargetProof: d, FQDN: "desktop.lab.ts.net", Resume: "when-authorized"}
	return RingServiceState{Version: 1, Revision: 2, Approvals: map[string]RingApproval{"editor": a}}
}

func TestRingServiceRecordLegacyAndRollback(t *testing.T) {
	p, root, _ := newRingState(t)
	path := filepath.Join(p.StateDir, serviceRecord)
	if old, err := LoadRingServices(root); err != nil || old.Revision != 0 || len(old.Approvals) != 0 {
		t.Fatal(old, err)
	}
	if _, err := os.Stat(path); !errors.Is(err, fs.ErrNotExist) {
		t.Fatal("legacy read created state", err)
	}
	s := sampleServiceRecord()
	save := func(rollback bool) {
		t.Helper()
		if err := SaveRingServices(root, s); err != nil {
			t.Fatal(err)
		}
		if f, err := os.Stat(path); err != nil || f.Mode().Perm() != 0600 {
			t.Fatal(f, err)
		}
		if got, err := LoadRingServices(root); err != nil || !reflect.DeepEqual(got, s) {
			t.Fatal(got, err)
		}
		if err := CheckRingServiceRollback(root); (err == nil) != rollback {
			t.Fatal("rollback", err)
		}
	}
	save(false)
	a := s.Approvals["editor"]
	a.Paused, a.Revision = true, 3
	s.Revision, s.Approvals["editor"] = 3, a
	save(false)
	s.Pending, s.StoppedAt = "logout", time.Now().UTC()
	s.Revision, s.Approvals["editor"] = 4, RingApproval{Revision: 4}
	save(false)
	s.Pending, s.StoppedAt = "", time.Time{}
	save(true)
}

func TestRingServiceRecordDamage(t *testing.T) {
	for _, damage := range []string{"partial", "checksum", "mode", "symlink", "hardlink", "unknown", "oversize"} {
		t.Run(damage, func(t *testing.T) {
			p, root, _ := newRingState(t)
			if err := SaveRingServices(root, sampleServiceRecord()); err != nil {
				t.Fatal(err)
			}
			path := filepath.Join(p.StateDir, serviceRecord)
			raw, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			switch damage {
			case "partial":
				err = os.Truncate(path, 10)
			case "checksum":
				err = os.WriteFile(path, bytes.Replace(raw, []byte("desktop."), []byte("laptop."), 1), 0600)
			case "mode":
				err = os.Chmod(path, 0644)
			case "symlink":
				if err = os.Rename(path, path+".old"); err == nil {
					err = os.Symlink(path+".old", path)
				}
			case "hardlink":
				err = os.Link(path, path+".old")
			case "unknown":
				err = os.WriteFile(path, append([]byte(`{"unexpected":1,`), raw[1:]...), 0600)
			case "oversize":
				err = os.Truncate(path, serviceRecordLimit+1)
			}
			if err != nil {
				t.Fatal(err)
			}
			if _, err := LoadRingServices(root); err == nil || CheckRingServiceRollback(root) == nil {
				t.Fatal("accepted damaged approval")
			}
		})
	}
}

func TestRingServiceRecordRejectsContradictoryStop(t *testing.T) {
	_, root, _ := newRingState(t)
	s := sampleServiceRecord()
	s.Pending, s.StoppedAt = "manual", time.Now().UTC()
	if err := SaveRingServices(root, s); !errors.Is(err, ErrRingStateUnsafe) {
		t.Fatal("pending global stop retained an unpaused approval", err)
	}
}
