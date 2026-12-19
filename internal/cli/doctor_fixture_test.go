package cli

import (
	"encoding/json"
	"os"
	"testing"
)

type doctorGolden struct {
	Events []struct {
		Phase      string `json:"phase"`
		Diagnostic string `json:"diagnostic_command"`
		Doctor     string `json:"doctor_command"`
	} `json:"events"`
	Cases []struct {
		Name    string
		Declare []string
		Args    []string
		Exit    int
		Overall string
		Rows    []string
	} `json:"cases"`
}

func readDoctorGolden(t *testing.T) doctorGolden {
	t.Helper()
	f, err := os.Open("../../testdata/fixtures/v3/golden/doctor.json")
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	var g doctorGolden
	dec := json.NewDecoder(f)
	dec.DisallowUnknownFields()
	if err := dec.Decode(&g); err != nil {
		t.Fatal(err)
	}
	if len(g.Events) != 3 || len(g.Cases) < 5 {
		t.Fatal("missing doctor fixture cases")
	}
	return g
}

func TestV3DoctorFixtures(t *testing.T) {
	g := readDoctorGolden(t)
	for _, ev := range g.Events {
		if ev.Doctor != "hoopa doctor" || ev.Diagnostic == "" {
			t.Errorf("missing alert suggestion for %s", ev.Phase)
		}
	}
}
