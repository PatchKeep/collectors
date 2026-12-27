package collect

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"reflect"
	"sort"
	"strings"
	"testing"
	"time"
)

func syntheticDigestInputs() map[string][]byte {
	inputs := map[string][]byte{}
	for _, tc := range syntheticSBOMCases() {
		inputs[tc.name+"/projection.json"] = buildSyntheticProjection(tc.rows)
		inputs[tc.name+"/sbom.cdx.json"] = buildSyntheticCycloneDX(tc.name, tc.rows)
		inputs[tc.name+"/sbom.spdx.json"] = buildSyntheticSPDX(tc.name, tc.rows)
	}
	// Multi-ecosystem projection covering normalized ecosystems + waiting key.
	inputs["synthetic-multi-eco/projection.json"] = []byte(`{"omitted_count":2,"components":[` +
		`{"ecosystem":"cargo","name":"pk-synth-serde","version":"1.0.210"},` +
		`{"ecosystem":"composer","name":"pk-synth/http","version":"6.4.0"},` +
		`{"ecosystem":"gem","name":"pk_synth_rack","version":"3.1.8"},` +
		`{"ecosystem":"maven","name":"org.pksynth:core","version":"2.5.1"},` +
		`{"ecosystem":"nuget","name":"PkSynth.Json","version":"13.0.3"},` +
		`{"ecosystem":"pypi","name":"PK_Synth.Client","version":"2.32.3"},` +
		`{"ecosystem":"swift","name":"github.com/pk-synth/nio","version":"2.70.0"}` +
		`]}`)
	// Multi-chunk synthetic projection (5,000 rows => 2 chunks under MaxRows=4096).
	var buf strings.Builder
	buf.WriteString(`{"omitted_count":0,"components":[`)
	for i := 0; i < 5000; i++ {
		if i != 0 {
			buf.WriteByte(',')
		}
		fmt.Fprintf(&buf, `{"ecosystem":"npm","name":"pk-chunk-%04d","version":"1.0.%d"}`, i, i%25)
	}
	buf.WriteString(`]}`)
	inputs["synthetic-multichunk/projection.json"] = []byte(buf.String())
	return inputs
}

// The request bodies the collector would send for every synthetic contract
// input (projections, CycloneDX, SPDX, multi-ecosystem, and multi-chunk),
// with a fixed run ID, sequence and time, digested. Regenerate only for a
// deliberate wire-format change:
//
//	PATCHKEEP_WRITE_DIGESTS=1 go test -run TestCollectBodyDigestsUnchanged ./internal/collect
func TestCollectBodyDigestsUnchanged(t *testing.T) {
	const golden = "testdata/fixture-body-digests.json"
	inputs := syntheticDigestInputs()
	keys := make([]string, 0, len(inputs))
	for k := range inputs {
		keys = append(keys, k)
	}
	sort.Strings(keys)

	at := time.Date(2026, 11, 28, 0, 0, 0, 0, time.UTC)
	got := map[string]string{}
	for _, k := range keys {
		proj, err := Project(inputs[k], "", Rules{})
		if err != nil {
			t.Fatal(k, err)
		}
		bodies, err := encode(proj, "00000000-0000-4000-8000-000000000000", 1, at, 0)
		if err != nil {
			t.Fatal(k, err)
		}
		h := sha256.New()
		for _, b := range bodies {
			h.Write(b)
			h.Write([]byte{0})
		}
		got[k] = hex.EncodeToString(h.Sum(nil))
	}
	if len(got) < 10 {
		t.Fatalf("only %d synthetic digest inputs", len(got))
	}
	if os.Getenv("PATCHKEEP_WRITE_DIGESTS") != "" {
		b, _ := json.MarshalIndent(got, "", " ")
		if err := os.WriteFile(golden, append(b, '\n'), 0o644); err != nil {
			t.Fatal(err)
		}
		return
	}
	b, err := os.ReadFile(golden)
	if err != nil {
		t.Fatal(err)
	}
	var want map[string]string
	if err := json.Unmarshal(b, &want); err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(got, want) {
		for k, v := range got {
			if want[k] != v {
				t.Errorf("%s: body digest %s, golden %s", k, v, want[k])
			}
		}
		t.Fatalf("request bodies changed for %d of %d inputs", len(got), len(want))
	}
}
