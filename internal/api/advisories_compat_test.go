package api

import (
	"bytes"
	"context"
	"encoding/json"
	"flag"
	"math"
	"net/http"
	"net/http/httptest"
	"os"
	"reflect"
	"strings"
	"testing"
	"time"
	"unicode"
)

// Engine-compat test (Requirement 9.16). The Go structs below mirror, field
// for field, the Rust client's BskgResponse, BskgResult and Record
// (bellu-scan-vuln: client.rs, record.rs, osv.rs). Decoding uses
// DisallowUnknownFields so a field the Engine does not know fails the test.
// Only the "graph" envelope key, which the Engine's decoder skips, is accepted
// as an ignored field.

var updateGolden = flag.Bool("update-golden", false, "rewrite testdata/advisories_batch_response.golden.json")

type rsResponse struct {
	Schema  uint32          `json:"schema"`
	Results []rsResult      `json:"results"`
	Graph   json.RawMessage `json:"graph"` // ignored by the Engine
}

type rsResult struct {
	Purl          string     `json:"purl"`
	Status        string     `json:"status"`
	Advisories    []rsRecord `json:"advisories"`
	NextPageToken *string    `json:"next_page_token"`
}

type rsRecord struct {
	// flattened osv::Advisory
	ID        string       `json:"id"`
	Aliases   []string     `json:"aliases"`
	Withdrawn *string      `json:"withdrawn"`
	Affected  []rsAffected `json:"affected"`
	// Record
	Summary          string       `json:"summary"`
	Severity         []rsSeverity `json:"severity"`
	DatabaseSpecific any          `json:"database_specific"`
	Bskg             *rsBskg      `json:"bskg"`
}

type rsAffected struct {
	Package           *rsPackage `json:"package"`
	Ranges            []rsRange  `json:"ranges"`
	Versions          []string   `json:"versions"`
	EcosystemSpecific any        `json:"ecosystem_specific"`
}

type rsPackage struct {
	Ecosystem string `json:"ecosystem"`
	Name      string `json:"name"`
}

type rsRange struct {
	Type   string    `json:"type"`
	Events []rsEvent `json:"events"`
}

type rsEvent struct {
	Introduced   *string `json:"introduced"`
	Fixed        *string `json:"fixed"`
	LastAffected *string `json:"last_affected"`
	Limit        *string `json:"limit"`
}

type rsSeverity struct {
	Type  string `json:"type"`
	Score string `json:"score"`
}

type rsBskg struct {
	CVSS       *rsCVSS  `json:"cvss"`
	KEV        *bool    `json:"kev"`
	EPSS       *rsEPSS  `json:"epss"`
	CPEMatches []string `json:"cpe_matches"`
	Deprecated *bool    `json:"deprecated"`
	EndOfLife  *bool    `json:"end_of_life"`
}

type rsCVSS struct {
	Score  *float64 `json:"score"`
	Vector *string  `json:"vector"`
}

type rsEPSS struct {
	Score      *float64 `json:"score"`
	Percentile *float64 `json:"percentile"`
}

func inRange(v *float64, max float64) bool {
	return v == nil || (!math.IsInf(*v, 0) && !math.IsNaN(*v) && *v >= 0 && *v <= max)
}

// validate repeats Record::validate (record.rs).
func (r rsRecord) validate() string {
	if strings.TrimSpace(r.ID) == "" {
		return "empty id"
	}
	for _, a := range r.Affected {
		for _, rg := range a.Ranges {
			switch rg.Type {
			case "SEMVER", "ECOSYSTEM", "GIT":
			default:
				return r.ID + ": unknown range type " + rg.Type
			}
			for _, e := range rg.Events {
				set, any := 0, 0
				for _, p := range []*string{e.Introduced, e.Fixed, e.LastAffected, e.Limit} {
					if p != nil {
						any++
						if *p != "" {
							set++
						}
					}
				}
				if set != 1 || any != 1 {
					return r.ID + ": malformed range event"
				}
			}
		}
	}
	if b := r.Bskg; b != nil {
		var cv, es, ep *float64
		if b.CVSS != nil {
			cv = b.CVSS.Score
		}
		if b.EPSS != nil {
			es, ep = b.EPSS.Score, b.EPSS.Percentile
		}
		if !inRange(cv, 10) || !inRange(es, 1) || !inRange(ep, 1) {
			return r.ID + ": score out of range"
		}
	}
	return ""
}

// checkEngine applies the checks of bskg_round in client.rs.
func checkEngine(t *testing.T, purls []string, resp rsResponse) {
	t.Helper()
	if resp.Schema != 1 {
		t.Fatalf("schema %d", resp.Schema)
	}
	if len(resp.Results) != len(purls) {
		t.Fatalf("results %d want %d", len(resp.Results), len(purls))
	}
	for i, r := range resp.Results {
		if r.Purl != purls[i] {
			t.Fatalf("result %d purl %q want %q", i, r.Purl, purls[i])
		}
		switch r.Status {
		case "ok", "not_covered", "error":
		default:
			t.Fatalf("result %d status %q", i, r.Status)
		}
		if len(r.Advisories) > 500 {
			t.Fatalf("result %d has %d advisories", i, len(r.Advisories))
		}
		if tok := r.NextPageToken; tok != nil {
			if *tok == "" || len(*tok) > 4096 || strings.IndexFunc(*tok, unicode.IsControl) >= 0 {
				t.Fatalf("result %d bad page token", i)
			}
		}
		for _, a := range r.Advisories {
			if msg := a.validate(); msg != "" {
				t.Fatalf("result %d: %s", i, msg)
			}
		}
	}
}

func sp(s string) *string { return &s }

func compatStore() queryFunc {
	// Rows shaped like the Rust fixture advisory(): npm/lodash, introduced 0,
	// fixed 4.17.21, plus a row with affectedRanges, KEV and EPSS data.
	lodash := []Row{
		{"cveID": "GHSA-1", "ecosystem": "npm", "name": "lodash", "aliases": []any{"CVE-2021-23337"},
			"description": "Command injection in lodash", "introduced": "0", "fixed": "4.17.21",
			"v3baseScore": 7.2, "v3vectorString": "CVSS:3.1/AV:N/AC:L/PR:H/UI:N/S:U/C:H/I:H/A:H",
			"kev": true, "epssScore": 0.5, "epssPercentile": 0.9},
		{"cveID": "GHSA-2", "ecosystem": "npm", "name": "lodash", "aliases": []any{},
			"ghsaSummary": "Prototype pollution", "affectedRanges": []any{">= 1.0.0, < 4.17.12", "<= 0.9.9"},
			"ghsaWithdrawn": time.Date(2021, 1, 2, 3, 4, 5, 0, time.UTC)},
	}
	return func(_ context.Context, query string, p map[string]any) ([]Row, error) {
		var out []Row
		for _, it := range p["items"].([]any) {
			m := it.(map[string]any)
			key, after := m["purl"].(string), m["after"].(string)
			if key != "pkg:npm/lodash" {
				continue
			}
			for _, r := range lodash {
				if id := r["cveID"].(string); id <= after {
					continue
				}
				c := Row{"purl": key}
				for k, v := range r {
					c[k] = v
				}
				out = append(out, c)
			}
		}
		return out, nil
	}
}

func TestEngineCompatBatchResponse(t *testing.T) {
	purls := []string{"pkg:npm/lodash@4.17.15", "pkg:npm/xb@1", "pkg:foo/bar", "garbage", "pkg:npm/lodash@4.17.15"}
	qs := make([]map[string]string, len(purls))
	for i, p := range purls {
		qs[i] = map[string]string{"purl": p}
	}
	body, _ := json.Marshal(map[string]any{"queries": qs})
	e := newBatchEnv(compatStore())
	req := httptest.NewRequest("POST", "/v1/advisories/batch", bytes.NewReader(body))
	req.Header.Set("Authorization", "Bearer bskg_good")
	rec := httptest.NewRecorder()
	e.srv.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("status %d: %s", rec.Code, rec.Body)
	}

	dec := json.NewDecoder(bytes.NewReader(rec.Body.Bytes()))
	dec.DisallowUnknownFields()
	var resp rsResponse
	if err := dec.Decode(&resp); err != nil {
		t.Fatalf("Engine field set rejects the response: %v\n%s", err, rec.Body)
	}
	checkEngine(t, purls, resp)

	// Expected statuses and a few concrete values.
	want := []string{"ok", "ok", "not_covered", "error", "ok"}
	for i, r := range resp.Results {
		if r.Status != want[i] {
			t.Fatalf("result %d status %q want %q", i, r.Status, want[i])
		}
	}
	if len(resp.Results[0].Advisories) != 2 || len(resp.Results[1].Advisories) != 0 ||
		!reflect.DeepEqual(resp.Results[0], withPurl(resp.Results[4], purls[0])) {
		t.Fatalf("unexpected advisories: %+v", resp.Results)
	}
	a := resp.Results[0].Advisories[0]
	if a.ID != "GHSA-1" || a.Affected[0].Package == nil || *a.Affected[0].Package != (rsPackage{"npm", "lodash"}) ||
		a.Affected[0].Ranges[0].Type != "ECOSYSTEM" || len(a.Affected[0].Ranges[0].Events) != 2 ||
		*a.Affected[0].Ranges[0].Events[0].Introduced != "0" || *a.Affected[0].Ranges[0].Events[1].Fixed != "4.17.21" ||
		a.Bskg == nil || a.Bskg.KEV == nil || !*a.Bskg.KEV || *a.Bskg.EPSS.Percentile != 0.9 || *a.Bskg.CVSS.Score != 7.2 {
		t.Fatalf("advisory 0: %+v", a)
	}
	if b := resp.Results[0].Advisories[1]; b.Withdrawn == nil || len(b.Affected[0].Ranges) != 2 {
		t.Fatalf("advisory 1: %+v", b)
	}

	// Golden file: the whole response minus the "graph" envelope.
	var got map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &got); err != nil {
		t.Fatal(err)
	}
	delete(got, "graph")
	const golden = "testdata/advisories_batch_response.golden.json"
	if *updateGolden {
		out, _ := json.MarshalIndent(got, "", "  ")
		if err := os.WriteFile(golden, append(out, '\n'), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	raw, err := os.ReadFile(golden)
	if err != nil {
		t.Fatal(err)
	}
	var exp map[string]any
	if err := json.Unmarshal(raw, &exp); err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(got, exp) {
		g, _ := json.MarshalIndent(got, "", "  ")
		t.Fatalf("response differs from golden file; run with -update-golden after review\n%s", g)
	}

	// The golden file itself decodes with the Engine's field set.
	gd := json.NewDecoder(bytes.NewReader(raw))
	gd.DisallowUnknownFields()
	var gr rsResponse
	if err := gd.Decode(&gr); err != nil {
		t.Fatalf("golden: %v", err)
	}
	checkEngine(t, purls, gr)
}

func withPurl(r rsResult, p string) rsResult { r.Purl = p; return r }

// The Engine's validation must reject what it should; this guards the
// checker itself so the compat test cannot pass vacuously.
func TestEngineCompatCheckerRejects(t *testing.T) {
	bad := []rsRecord{
		{ID: " "},
		{ID: "x", Affected: []rsAffected{{Ranges: []rsRange{{Type: "OTHER"}}}}},
		{ID: "x", Affected: []rsAffected{{Ranges: []rsRange{{Type: "SEMVER", Events: []rsEvent{{Introduced: sp("0"), Fixed: sp("1")}}}}}}},
		{ID: "x", Affected: []rsAffected{{Ranges: []rsRange{{Type: "SEMVER", Events: []rsEvent{{Introduced: sp("")}}}}}}},
		{ID: "x", Bskg: &rsBskg{CVSS: &rsCVSS{Score: func() *float64 { v := 10.5; return &v }()}}},
	}
	for i, r := range bad {
		if r.validate() == "" {
			t.Fatalf("record %d accepted", i)
		}
	}
}
