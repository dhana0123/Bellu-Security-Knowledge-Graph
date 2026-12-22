package api

import (
	"encoding/json"
	"reflect"
	"strings"
	"testing"
	"time"
)

func TestParseAffectedRange(t *testing.T) {
	cases := []struct {
		in   string
		want []recordEvent
		ok   bool
	}{
		{">= 1.0, < 2.0", []recordEvent{{Introduced: "1.0"}, {Fixed: "2.0"}}, true},
		{"< 4.17.12", []recordEvent{{Introduced: "0"}, {Fixed: "4.17.12"}}, true},
		{"<= 1.2.1.2-jre17", []recordEvent{{Introduced: "0"}, {LastAffected: "1.2.1.2-jre17"}}, true},
		{"= 6.3.2.1", []recordEvent{{Introduced: "6.3.2.1"}, {LastAffected: "6.3.2.1"}}, true},
		{">= 3", []recordEvent{{Introduced: "3"}}, true},
		{"> 3", nil, false},
		{"", nil, false},
		{"<", nil, false},
	}
	for _, c := range cases {
		got, ok := parseAffectedRange(c.in)
		if ok != c.ok || !reflect.DeepEqual(got, c.want) {
			t.Errorf("%q: got %v %v, want %v %v", c.in, got, ok, c.want, c.ok)
		}
	}
}

func TestBuildRecordMapping(t *testing.T) {
	r := Row{
		"cveID": "CVE-2019-10744", "aliases": []any{"GHSA-x"}, "description": "",
		"ghsaSummary": "Prototype Pollution", "ecosystem": "npm", "name": "lodash",
		"v3baseScore": 9.1, "v3vectorString": "CVSS:3.1/AV:N", "kev": false,
		"epssScore": 0.05, "epssPercentile": int64(1),
		"affectedRanges": []any{"< 4.17.12"},
	}
	rec, ok := buildRecord(r, "pkg:npm/lodash")
	if !ok || rec.Summary != "Prototype Pollution" || rec.Severity[0].Score != "CVSS:3.1/AV:N" {
		t.Fatalf("%+v", rec)
	}
	if rec.Bskg == nil || rec.Bskg.KEV == nil || *rec.Bskg.KEV || rec.Bskg.EPSS == nil || *rec.Bskg.CVSS.Score != 9.1 {
		t.Fatalf("bskg %+v", rec.Bskg)
	}
	b, _ := json.Marshal(rec)
	if !strings.Contains(string(b), `"kev":false`) || !strings.Contains(string(b), `"events":[{"introduced":"0"},{"fixed":"4.17.12"}]`) {
		t.Fatal(string(b))
	}
	// Absent values stay absent; out-of-range values are dropped.
	rec, _ = buildRecord(Row{"cveID": "CVE-1", "v3baseScore": 11.0, "epssScore": 2.0, "epssPercentile": 0.1}, "pkg:pypi/foo")
	if rec.Bskg != nil || rec.Affected[0].Package.Ecosystem != "pypi" || rec.Affected[0].Package.Name != "foo" {
		t.Fatalf("%+v", rec)
	}
	if !reflect.DeepEqual(rec.Affected[0].Ranges, []recordRange{{Type: "ECOSYSTEM", Events: []recordEvent{{Introduced: "0"}}}}) {
		t.Fatalf("%+v", rec.Affected[0].Ranges)
	}
	if _, ok := buildRecord(Row{}, "pkg:npm/x"); ok {
		t.Fatal("row without cveID kept")
	}
}

func TestAffectedRangesScalarFallback(t *testing.T) {
	got := affectedRanges(Row{"introduced": "1.0", "fixed": "1.5"})
	want := []recordRange{{Type: "ECOSYSTEM", Events: []recordEvent{{Introduced: "1.0"}, {Fixed: "1.5"}}}}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("%+v", got)
	}
	got = affectedRanges(Row{"fixed": "1.5, 2.5"})
	if len(got) != 1 || len(got[0].Events) != 1 || got[0].Events[0].Introduced != "0" {
		t.Fatalf("%+v", got)
	}
}

// A versions-only advisory (MAL-2025-46983, wrap-ansi 9.0.1) is served with
// its versions and no range. Before, it was served as every version.
func TestBuildRecordVersionsOnly(t *testing.T) {
	rec, ok := buildRecord(Row{
		"cveID": "MAL-2025-46983", "ecosystem": "npm", "name": "wrap-ansi",
		"affectedRanges": []any{}, "affectedVersions": []any{"9.0.1"},
	}, "pkg:npm/wrap-ansi")
	if !ok || len(rec.Affected) != 1 {
		t.Fatalf("%+v %v", rec, ok)
	}
	a := rec.Affected[0]
	if a.Ranges == nil || len(a.Ranges) != 0 || !reflect.DeepEqual(a.Versions, []string{"9.0.1"}) {
		t.Fatalf("affected = %+v", a)
	}
	b, _ := json.Marshal(a)
	if !strings.Contains(string(b), `"ranges":[]`) || !strings.Contains(string(b), `"versions":["9.0.1"]`) {
		t.Fatalf("json = %s", b)
	}
	// No versions and no bound still means every version.
	if got := affectedRanges(Row{"affectedRanges": []any{}}); len(got) != 1 || got[0].Events[0].Introduced != "0" || len(got[0].Events) != 1 {
		t.Fatalf("%+v", got)
	}
}

// Ranges written by the OSV adapter ("introduced=0,fixed=1.2.3") are read.
func TestAffectedRangesOSVEncoding(t *testing.T) {
	got := affectedRanges(Row{"affectedRanges": []any{"introduced=0,fixed=1.2.3", "introduced=2.0.0,lastAffected=2.4.0", "limit=9", "bogus=1"}})
	want := []recordRange{
		{Type: "ECOSYSTEM", Events: []recordEvent{{Introduced: "0"}, {Fixed: "1.2.3"}}},
		{Type: "ECOSYSTEM", Events: []recordEvent{{Introduced: "2.0.0"}, {LastAffected: "2.4.0"}}},
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("%+v", got)
	}
}

func batchRows(n int) []Row {
	rows := make([]Row, n)
	for i := range rows {
		rows[i] = Row{"purl": "pkg:npm/a", "cveID": "CVE-2020-" + string(rune('A'+i/26/26%26)) + string(rune('A'+i/26%26)) + string(rune('A'+i%26))}
	}
	return rows
}

func TestBuildBatchResultPaging(t *testing.T) {
	secret, now := []byte("s"), time.Unix(1_700_000_000, 0)
	rows := batchRows(batchQueryLimit)
	res := buildBatchResult(secret, "pkg:npm/a@1", "pkg:npm/a", "", rows, newBatchBudget(), now)
	if len(res.Advisories) != batchResultMax || res.NextPageToken == nil {
		t.Fatalf("%d %v", len(res.Advisories), res.NextPageToken)
	}
	after, err := batchAfter(secret, *res.NextPageToken, "pkg:npm/a", now)
	if err != nil || after != rows[batchResultMax-1]["cveID"] {
		t.Fatalf("after %q %v", after, err)
	}
	if _, err := batchAfter(secret, *res.NextPageToken, "pkg:npm/b", now); err == nil {
		t.Fatal("token accepted for another key")
	}
	if _, err := batchAfter(secret, *res.NextPageToken, "pkg:npm/a", now.Add(25*time.Hour)); err == nil {
		t.Fatal("expired token accepted")
	}
	// Short page: no token.
	res = buildBatchResult(secret, "p", "pkg:npm/a", "", rows[:3], newBatchBudget(), now)
	if len(res.Advisories) != 3 || res.NextPageToken != nil {
		t.Fatalf("%+v", res)
	}
	// Response budget: nothing fits, token resumes after the query's own cursor.
	res = buildBatchResult(secret, "p", "pkg:npm/a", "CVE-0", rows[:3], &batchBudget{left: 0}, now)
	if res.Status != "ok" || len(res.Advisories) != 0 || res.NextPageToken == nil {
		t.Fatalf("%+v", res)
	}
	if a, _ := batchAfter(secret, *res.NextPageToken, "pkg:npm/a", now); a != "CVE-0" {
		t.Fatalf("after %q", a)
	}
	b, _ := json.Marshal(res)
	if !strings.Contains(string(b), `"advisories":[]`) {
		t.Fatal(string(b))
	}
}

func TestGroupBatchRows(t *testing.T) {
	g := groupBatchRows([]Row{{"purl": "a", "cveID": "1"}, {"purl": "b"}, {"purl": "a", "cveID": "2"}, {}})
	if len(g["a"]) != 2 || len(g["b"]) != 1 || len(g) != 2 {
		t.Fatalf("%v", g)
	}
}
