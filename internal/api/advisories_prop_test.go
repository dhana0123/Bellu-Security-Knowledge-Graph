package api

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"sort"
	"testing"
	"time"

	"pgregory.net/rapid"

	"github.com/dhana0123/Bellu-Security-Knowledge-Graph/internal/resolve"
)

// Feature: intel-graph-gateway, Property 13: Batch result shape (Graph)
// **Validates: Requirements 9.1, 9.7, 9.8, 9.9, 9.13, 9.14, 9.16**

var propNames = []string{"lodash", "left-pad", "Express", "requests", "rails", "a", "b", "c"}

// genStoreRows generates the advisory rows of one package, cveID ascending.
// Some rows have an empty cveID and hostile values so the mapper's guards run.
func genStoreRows(t *rapid.T, key string) []Row {
	n := rapid.IntRange(0, 4).Draw(t, "rows")
	if rapid.IntRange(0, 15).Draw(t, "big") == 0 {
		n = rapid.IntRange(batchResultMax-1, batchQueryLimit+3).Draw(t, "bigRows")
	}
	rows := make([]Row, n)
	for i := range rows {
		r := Row{"cveID": fmt.Sprintf("CVE-2020-%05d", i)}
		if rapid.IntRange(0, 20).Draw(t, "noID") == 0 {
			r["cveID"] = ""
		}
		if rapid.Bool().Draw(t, "hasEco") {
			r["ecosystem"], r["name"] = "npm", "pkg"
		}
		r["aliases"] = []any{"GHSA-x", 5, ""}
		r["description"] = rapid.SampledFrom([]string{"", "d", "é"}).Draw(t, "desc")
		r["ghsaSummary"] = rapid.SampledFrom([]string{"", "gs"}).Draw(t, "gs")
		if rapid.Bool().Draw(t, "hasV3") {
			r["v3vectorString"] = rapid.SampledFrom([]string{"CVSS:3.1/AV:N", "CVSS:4.0/AV:N", "x", ""}).Draw(t, "vec")
			r["v3baseScore"] = rapid.Float64Range(-5, 15).Draw(t, "score")
		}
		if rapid.Bool().Draw(t, "hasEpss") {
			r["epssScore"] = rapid.Float64Range(-1, 2).Draw(t, "es")
			r["epssPercentile"] = rapid.Float64Range(-1, 2).Draw(t, "ep")
		}
		if rapid.Bool().Draw(t, "kev") {
			r["kev"] = rapid.Bool().Draw(t, "kevv")
		}
		switch rapid.IntRange(0, 3).Draw(t, "ranges") {
		case 0:
			r["affectedRanges"] = []any{rapid.SampledFrom([]string{">= 1.0, < 2.0", "< 3", "<= 4", "= 5", "> 9", "", ">=", "weird"}).Draw(t, "rg")}
		case 1:
			r["introduced"] = rapid.SampledFrom([]string{"", "0", "1.0"}).Draw(t, "in")
			r["fixed"] = rapid.SampledFrom([]string{"", "2.0", "1, 2", " "}).Draw(t, "fx")
			r["lastAffected"] = rapid.SampledFrom([]string{"", "1.5"}).Draw(t, "la")
		}
		if rapid.IntRange(0, 5).Draw(t, "wd") == 0 {
			r["ghsaWithdrawn"] = time.Date(2021, 1, 2, 3, 4, 5, 0, time.UTC)
		}
		rows[i] = r
	}
	return rows
}

func genPurl(t *rapid.T) (purl string, supported bool) {
	switch rapid.IntRange(0, 5).Draw(t, "kind") {
	case 0:
		return rapid.SampledFrom([]string{"pkg:foo/bar", "pkg:cobol/x@1", "pkg:docker/nginx"}).Draw(t, "unsup"), false
	case 1:
		return rapid.SampledFrom([]string{"garbage", "pkg:", "pkg:npm", "pkg:npm/", "npm/lodash", " "}).Draw(t, "bad"), false
	}
	name := rapid.SampledFrom(propNames).Draw(t, "name")
	v := rapid.SampledFrom([]string{"", "@1.0.0", "@2.1.0?arch=x#sub"}).Draw(t, "ver")
	typ := rapid.SampledFrom([]string{"npm", "pypi", "gem"}).Draw(t, "typ")
	return "pkg:" + typ + "/" + name + v, true
}

func TestPropBatchResultShape(tt *testing.T) {
	rapid.Check(tt, func(t *rapid.T) {
		store := map[string][]Row{}
		for _, typ := range []string{"npm", "pypi", "gem"} {
			for _, n := range propNames {
				if rapid.Bool().Draw(t, "present") {
					k, err := resolve.Package("pkg:" + typ + "/" + n)
					if err != nil {
						t.Fatal(err)
					}
					store[k.Value] = genStoreRows(t, k.Value)
				}
			}
		}
		// Optionally fail the first chunk (only meaningful with >1 chunk).
		failFirst := rapid.Bool().Draw(t, "failFirst")
		calls := 0
		q := func(_ context.Context, query string, p map[string]any) ([]Row, error) {
			if query != cypherAdvisoriesByPackages {
				return nil, errors.New("unexpected query")
			}
			calls++
			if failFirst && calls == 1 {
				return nil, errors.New("boom")
			}
			limit := p["limit"].(int)
			var out []Row
			for _, it := range p["items"].([]any) {
				m := it.(map[string]any)
				key, after := m["purl"].(string), m["after"].(string)
				n := 0
				for _, r := range store[key] {
					if id, _ := r["cveID"].(string); id != "" && id <= after {
						continue
					}
					if n == limit {
						break
					}
					n++
					c := Row{"purl": key, "after": after}
					for k, v := range r {
						c[k] = v
					}
					out = append(out, c)
				}
			}
			return out, nil
		}

		var purls []string
		supp := map[string]bool{}
		count := rapid.IntRange(0, 40).Draw(t, "count")
		if rapid.IntRange(0, 9).Draw(t, "huge") == 0 {
			count = rapid.IntRange(batchQueryMax-3, batchQueryMax).Draw(t, "hugeCount")
		}
		for i := 0; i < count; i++ {
			p, ok := genPurl(t)
			if i > 0 && rapid.IntRange(0, 4).Draw(t, "dup") == 0 {
				p = purls[rapid.IntRange(0, i-1).Draw(t, "dupOf")]
				ok = supp[p]
			}
			purls = append(purls, p)
			supp[p] = ok
		}

		e := newBatchEnv(q)
		type qy struct {
			Purl string `json:"purl"`
		}
		qs := make([]qy, len(purls))
		for i, p := range purls {
			qs[i] = qy{p}
		}
		body, _ := json.Marshal(map[string]any{"queries": qs})
		req := httptest.NewRequest("POST", "/v1/advisories/batch", bytes.NewReader(body))
		req.Header.Set("Authorization", "Bearer bskg_good")
		rec := httptest.NewRecorder()
		e.srv.Handler().ServeHTTP(rec, req)

		// Distinct supported lookup keys decide whether every chunk failed.
		keys := map[string]bool{}
		for _, p := range purls {
			if supp[p] {
				k, _ := resolve.Package(p)
				keys[k.Value] = true
			}
		}
		if failFirst && len(keys) > 0 && len(keys) <= batchChunk {
			if rec.Code == http.StatusOK {
				t.Fatalf("every chunk failed but got 200")
			}
			return
		}
		if rec.Code != http.StatusOK {
			t.Fatalf("status %d: %s", rec.Code, rec.Body.String())
		}
		var resp struct {
			Schema  int `json:"schema"`
			Results []struct {
				Purl          string           `json:"purl"`
				Status        string           `json:"status"`
				Advisories    []advisoryRecord `json:"advisories"`
				NextPageToken *string          `json:"next_page_token"`
			} `json:"results"`
		}
		if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
			t.Fatal(err)
		}
		if resp.Schema != 1 || len(resp.Results) != len(purls) {
			t.Fatalf("schema %d results %d want %d", resp.Schema, len(resp.Results), len(purls))
		}
		total := 0
		for i, r := range resp.Results {
			if r.Purl != purls[i] {
				t.Fatalf("purl[%d] = %q want %q", i, r.Purl, purls[i])
			}
			switch r.Status {
			case "ok", "not_covered", "error":
			default:
				t.Fatalf("status %q", r.Status)
			}
			if !supp[purls[i]] && r.Status == "ok" {
				t.Fatalf("unsupported/malformed purl %q is ok", purls[i])
			}
			if r.Status != "ok" && (len(r.Advisories) != 0 || r.NextPageToken != nil) {
				t.Fatalf("%s result with advisories or token", r.Status)
			}
			if r.Advisories == nil {
				t.Fatal("advisories must be an array, not null")
			}
			if len(r.Advisories) > batchResultMax {
				t.Fatalf("%d advisories", len(r.Advisories))
			}
			total += len(r.Advisories)
			if !sort.SliceIsSorted(r.Advisories, func(a, b int) bool { return r.Advisories[a].ID < r.Advisories[b].ID }) {
				t.Fatal("advisories not in cveID order")
			}
			if r.NextPageToken != nil && (*r.NextPageToken == "" || len(*r.NextPageToken) > 4096) {
				t.Fatal("bad token")
			}
			for _, a := range r.Advisories {
				checkEngineRecord(t, a)
			}
		}
		if total > batchResponseMax {
			t.Fatalf("%d advisories in response", total)
		}
	})
}

func checkEngineRecord(t *rapid.T, a advisoryRecord) {
	if a.ID == "" {
		t.Fatal("empty id")
	}
	if len(a.Affected) == 0 {
		t.Fatal("no affected")
	}
	for _, af := range a.Affected {
		if af.Package.Name == "" || af.Package.Ecosystem == "" {
			t.Fatalf("empty package %+v", af.Package)
		}
		for _, rg := range af.Ranges {
			switch rg.Type {
			case "ECOSYSTEM", "SEMVER", "GIT":
			default:
				t.Fatalf("range type %q", rg.Type)
			}
			if len(rg.Events) == 0 {
				t.Fatal("range without events")
			}
			for _, ev := range rg.Events {
				n := 0
				for _, s := range []string{ev.Introduced, ev.Fixed, ev.LastAffected} {
					if s != "" {
						n++
					}
				}
				if n != 1 {
					t.Fatalf("event %+v has %d fields", ev, n)
				}
			}
		}
	}
	if a.Bskg != nil {
		if c := a.Bskg.CVSS; c != nil && c.Score != nil && (*c.Score < 0 || *c.Score > 10) {
			t.Fatalf("cvss %v", *c.Score)
		}
		if e := a.Bskg.EPSS; e != nil && (e.Score < 0 || e.Score > 1 || e.Percentile < 0 || e.Percentile > 1) {
			t.Fatalf("epss %+v", e)
		}
	}
	for _, s := range a.Severity {
		if s.Type != "CVSS_V3" || s.Score == "" {
			t.Fatalf("severity %+v", s)
		}
	}
	if len([]rune(a.Summary)) > batchSummaryMax {
		t.Fatal("summary too long")
	}
}

func newBatchEnv(q queryFunc) *env {
	now := time.Date(2025, 1, 10, 12, 0, 0, 0, time.UTC)
	e := &env{meta: &fakeMeta{m: Meta{BuildState: "ready"}}, log: &bytes.Buffer{}, now: &now}
	e.srv = New(Config{
		Version: "test", Auth: fakeAuth{keys: map[string]string{"bskg_good": "alice"}},
		Limiter: NewKeyRateLimiter(1000000, func() time.Time { return now }), Meta: e.meta,
		Ping: func(context.Context) error { return nil }, Logger: slog.New(slog.NewJSONHandler(io.Discard, nil)),
		QueryTimeout: time.Second, BatchTimeout: 10 * time.Second,
		StaleAfter: 48 * time.Hour, Now: func() time.Time { return now }, MaxPhase: 2,
	})
	Routes(e.srv, q, []byte("test-secret"))
	return e
}
