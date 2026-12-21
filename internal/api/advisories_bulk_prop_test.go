package api

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"

	"pgregory.net/rapid"

	"github.com/dhana0123/Bellu-Security-Knowledge-Graph/internal/resolve"
)

// Feature: intel-graph-gateway, Property 14: Version independence and bulk reads (Graph)
// **Validates: Requirements 9.6, 9.11**

type bulkResp struct {
	Results []struct {
		Purl       string          `json:"purl"`
		Status     string          `json:"status"`
		Advisories json.RawMessage `json:"advisories"`
	} `json:"results"`
}

func postBatch(t *rapid.T, e *env, purls []string) bulkResp {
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
	if rec.Code != http.StatusOK {
		t.Fatalf("status %d: %s", rec.Code, rec.Body.String())
	}
	var resp bulkResp
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatal(err)
	}
	if len(resp.Results) != len(purls) {
		t.Fatalf("results %d want %d", len(resp.Results), len(purls))
	}
	return resp
}

// bulkStore is a fake queryFunc keyed by canonical purl that honours after and
// limit and counts calls.
func bulkStore(store map[string][]Row, calls *int) queryFunc {
	return func(_ context.Context, query string, p map[string]any) ([]Row, error) {
		if query != cypherAdvisoriesByPackages {
			return nil, errors.New("unexpected query")
		}
		*calls++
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
}

func TestPropVersionIndependence(tt *testing.T) {
	rapid.Check(tt, func(t *rapid.T) {
		store := map[string][]Row{}
		for _, n := range propNames {
			k, err := resolve.Package("pkg:npm/" + n)
			if err != nil {
				t.Fatal(err)
			}
			if rapid.Bool().Draw(t, "present") {
				store[k.Value] = genStoreRows(t, k.Value)
			}
		}
		name := rapid.SampledFrom(propNames).Draw(t, "name")
		suffixes := []string{"", "@1.0.0", "@2.1.0", "@0.0.1-beta", "@1.0.0?arch=x", "@3.0.0?a=b&c=d#sub/path", "#only/sub", "?q=1"}
		n := rapid.IntRange(2, 8).Draw(t, "n")
		purls := make([]string, n)
		for i := range purls {
			purls[i] = "pkg:npm/" + name + rapid.SampledFrom(suffixes).Draw(t, "suffix")
		}
		calls := 0
		e := newBatchEnv(bulkStore(store, &calls))
		resp := postBatch(t, e, purls)
		first := resp.Results[0]
		for i, r := range resp.Results {
			if r.Purl != purls[i] {
				t.Fatalf("purl[%d] = %q want %q", i, r.Purl, purls[i])
			}
			if r.Status != first.Status || !bytes.Equal(r.Advisories, first.Advisories) {
				t.Fatalf("%q and %q differ:\n%s\n%s", purls[0], purls[i], first.Advisories, r.Advisories)
			}
		}
		if calls != 1 {
			t.Fatalf("%d store calls for one package", calls)
		}
	})
}

func TestPropBulkReads(tt *testing.T) {
	rapid.Check(tt, func(t *rapid.T) {
		nKeys := rapid.IntRange(0, 450).Draw(t, "keys")
		store := map[string][]Row{}
		var purls []string
		for i := 0; i < nKeys; i++ {
			base := fmt.Sprintf("pkg:npm/p%d", i)
			k, err := resolve.Package(base)
			if err != nil {
				t.Fatal(err)
			}
			if rapid.IntRange(0, 3).Draw(t, "has") == 0 {
				store[k.Value] = []Row{{"cveID": fmt.Sprintf("CVE-2020-%05d", i), "ecosystem": "npm", "name": fmt.Sprintf("p%d", i)}}
			}
			// 1 to 3 queries per key, differing only in version.
			for j, m := 0, rapid.IntRange(1, 3).Draw(t, "dups"); j < m; j++ {
				v := ""
				if j > 0 {
					v = fmt.Sprintf("@%d.0.0", j)
				}
				purls = append(purls, base+v)
			}
		}
		if len(purls) > batchQueryMax {
			purls = purls[:batchQueryMax]
		}
		keys := map[string]bool{}
		for _, p := range purls {
			k, _ := resolve.Package(p)
			keys[k.Value] = true
		}
		calls := 0
		e := newBatchEnv(bulkStore(store, &calls))
		resp := postBatch(t, e, purls)
		for i, r := range resp.Results {
			if r.Status != "ok" {
				t.Fatalf("result %d (%s) status %s", i, purls[i], r.Status)
			}
		}
		maxCalls := (len(keys) + batchChunk - 1) / batchChunk
		if calls > maxCalls {
			t.Fatalf("%d store calls for %d distinct keys (%d queries), max %d", calls, len(keys), len(purls), maxCalls)
		}
	})
}
