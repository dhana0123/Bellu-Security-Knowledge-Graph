package api

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"

	"pgregory.net/rapid"

	"github.com/dhana0123/Bellu-Security-Knowledge-Graph/internal/resolve"
)

// Feature: intel-graph-gateway, Property 15: Page continuation (Graph)
// **Validates: Requirements 9.15**

type pageQuery struct {
	Purl      string  `json:"purl"`
	PageToken *string `json:"page_token,omitempty"`
}

type pageResp struct {
	Results []struct {
		Purl       string `json:"purl"`
		Status     string `json:"status"`
		Advisories []struct {
			ID string `json:"id"`
		} `json:"advisories"`
		NextPageToken *string `json:"next_page_token"`
	} `json:"results"`
}

func postPage(t *rapid.T, e *env, qs []pageQuery) pageResp {
	body, _ := json.Marshal(map[string]any{"queries": qs})
	req := httptest.NewRequest("POST", "/v1/advisories/batch", bytes.NewReader(body))
	req.Header.Set("Authorization", "Bearer bskg_good")
	rec := httptest.NewRecorder()
	e.srv.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("status %d: %s", rec.Code, rec.Body.String())
	}
	var resp pageResp
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatal(err)
	}
	if len(resp.Results) != len(qs) {
		t.Fatalf("results %d want %d", len(resp.Results), len(qs))
	}
	return resp
}

func pageRows(n int) []Row {
	rows := make([]Row, n)
	for i := range rows {
		rows[i] = Row{"cveID": fmt.Sprintf("CVE-2020-%05d", i), "ecosystem": "npm", "name": "p"}
	}
	return rows
}

func TestPropPageContinuation(tt *testing.T) {
	rapid.Check(tt, func(t *rapid.T) {
		// Several packages; sizes cross the 500 page and 10 000 response caps.
		nPkg := rapid.IntRange(1, 30).Draw(t, "pkgs")
		maxN := 1500
		if nPkg > 1 {
			maxN = 1500
		}
		store := map[string][]Row{}
		sizes := make([]int, nPkg)
		purls := make([]string, nPkg)
		for i := range purls {
			purls[i] = fmt.Sprintf("pkg:npm/p%d", i)
			k, err := resolve.Package(purls[i])
			if err != nil {
				t.Fatal(err)
			}
			if rapid.IntRange(0, 4).Draw(t, "big") == 0 {
				sizes[i] = rapid.IntRange(batchResultMax-1, batchResultMax+2).Draw(t, "edge")
			} else {
				sizes[i] = rapid.IntRange(0, maxN).Draw(t, "size")
			}
			store[k.Value] = pageRows(sizes[i])
		}
		calls := 0
		e := newBatchEnv(bulkStore(store, &calls))

		got := make([][]string, nPkg)
		tokens := make([]*string, nPkg)
		active := make([]int, nPkg)
		for i := range active {
			active[i] = i
		}
		for round := 0; len(active) > 0; round++ {
			if round > 100 {
				t.Fatal("paging does not terminate")
			}
			qs := make([]pageQuery, len(active))
			for j, i := range active {
				qs[j] = pageQuery{Purl: purls[i], PageToken: tokens[i]}
			}
			resp := postPage(t, e, qs)
			total := 0
			var next []int
			for j, i := range active {
				r := resp.Results[j]
				if r.Status != "ok" {
					t.Fatalf("%s round %d status %s", purls[i], round, r.Status)
				}
				if len(r.Advisories) > batchResultMax {
					t.Fatalf("%d advisories in one result", len(r.Advisories))
				}
				total += len(r.Advisories)
				for _, a := range r.Advisories {
					got[i] = append(got[i], a.ID)
				}
				tokens[i] = r.NextPageToken
				if r.NextPageToken != nil {
					next = append(next, i)
				}
			}
			if total > batchResponseMax {
				t.Fatalf("%d advisories in one response", total)
			}
			active = next
		}
		for i := range purls {
			if len(got[i]) != sizes[i] {
				t.Fatalf("%s: got %d advisories want %d", purls[i], len(got[i]), sizes[i])
			}
			for j, id := range got[i] {
				if want := fmt.Sprintf("CVE-2020-%05d", j); id != want {
					t.Fatalf("%s[%d] = %s want %s (gap, duplicate or misorder)", purls[i], j, id, want)
				}
			}
		}
	})
}

// TestPropPageResponseCap forces the 10 000 per response cap: many packages
// with more than one page each, all in one request.
func TestPropPageResponseCap(tt *testing.T) {
	rapid.Check(tt, func(t *rapid.T) {
		nPkg := rapid.IntRange(21, 60).Draw(t, "pkgs")
		store := map[string][]Row{}
		purls := make([]string, nPkg)
		sizes := make([]int, nPkg)
		for i := range purls {
			purls[i] = fmt.Sprintf("pkg:npm/p%d", i)
			k, _ := resolve.Package(purls[i])
			sizes[i] = rapid.IntRange(batchResultMax, 1200).Draw(t, "size")
			store[k.Value] = pageRows(sizes[i])
		}
		calls := 0
		e := newBatchEnv(bulkStore(store, &calls))
		qs := make([]pageQuery, nPkg)
		for i := range qs {
			qs[i] = pageQuery{Purl: purls[i]}
		}
		resp := postPage(t, e, qs)
		total := 0
		for _, r := range resp.Results {
			total += len(r.Advisories)
		}
		if total != batchResponseMax {
			t.Fatalf("first response held %d advisories, want the cap %d", total, batchResponseMax)
		}
		// Continue every package to the end, in as many rounds as needed.
		got := make([]int, nPkg)
		for i, r := range resp.Results {
			got[i] = len(r.Advisories)
			qs[i].PageToken = r.NextPageToken
		}
		for round := 0; round < 200; round++ {
			var idx []int
			var q []pageQuery
			for i := range qs {
				if qs[i].PageToken != nil {
					idx, q = append(idx, i), append(q, qs[i])
				}
			}
			if len(q) == 0 {
				break
			}
			rs := postPage(t, e, q)
			sum := 0
			for j, i := range idx {
				sum += len(rs.Results[j].Advisories)
				got[i] += len(rs.Results[j].Advisories)
				qs[i].PageToken = rs.Results[j].NextPageToken
			}
			if sum > batchResponseMax {
				t.Fatalf("%d advisories in one response", sum)
			}
		}
		for i := range got {
			if got[i] != sizes[i] || qs[i].PageToken != nil {
				t.Fatalf("%s: got %d want %d, token left %v", purls[i], got[i], sizes[i], qs[i].PageToken != nil)
			}
		}
	})
}

// TestPropPageTokenOtherPurl: a token issued for one package is an error for
// another, and a tampered token is an error.
func TestPropPageTokenOtherPurl(tt *testing.T) {
	rapid.Check(tt, func(t *rapid.T) {
		store := map[string][]Row{}
		for _, n := range []string{"a", "b"} {
			k, _ := resolve.Package("pkg:npm/" + n)
			store[k.Value] = pageRows(rapid.IntRange(batchResultMax+1, 1500).Draw(t, "size"+n))
		}
		calls := 0
		e := newBatchEnv(bulkStore(store, &calls))
		first := postPage(t, e, []pageQuery{{Purl: "pkg:npm/a"}})
		tok := first.Results[0].NextPageToken
		if tok == nil {
			t.Fatal("expected a token")
		}
		bad := *tok + "x"
		rs := postPage(t, e, []pageQuery{
			{Purl: "pkg:npm/b", PageToken: tok},
			{Purl: "pkg:npm/a", PageToken: &bad},
			{Purl: "pkg:npm/a@9.9.9", PageToken: tok},
		})
		for i, want := range []string{"error", "error", "ok"} {
			r := rs.Results[i]
			if r.Status != want {
				t.Fatalf("result %d status %s want %s", i, r.Status, want)
			}
			if want == "error" && (len(r.Advisories) != 0 || r.NextPageToken != nil) {
				t.Fatalf("result %d error carries data", i)
			}
		}
	})
}
