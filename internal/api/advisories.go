package api

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/dhana0123/Bellu-Security-Knowledge-Graph/internal/resolve"
)

// Batch advisory records in the format of the bellu-scan Engine
// (BskgResponse, BskgResult, Record). The route handler is added separately;
// this file holds the row grouping, the field mapping, the limits and the
// page tokens.

const (
	// batchChunk is the number of packages per store query.
	batchChunk = 100
	// batchResultMax is the number of advisories per result.
	batchResultMax = 500
	// batchQueryLimit is the per-package row limit of cypherAdvisoriesByPackages:
	// one more than a page, so the caller knows whether another page exists.
	batchQueryLimit = batchResultMax + 1
	// batchResponseMax is the number of advisories per response.
	batchResponseMax = 10000
	// batchSummaryMax is the longest summary in characters.
	batchSummaryMax = 500
)

type batchResponse struct {
	Schema  int           `json:"schema"`
	Results []batchResult `json:"results"`
}

type batchResult struct {
	Purl          string           `json:"purl"`
	Status        string           `json:"status"` // ok, not_covered, error
	Advisories    []advisoryRecord `json:"advisories"`
	NextPageToken *string          `json:"next_page_token"`
}

type advisoryRecord struct {
	ID        string           `json:"id"`
	Aliases   []string         `json:"aliases"`
	Summary   string           `json:"summary"`
	Severity  []recordSeverity `json:"severity"`
	Withdrawn string           `json:"withdrawn,omitempty"`
	Affected  []recordAffected `json:"affected"`
	Bskg      *recordBskg      `json:"bskg,omitempty"`
}

type recordSeverity struct {
	Type  string `json:"type"`
	Score string `json:"score"`
}

type recordAffected struct {
	Package recordPackage `json:"package"`
	Ranges  []recordRange `json:"ranges"`
	// Versions are the exact affected versions. The Engine matches them in
	// addition to Ranges.
	Versions []string `json:"versions,omitempty"`
}

type recordPackage struct {
	Ecosystem string `json:"ecosystem"`
	Name      string `json:"name"`
}

type recordRange struct {
	Type   string        `json:"type"`
	Events []recordEvent `json:"events"`
}

// recordEvent holds exactly one non-empty field.
type recordEvent struct {
	Introduced   string `json:"introduced,omitempty"`
	Fixed        string `json:"fixed,omitempty"`
	LastAffected string `json:"last_affected,omitempty"`
}

type recordBskg struct {
	CVSS *recordCVSS `json:"cvss,omitempty"`
	KEV  *bool       `json:"kev,omitempty"`
	EPSS *recordEPSS `json:"epss,omitempty"`
}

type recordCVSS struct {
	Score  *float64 `json:"score,omitempty"`
	Vector string   `json:"vector,omitempty"`
}

type recordEPSS struct {
	Score      float64 `json:"score"`
	Percentile float64 `json:"percentile"`
}

// groupBatchRows groups the rows of cypherAdvisoriesByPackages by the lookup
// purl, keeping the store order (cveID ascending).
func groupBatchRows(rows []Row) map[string][]Row {
	out := make(map[string][]Row)
	for _, r := range rows {
		p, _ := r["purl"].(string)
		if p == "" {
			continue
		}
		out[p] = append(out[p], r)
	}
	return out
}

// batchBudget tracks the advisories left for one response.
type batchBudget struct{ left int }

func newBatchBudget() *batchBudget { return &batchBudget{left: batchResponseMax} }

// batchFilterHash binds a page token to one lookup key.
func batchFilterHash(key string) string { return hashFilters("advisories-batch", key) }

// batchToken signs the continuation after the given cveID for a lookup key.
func batchToken(secret []byte, key, lastID string, now time.Time) string {
	return encodeCursor(secret, cursorPayload{ID: lastID, FilterHash: batchFilterHash(key), IssuedAt: now.Unix()})
}

// batchAfter returns the cveID a page token resumes after.
func batchAfter(secret []byte, token, key string, now time.Time) (string, error) {
	p, err := decodeCursor(secret, token, batchFilterHash(key), now)
	if err != nil {
		return "", err
	}
	return p.ID, nil
}

// buildBatchResult turns the rows of one lookup key into an ok result. rows
// hold at most batchQueryLimit rows after `after`. At most batchResultMax
// advisories go in, and no more than the response budget allows; when rows
// remain, the result carries a token that resumes after the last consumed row
// (or after `after` when nothing fit).
func buildBatchResult(secret []byte, purl, key, after string, rows []Row, b *batchBudget, now time.Time) batchResult {
	res := batchResult{Purl: purl, Status: "ok", Advisories: []advisoryRecord{}}
	take := len(rows)
	if take > batchResultMax {
		take = batchResultMax
	}
	if take > b.left {
		take = b.left
	}
	last := after
	for _, r := range rows[:take] {
		if id, _ := r["cveID"].(string); id != "" {
			last = id
		}
		if rec, ok := buildRecord(r, key); ok {
			res.Advisories = append(res.Advisories, rec)
		}
	}
	b.left -= take
	if len(rows) > take {
		t := batchToken(secret, key, last, now)
		res.NextPageToken = &t
	}
	return res
}

// buildRecord maps one row to an Engine record. It reports false for a row
// without a cveID.
func buildRecord(r Row, key string) (advisoryRecord, bool) {
	id := str(r["cveID"])
	if id == "" {
		return advisoryRecord{}, false
	}
	rec := advisoryRecord{
		ID:       id,
		Aliases:  strList(r["aliases"]),
		Summary:  cutChars(firstNonEmpty(str(r["description"]), str(r["ghsaSummary"]), str(r["osvSummary"])), batchSummaryMax),
		Severity: []recordSeverity{},
	}
	v3 := str(r["v3vectorString"])
	ghsa := str(r["ghsaCvssVector"])
	switch {
	case strings.HasPrefix(v3, "CVSS:3"):
		rec.Severity = append(rec.Severity, recordSeverity{Type: "CVSS_V3", Score: v3})
	case strings.HasPrefix(ghsa, "CVSS:3"):
		rec.Severity = append(rec.Severity, recordSeverity{Type: "CVSS_V3", Score: ghsa})
	}
	rec.Withdrawn = withdrawn(r["ghsaWithdrawn"], r["osvWithdrawn"])

	eco, name := str(r["ecosystem"]), str(r["name"])
	if eco == "" || name == "" {
		e2, n2 := purlTypeName(key)
		eco, name = firstNonEmpty(eco, e2), firstNonEmpty(name, n2)
	}
	rec.Affected = []recordAffected{{
		Package:  recordPackage{Ecosystem: eco, Name: name},
		Ranges:   affectedRanges(r),
		Versions: affectedVersions(r),
	}}

	var bk recordBskg
	cv := recordCVSS{}
	if s, ok := num(r["v3baseScore"]); ok && s >= 0 && s <= 10 {
		cv.Score = &s
	}
	if strings.HasPrefix(v3, "CVSS:") {
		cv.Vector = v3
	}
	if cv.Score != nil || cv.Vector != "" {
		bk.CVSS = &cv
	}
	if k, ok := r["kev"].(bool); ok {
		bk.KEV = &k
	}
	es, ok1 := num(r["epssScore"])
	ep, ok2 := num(r["epssPercentile"])
	if ok1 && ok2 && es >= 0 && es <= 1 && ep >= 0 && ep <= 1 {
		bk.EPSS = &recordEPSS{Score: es, Percentile: ep}
	}
	if bk.CVSS != nil || bk.KEV != nil || bk.EPSS != nil {
		rec.Bskg = &bk
	}
	return rec, true
}

// parseAffectedRange reads one affectedRanges entry (">= 1.0, < 2.0",
// "<= 0.19.0", "= 1.2.3", "< 4.17.12", comma separated; the grammar of
// derive in internal/source/ghsa) into Engine events. It reports false for an
// entry with an unknown condition or no condition at all.
func parseAffectedRange(s string) ([]recordEvent, bool) {
	if isOSVRange(s) {
		return parseOSVRange(s)
	}
	var intro, fixed, last string
	n := 0
	for _, c := range strings.Split(s, ",") {
		c = strings.TrimSpace(c)
		switch {
		case strings.HasPrefix(c, ">="):
			intro = strings.TrimSpace(c[2:])
			if intro == "" {
				return nil, false
			}
		case strings.HasPrefix(c, "<="):
			last = strings.TrimSpace(c[2:])
			if last == "" {
				return nil, false
			}
		case strings.HasPrefix(c, "<"):
			fixed = strings.TrimSpace(c[1:])
			if fixed == "" {
				return nil, false
			}
		case strings.HasPrefix(c, "="):
			v := strings.TrimSpace(c[1:])
			if v == "" {
				return nil, false
			}
			intro, last = v, v
		default:
			return nil, false
		}
		n++
	}
	if n == 0 {
		return nil, false
	}
	if intro == "" {
		intro = "0"
	}
	ev := []recordEvent{{Introduced: intro}}
	if fixed != "" {
		ev = append(ev, recordEvent{Fixed: fixed})
	}
	if last != "" {
		ev = append(ev, recordEvent{LastAffected: last})
	}
	return ev, true
}

// isOSVRange reports whether s uses the OSV encoding of internal/source/osv
// ("introduced=1.0,fixed=1.2") rather than the GHSA one.
func isOSVRange(s string) bool {
	for _, p := range []string{"introduced=", "fixed=", "lastAffected=", "limit="} {
		if strings.HasPrefix(strings.TrimSpace(s), p) {
			return true
		}
	}
	return false
}

// parseOSVRange reads one OSV-encoded interval, the form addRange in
// internal/source/osv writes: comma separated key=value pairs with keys
// introduced, fixed, lastAffected and limit. A limit only caps the walk of the
// Engine, so it is dropped. It reports false for an unknown key, an empty
// value or an interval with no introduced, fixed or lastAffected bound.
func parseOSVRange(s string) ([]recordEvent, bool) {
	var intro, fixed, last string
	for _, c := range strings.Split(s, ",") {
		k, v, ok := strings.Cut(strings.TrimSpace(c), "=")
		v = strings.TrimSpace(v)
		if !ok || v == "" {
			return nil, false
		}
		switch k {
		case "introduced":
			intro = v
		case "fixed":
			fixed = v
		case "lastAffected":
			last = v
		case "limit":
		default:
			return nil, false
		}
	}
	if intro == "" && fixed == "" && last == "" {
		return nil, false
	}
	if intro == "" {
		intro = "0"
	}
	ev := []recordEvent{{Introduced: intro}}
	if fixed != "" {
		ev = append(ev, recordEvent{Fixed: fixed})
	}
	if last != "" {
		ev = append(ev, recordEvent{LastAffected: last})
	}
	return ev, true
}

// affectedVersions returns the exact affected versions of one row, or nil.
func affectedVersions(r Row) []string {
	var out []string
	for _, v := range strList(r["affectedVersions"]) {
		if v = strings.TrimSpace(v); v != "" {
			out = append(out, v)
		}
	}
	return out
}

// affectedRanges builds the ECOSYSTEM ranges of one row: one per parsed
// affectedRanges entry; else the scalar introduced/fixed/lastAffected when
// they describe a bound; else, when the row lists exact versions, no range
// (the versions alone decide); else all versions.
func affectedRanges(r Row) []recordRange {
	out := []recordRange{}
	for _, s := range strList(r["affectedRanges"]) {
		if ev, ok := parseAffectedRange(s); ok {
			out = append(out, recordRange{Type: "ECOSYSTEM", Events: ev})
		}
	}
	if len(out) > 0 {
		return out
	}
	hasBound := strings.TrimSpace(str(r["introduced"])) != "" || strings.TrimSpace(str(r["fixed"])) != "" ||
		strings.TrimSpace(str(r["lastAffected"])) != ""
	if !hasBound && len(affectedVersions(r)) > 0 {
		return out
	}
	intro := firstNonEmpty(str(r["introduced"]), "0")
	fixed, last := strings.TrimSpace(str(r["fixed"])), str(r["lastAffected"])
	if strings.Contains(fixed, ",") { // several fixed versions: not one range
		fixed = ""
	}
	ev := []recordEvent{{Introduced: intro}}
	if fixed != "" {
		ev = append(ev, recordEvent{Fixed: fixed})
	}
	if last != "" {
		ev = append(ev, recordEvent{LastAffected: last})
	}
	if fixed == "" && last == "" {
		ev = []recordEvent{{Introduced: "0"}}
	}
	return []recordRange{{Type: "ECOSYSTEM", Events: ev}}
}

// purlTypeName reads the type and name from a canonical purl key (no version).
func purlTypeName(key string) (typ, name string) {
	k := strings.TrimPrefix(key, "pkg:")
	typ, rest, _ := strings.Cut(k, "/")
	return typ, rest
}

func str(v any) string {
	s, _ := v.(string)
	return s
}

func firstNonEmpty(l ...string) string {
	for _, s := range l {
		if s != "" {
			return s
		}
	}
	return ""
}

func strList(v any) []string {
	out := []string{}
	switch l := v.(type) {
	case []string:
		for _, s := range l {
			if s != "" {
				out = append(out, s)
			}
		}
	case []any:
		for _, x := range l {
			if s, ok := x.(string); ok && s != "" {
				out = append(out, s)
			}
		}
	}
	return out
}

func num(v any) (float64, bool) {
	switch n := v.(type) {
	case float64:
		return n, true
	case float32:
		return float64(n), true
	case int64:
		return float64(n), true
	case int:
		return float64(n), true
	}
	return 0, false
}

// withdrawn returns the first withdrawn timestamp as RFC 3339, or "".
func withdrawn(vs ...any) string {
	for _, v := range vs {
		switch t := v.(type) {
		case time.Time:
			return t.UTC().Format(time.RFC3339)
		case string:
			if p, err := time.Parse(time.RFC3339Nano, t); err == nil {
				return p.UTC().Format(time.RFC3339)
			}
		}
	}
	return ""
}

func cutChars(s string, n int) string {
	if utf8.RuneCountInString(s) <= n {
		return s
	}
	return string([]rune(s)[:n])
}

const (
	batchBodyMax  = 2 << 20
	batchQueryMax = 1000
	batchPurlMax  = 1024
)

type batchRequest struct {
	Queries []json.RawMessage `json:"queries"`
}

type batchQuery struct {
	Purl      any `json:"purl"`
	PageToken any `json:"page_token"`
}

// batchPlan is one query after validation. status is "" while the query needs
// a store lookup.
type batchPlan struct {
	purl, key, after, status string
}

type batchItem struct{ key, after string }

// batch answers POST /advisories/batch in the format of the bellu-scan Engine.
func (e *Entities) batch(w http.ResponseWriter, r *http.Request) {
	if e.s.maxPhase(r.Context()) < 2 {
		e.s.notFound(w, r)
		return
	}
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, batchBodyMax))
	if err != nil {
		var mb *http.MaxBytesError
		if errors.As(err, &mb) {
			e.s.WriteError(w, r, http.StatusRequestEntityTooLarge, ErrorBody{Code: "payload_too_large", Message: "the request body exceeds 2 MiB"})
			return
		}
		e.batchBad(w, r, "the request body could not be read")
		return
	}
	var req batchRequest
	if json.Unmarshal(body, &req) != nil || req.Queries == nil {
		e.batchBad(w, r, `the body must be a JSON object with a "queries" array`)
		return
	}
	if len(req.Queries) > batchQueryMax {
		e.s.WriteError(w, r, http.StatusRequestEntityTooLarge, ErrorBody{Code: "too_many_purls", Message: "a batch holds at most 1000 queries"})
		return
	}
	now := e.s.cfg.Now()
	plans := make([]batchPlan, len(req.Queries))
	for i, raw := range req.Queries {
		var q batchQuery
		if json.Unmarshal(raw, &q) != nil {
			e.batchBad(w, r, "every query must be a JSON object")
			return
		}
		purl, ok := q.Purl.(string)
		if !ok || purl == "" || len(purl) > batchPurlMax {
			e.batchBad(w, r, `every query needs a non-empty string "purl"`)
			return
		}
		plans[i] = e.planQuery(purl, q.PageToken, now)
	}

	results, err := e.runBatch(r.Context(), plans, now)
	if err != nil {
		e.s.WriteGraphError(w, r, err)
		return
	}
	writeRaw(w, http.StatusOK, batchResponse{Schema: 1, Results: results})
}

func (e *Entities) batchBad(w http.ResponseWriter, r *http.Request, msg string) {
	e.s.WriteError(w, r, http.StatusBadRequest, ErrorBody{Code: "bad_request", Message: msg})
}

// planQuery resolves the lookup key and the page token of one query.
func (e *Entities) planQuery(purl string, token any, now time.Time) batchPlan {
	p := batchPlan{purl: purl}
	k, err := resolve.Package(purl)
	switch {
	case err == nil:
		p.key = k.Value
	case resolve.PackageTypeUnsupported(err):
		p.status = "not_covered"
		return p
	default:
		p.status = "error"
		return p
	}
	switch t := token.(type) {
	case nil:
	case string:
		after, err := batchAfter(e.secret, t, p.key, now)
		if err != nil {
			p.status = "error"
			return p
		}
		p.after = after
	default:
		p.status = "error"
	}
	return p
}

// runBatch reads the packages in chunks under the batch time budget and builds
// one result per plan, in order. It returns an error only when every chunk
// failed.
func (e *Entities) runBatch(ctx context.Context, plans []batchPlan, now time.Time) ([]batchResult, error) {
	var items []batchItem
	seen := map[batchItem]bool{}
	for _, p := range plans {
		if p.status != "" {
			continue
		}
		it := batchItem{p.key, p.after}
		if !seen[it] {
			seen[it] = true
			items = append(items, it)
		}
	}

	rowsOf := map[batchItem][]Row{}
	failed := map[batchItem]bool{}
	var firstErr error
	chunks, failedChunks := 0, 0
	bctx, cancel := context.WithTimeout(ctx, e.s.cfg.BatchTimeout)
	defer cancel()
	for start := 0; start < len(items); start += batchChunk {
		chunk := items[start:min(start+batchChunk, len(items))]
		chunks++
		var rows []Row
		err := bctx.Err()
		if err == nil {
			params := make([]any, len(chunk))
			for i, it := range chunk {
				params[i] = map[string]any{"purl": it.key, "after": it.after}
			}
			qctx, qcancel := context.WithTimeout(bctx, e.s.cfg.QueryTimeout)
			rows, err = e.q(qctx, cypherAdvisoriesByPackages, map[string]any{"items": params, "limit": batchQueryLimit})
			qcancel()
		}
		if err != nil {
			failedChunks++
			if firstErr == nil {
				firstErr = err
			}
			for _, it := range chunk {
				failed[it] = true
			}
			continue
		}
		for _, row := range rows {
			p, _ := row["purl"].(string)
			a, _ := row["after"].(string)
			it := batchItem{p, a}
			rowsOf[it] = append(rowsOf[it], row)
		}
	}
	if chunks > 0 && failedChunks == chunks {
		return nil, firstErr
	}

	budget := newBatchBudget()
	out := make([]batchResult, len(plans))
	for i, p := range plans {
		switch {
		case p.status != "":
			out[i] = batchResult{Purl: p.purl, Status: p.status, Advisories: []advisoryRecord{}}
		case failed[batchItem{p.key, p.after}]:
			out[i] = batchResult{Purl: p.purl, Status: "error", Advisories: []advisoryRecord{}}
		default:
			out[i] = buildBatchResult(e.secret, p.purl, p.key, p.after, rowsOf[batchItem{p.key, p.after}], budget, now)
		}
	}
	return out, nil
}
