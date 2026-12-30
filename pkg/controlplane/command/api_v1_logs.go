package command

import (
	"bufio"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/peakedshout/Nexxara-core/pkg/model"
)

func parseLogQueryParams(r *http.Request) (q model.LogQuery, format string, follow bool, err error) {
	vals := r.URL.Query()
	if rawTail := strings.TrimSpace(vals.Get("tail")); rawTail != "" {
		n, perr := strconv.Atoi(rawTail)
		if perr != nil || n < 0 {
			return q, "", false, fmt.Errorf("invalid tail parameter %q", rawTail)
		}
		q.Tail = n
	}
	if rawAfter := strings.TrimSpace(vals.Get("afterSeq")); rawAfter != "" {
		n, perr := strconv.ParseUint(rawAfter, 10, 64)
		if perr != nil {
			return q, "", false, fmt.Errorf("invalid afterSeq parameter %q", rawAfter)
		}
		q.AfterSeq = n
	}
	q.Level = strings.TrimSpace(vals.Get("level"))
	q.Component = strings.TrimSpace(vals.Get("component"))
	q.Search = strings.TrimSpace(vals.Get("q"))
	if rawSince := strings.TrimSpace(vals.Get("since")); rawSince != "" {
		ts, perr := time.Parse(time.RFC3339Nano, rawSince)
		if perr != nil {
			ts, perr = time.Parse(time.RFC3339, rawSince)
			if perr != nil {
				return q, "", false, fmt.Errorf("invalid since timestamp %q (expected RFC3339)", rawSince)
			}
		}
		q.Since = ts
	}

	format = strings.ToLower(strings.TrimSpace(vals.Get("format")))
	if format == "" {
		format = "json"
	}
	if format != "json" && format != "text" {
		return q, "", false, fmt.Errorf("invalid format %q (allowed: json, text)", format)
	}

	rawFollow := strings.ToLower(strings.TrimSpace(vals.Get("follow")))
	follow = rawFollow == "true" || rawFollow == "1"
	return q, format, follow, nil
}

func writeLogSnapshotResponse(w http.ResponseWriter, snap model.LogSnapshot, format string) {
	if format == "text" {
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		w.Header().Set("Cache-Control", "no-cache")
		w.WriteHeader(http.StatusOK)
		for _, e := range snap.Entries {
			_, _ = io.WriteString(w, e.FormatText())
		}
		return
	}
	writeAPIJSON(w, http.StatusOK, snap)
}

func streamLogEntry(w http.ResponseWriter, flusher http.Flusher, enc *json.Encoder, format string, e model.LogEntry) error {
	if format == "text" {
		if _, err := io.WriteString(w, e.FormatText()); err != nil {
			return err
		}
	} else {
		if err := enc.Encode(e); err != nil {
			return err
		}
	}
	if flusher != nil {
		flusher.Flush()
	}
	return nil
}

func beginLogStreamHeaders(w http.ResponseWriter, format string) (http.Flusher, *json.Encoder) {
	flusher, _ := w.(http.Flusher)
	if format == "text" {
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	} else {
		w.Header().Set("Content-Type", "application/x-ndjson; charset=utf-8")
	}
	w.Header().Set("Cache-Control", "no-cache")
	w.WriteHeader(http.StatusOK)
	if flusher != nil {
		flusher.Flush()
	}
	var enc *json.Encoder
	if format != "text" {
		enc = json.NewEncoder(w)
	}
	return flusher, enc
}

// handleAPIv1NodeLogs serves GET /api/v1/logs (structured JSON snapshot by default;
// optional format=text and follow=true live streaming).
func (c *Cmd) handleAPIv1NodeLogs(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeAPIError(w, http.StatusMethodNotAllowed, "METHOD_NOT_ALLOWED", "expected GET", nil)
		return
	}
	q, format, follow, err := parseLogQueryParams(r)
	if err != nil {
		writeAPIError(w, http.StatusBadRequest, "INVALID_LOG_QUERY", err.Error(), nil)
		return
	}
	if !follow {
		writeLogSnapshotResponse(w, c._sdk.Logs(q), format)
		return
	}

	hist, liveCh, cleanup := c._sdk.SubscribeLogs(r.Context(), q)
	defer cleanup()

	flusher, enc := beginLogStreamHeaders(w, format)
	for _, e := range hist {
		if err := streamLogEntry(w, flusher, enc, format, e); err != nil {
			return
		}
	}
	for {
		select {
		case <-r.Context().Done():
			return
		case e, ok := <-liveCh:
			if !ok {
				return
			}
			if err := streamLogEntry(w, flusher, enc, format, e); err != nil {
				return
			}
		}
	}
}

// handleAPIv1InstanceLogs serves GET /api/v1/instances/{path}/logs (structured JSON snapshot
// by default; optional format=text and follow=true live streaming with historical replay).
func (c *Cmd) handleAPIv1InstanceLogs(w http.ResponseWriter, r *http.Request, instPath string) {
	if r.Method != http.MethodGet {
		writeAPIError(w, http.StatusMethodNotAllowed, "METHOD_NOT_ALLOWED", "expected GET", nil)
		return
	}
	q, format, follow, err := parseLogQueryParams(r)
	if err != nil {
		writeAPIError(w, http.StatusBadRequest, "INVALID_LOG_QUERY", err.Error(), nil)
		return
	}
	if !follow {
		snap, qerr := c._sdk.LinkLogQuery(instPath, q)
		if qerr != nil {
			writeAPIError(w, statusForErr(qerr), "INSTANCE_LOG_FAILED", qerr.Error(), nil)
			return
		}
		writeLogSnapshotResponse(w, *snap, format)
		return
	}

	hist, liveCh, rawStream, cleanup, serr := c._sdk.LinkLogSubscribe(r.Context(), instPath, q)
	if serr != nil {
		writeAPIError(w, statusForErr(serr), "INSTANCE_LOG_FAILED", serr.Error(), nil)
		return
	}
	defer cleanup()

	flusher, enc := beginLogStreamHeaders(w, format)
	var lastSeq uint64
	for _, e := range hist {
		lastSeq = e.Seq
		if err := streamLogEntry(w, flusher, enc, format, e); err != nil {
			return
		}
	}

	if liveCh != nil {
		for {
			select {
			case <-r.Context().Done():
				return
			case e, ok := <-liveCh:
				if !ok {
					return
				}
				if err := streamLogEntry(w, flusher, enc, format, e); err != nil {
					return
				}
			}
		}
	}

	if rawStream != nil {
		scanner := bufio.NewScanner(rawStream)
		scanner.Buffer(make([]byte, 4096), 256*1024)
		for scanner.Scan() {
			line := scanner.Text()
			if format == "text" {
				if _, werr := io.WriteString(w, line+"\n"); werr != nil {
					return
				}
				if flusher != nil {
					flusher.Flush()
				}
				continue
			}
			lastSeq++
			if err := streamLogEntry(w, flusher, enc, format, model.LogEntry{
				Seq:     lastSeq,
				Time:    time.Now().UTC(),
				Level:   "INFO",
				Message: line,
			}); err != nil {
				return
			}
		}
	}
}
