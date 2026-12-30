package model

import (
	"time"

	"github.com/peakedshout/Nexxara-core/pkg/misc/logger"
)

// LogEntry is a structured log record returned by /api/v1/logs and /api/v1/instances/{path}/logs.
type LogEntry = logger.Entry

// LogQuery specifies filtering and tailing parameters for structured log queries.
type LogQuery struct {
	Tail      int       `json:"tail,omitempty"`
	AfterSeq  uint64    `json:"afterSeq,omitempty"`
	Level     string    `json:"level,omitempty"`
	Component string    `json:"component,omitempty"`
	Search    string    `json:"search,omitempty"`
	Since     time.Time `json:"since,omitempty"`
}

// ToLoggerQuery converts a model.LogQuery into a logger.Query.
func (q LogQuery) ToLoggerQuery() logger.Query {
	return logger.Query{
		Tail:      q.Tail,
		AfterSeq:  q.AfterSeq,
		Level:     q.Level,
		Component: q.Component,
		Search:    q.Search,
		Since:     q.Since,
	}
}

// LogSnapshot is the structured JSON payload returned by synchronous log snapshot APIs.
type LogSnapshot struct {
	Source        string     `json:"source"`
	Entries       []LogEntry `json:"entries"`
	TotalBuffered int        `json:"totalBuffered"`
	Capacity      int        `json:"capacity"`
	Dropped       uint64     `json:"dropped"`
	NextSeq       uint64     `json:"nextSeq"`
	Truncated     bool       `json:"truncated,omitempty"`
}
