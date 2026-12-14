// Package logging builds open-approval's structured JSON logger.
//
// Only allowlisted attribute keys are ever written. Anything else (a token,
// an Authorization header, a cookie, a preview value, a Policy subject) is
// dropped, even if a caller logs it by mistake. Logs are not the audit trail.
package logging

import (
	"io"
	"log/slog"
)

var allowed = map[string]bool{
	slog.TimeKey: true, slog.LevelKey: true, slog.MessageKey: true,
	"component":           true,
	"request_id":          true,
	"listener":            true,
	"addr":                true,
	"method":              true,
	"route":               true,
	"status":              true,
	"duration_ms":         true,
	"integration":         true,
	"tenant":              true,
	"runtime_id":          true,
	"approval_request_id": true,
	"code":                true,
	"error":               true,
	"file":                true,
	"count":               true,
	"seq":                 true,
	"hash":                true,
	// A Channel's name, a message's attempt, a leader lock's name and why
	// linking failed.
	"channel": true,
	"attempt": true,
	"lock":    true,
	"reason":  true,
}

// New returns a JSON logger writing to w at the given level.
func New(w io.Writer, level slog.Level) *slog.Logger {
	return slog.New(slog.NewJSONHandler(w, &slog.HandlerOptions{
		Level: level,
		ReplaceAttr: func(groups []string, a slog.Attr) slog.Attr {
			if len(groups) > 0 || !allowed[a.Key] || a.Value.Kind() == slog.KindGroup {
				return slog.Attr{}
			}
			return a
		},
	}))
}
