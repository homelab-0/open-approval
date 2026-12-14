package audit

import (
	"bufio"
	"context"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"

	"github.com/homelab-0/open-approval/internal/store/db"
)

// AnchorMessage is the message of the service log line that anchors a
// Tenant's chain head outside the database (ADR-0004).
const AnchorMessage = "audit anchor"

// Anchor is a chain head as the service logged it.
type Anchor struct {
	Tenant string
	Seq    int64
	Hash   []byte
}

// LogAnchors logs every Tenant's chain head as it stands now.
func LogAnchors(ctx context.Context, q *db.Queries, log *slog.Logger) error {
	tenants, err := q.AuditTenants(ctx)
	if err != nil {
		return err
	}
	for _, tenant := range tenants {
		h, err := q.AuditChainHead(ctx, tenant)
		if err != nil {
			return err
		}
		log.Info(AnchorMessage, "tenant", tenant, "seq", h.Seq, "hash", hex.EncodeToString(h.Hash))
	}
	return nil
}

// ReadAnchors reads the anchors from a service log, skipping every other
// line.
func ReadAnchors(r io.Reader) ([]Anchor, error) {
	var anchors []Anchor
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 64*1024), 1024*1024)
	for sc.Scan() {
		var msg struct {
			Msg string `json:"msg"`
		}
		if json.Unmarshal(sc.Bytes(), &msg) != nil || msg.Msg != AnchorMessage {
			continue
		}
		var line struct {
			Tenant string `json:"tenant"`
			Seq    int64  `json:"seq"`
			Hash   string `json:"hash"`
		}
		err := json.Unmarshal(sc.Bytes(), &line)
		hash, hexErr := hex.DecodeString(line.Hash)
		if err != nil || hexErr != nil || len(hash) != 32 || line.Tenant == "" || line.Seq < 1 {
			return nil, fmt.Errorf("a malformed anchor: %s", sc.Text())
		}
		anchors = append(anchors, Anchor{Tenant: line.Tenant, Seq: line.Seq, Hash: hash})
	}
	return anchors, sc.Err()
}
