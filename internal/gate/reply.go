package gate

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"mime"
	"net/http"
)

// errReplyTooLarge is a server's reply cut off at maxResponseBytes.
var errReplyTooLarge = errors.New("the MCP server's answer is too large")

// readReply reads a server's reply to request id, copying it to w as it
// arrives, and returns the response itself, nil if none came. A JSON body
// is read whole; an event stream only up to the event that answers id, so
// a stream the server keeps open doesn't hold the call. With no id (a
// notification, or the end of a session), the body is copied as it is.
// Either way at most maxResponseBytes are read.
func readReply(res *http.Response, id json.RawMessage, w io.Writer) ([]byte, error) {
	body := &limitedReader{r: res.Body, left: maxResponseBytes}
	media, _, _ := mime.ParseMediaType(res.Header.Get("Content-Type"))
	if id == nil || media != "text/event-stream" {
		data, err := io.ReadAll(body)
		if err != nil {
			return nil, err
		}
		if _, err := w.Write(data); err != nil {
			return nil, err
		}
		if id != nil && answers(data, id) {
			return data, nil
		}
		return nil, nil
	}
	lines := bufio.NewReader(body)
	var event [][]byte
	for {
		line, err := lines.ReadBytes('\n')
		if len(line) > 0 {
			if _, werr := w.Write(line); werr != nil {
				return nil, werr
			}
		}
		content := bytes.TrimRight(line, "\r\n")
		if d, ok := bytes.CutPrefix(content, []byte("data:")); ok {
			event = append(event, bytes.TrimPrefix(d, []byte(" ")))
		} else if len(content) == 0 && len(event) > 0 {
			if msg := bytes.Join(event, []byte("\n")); answers(msg, id) {
				return msg, nil
			}
			event = nil
		}
		if errors.Is(err, io.EOF) {
			return nil, nil
		}
		if err != nil {
			return nil, err
		}
	}
}

// answers reports whether msg is a JSON-RPC response to request id.
func answers(msg []byte, id json.RawMessage) bool {
	var res struct {
		ID     json.RawMessage `json:"id"`
		Method string          `json:"method"`
	}
	return json.Unmarshal(msg, &res) == nil && res.Method == "" && sameID(res.ID, id)
}

// sameID compares JSON-RPC ids as values: "a\u0062" is "ab". Numbers are
// compared as written, never through a float.
func sameID(a, b json.RawMessage) bool {
	var as, bs string
	if json.Unmarshal(a, &as) == nil && json.Unmarshal(b, &bs) == nil {
		return as == bs
	}
	return bytes.Equal(bytes.TrimSpace(a), bytes.TrimSpace(b))
}

// limitedReader fails, rather than ends, once more than left bytes come.
type limitedReader struct {
	r    io.Reader
	left int64
}

func (l *limitedReader) Read(p []byte) (int, error) {
	if l.left <= 0 {
		var one [1]byte
		n, err := l.r.Read(one[:])
		if n > 0 {
			return 0, errReplyTooLarge
		}
		return 0, err
	}
	if int64(len(p)) > l.left {
		p = p[:l.left]
	}
	n, err := l.r.Read(p)
	l.left -= int64(n)
	return n, err
}
