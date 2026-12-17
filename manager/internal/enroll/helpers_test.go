package enroll

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
)

// UpsertNetworkForTest seeds one network in tests.
func (m *MemoryStore) UpsertNetworkForTest(t *testing.T, id, name, org string) error {
	t.Helper()
	return m.UpsertNetwork(context.Background(), Network{ID: id, Name: name, OrgID: org})
}

func ctxBG() context.Context { return context.Background() }

func decodeJSONBody(resp *http.Response, v any) error {
	defer resp.Body.Close()
	return json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(v)
}

func readAllBounded(t *testing.T, resp *http.Response) []byte {
	t.Helper()
	defer resp.Body.Close()
	b, err := io.ReadAll(io.LimitReader(resp.Body, (1<<20)+1))
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func sha256Hex(b []byte) string {
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

func decodeParams(t *testing.T, rec *httptest.ResponseRecorder) url.Values {
	t.Helper()
	var body struct {
		Parameters string `json:"parameters"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
		t.Fatal(err)
	}
	q, err := url.ParseQuery(body.Parameters)
	if err != nil {
		t.Fatal(err)
	}
	return q
}

func tamperSig(token string) string {
	dot := strings.LastIndexByte(token, '.')
	if dot < 0 || dot+1 >= len(token) {
		return token + "x"
	}
	rep := byte('A')
	if token[dot+1] == 'A' {
		rep = 'B'
	}
	return token[:dot+1] + string(rep) + token[dot+2:]
}
