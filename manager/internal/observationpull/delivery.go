package observationpull

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"encoding/base64"
	"encoding/json"
	"errors"
	"regexp"
	"time"
	"unicode/utf8"

	"github.com/MTG-Thomas/beacon/manager/internal/fleet"
)

var (
	fieldName   = regexp.MustCompile(`^[a-z][a-z0-9_]*$`)
	signature   = regexp.MustCompile(`^sha256=[0-9a-f]{64}$`)
	eventID     = regexp.MustCompile(`^evt-[A-Za-z0-9_-]{1,128}$`)
	errDelivery = errors.New("invalid or expired delivery")
)

type delivery struct {
	run, signature string
	body           []byte
}

// Read a single JSON object with exact, unique keys. Each envelope below
// checks the number and identity of required fields. Only the outer platform
// response can also carry Bifrost's execution metadata.
type object map[string]json.RawMessage

func parse(raw []byte) object {
	if !utf8.Valid(raw) || !json.Valid(raw) {
		return nil
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	if tok, err := dec.Token(); err != nil || tok != json.Delim('{') {
		return nil
	}
	fields := object{}
	for dec.More() {
		tok, err := dec.Token()
		name, ok := tok.(string)
		if err != nil || !ok || !fieldName.MatchString(name) || fields[name] != nil {
			return nil
		}
		var value json.RawMessage
		if dec.Decode(&value) != nil {
			return nil
		}
		fields[name] = value
	}
	return fields
}

func (o object) text(name string) string {
	var v string
	if json.Unmarshal(o[name], &v) != nil {
		return ""
	}
	return v
}

// DecodeString accepts line breaks. Require a canonical standard base64
// encoding, including padding and zero unused bits.
func decode64(s string) []byte {
	b, err := base64.StdEncoding.DecodeString(s)
	if err != nil || base64.StdEncoding.EncodeToString(b) != s {
		return nil
	}
	return b
}

func openDelivery(raw []byte, site string, key []byte, now time.Time) (*delivery, error) {
	response := parse(raw)
	if response.text("status") != "Success" || len(key) != 32 {
		return nil, errDelivery
	}
	if e := string(response["error"]); e != "" && e != "null" && e != `""` {
		return nil, errDelivery
	}
	result := parse(response["result"])
	if string(result["version"]) != "1" {
		return nil, errDelivery
	}
	if len(result) == 2 && string(result["empty"]) == "true" {
		return nil, nil
	}
	if len(result) != 3 {
		return nil, errDelivery
	}

	nonce := decode64(result.text("nonce"))
	encrypted := decode64(result.text("ciphertext"))
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, errDelivery
	}
	aead, err := cipher.NewGCM(block)
	if err != nil || len(nonce) != aead.NonceSize() || len(encrypted) < aead.Overhead() {
		return nil, errDelivery
	}
	plain, err := aead.Open(nil, nonce, encrypted, []byte("beacon.delivery/v1\n"+site))
	if err != nil {
		return nil, errDelivery
	}
	fields := parse(plain)
	if len(fields) != 4 || fields.text("site") != site {
		return nil, errDelivery
	}
	d := &delivery{run: fields.text("run"), signature: fields.text("signature"), body: decode64(fields.text("body"))}
	if !validID(d.run) || !signature.MatchString(d.signature) || !fleet.ValidDelivery(d.body, now) {
		return nil, errDelivery
	}
	return d, nil
}

func receipt(raw []byte) (*fleet.Receipt, error) {
	fields := parse(raw)
	event := fields.text("event_id")
	duplicate := string(fields["duplicate"])
	// A live refresh can store a newer reading before this one is delivered.
	if len(fields) == 3 && string(fields["superseded"]) == "true" && event == "" && duplicate == "false" {
		return &fleet.Receipt{Superseded: true}, nil
	}
	if len(fields) != 2 || !eventID.MatchString(event) || (duplicate != "true" && duplicate != "false") {
		return nil, errors.New("unverified manager receipt")
	}
	return &fleet.Receipt{EventID: event, Duplicate: duplicate == "true"}, nil
}
