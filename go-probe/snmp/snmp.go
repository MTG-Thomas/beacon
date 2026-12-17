// Package snmp implements one read-only SNMPv2c poll.
//
// Poll contract:
//
//   - Exactly the four system OIDs first (sysDescr, sysObjectID,
//     sysUpTime, sysName), single GET, no walk, no range scan, no SET.
//   - Explicit target plus caller-assigned stable target-id in,
//     typed Observation out.
//   - Community from the environment, never in output or errors.
//   - Bounded timeouts, connected UDP (rejects off-peer datagrams),
//     strict response validation (peer/envelope/request-id/types/
//     completeness), truncated/trailing packets rejected.
//
// Standard library only.
package snmp

import (
	"crypto/rand"
	"encoding/binary"
	"errors"
	"math/big"
	"net"
	"os"
	"strconv"
	"strings"
	"time"
)

// System OIDs polled first. Order is frozen: the request binds them in
// this order and the response is validated against the same set.
const (
	OIDDescr    = "1.3.6.1.2.1.1.1.0"
	OIDObjectID = "1.3.6.1.2.1.1.2.0"
	OIDUptime   = "1.3.6.1.2.1.1.3.0"
	OIDName     = "1.3.6.1.2.1.1.5.0"
)

// BER tags used by this worker.
const (
	tagInteger     = 2
	tagOctetString = 4
	tagNull        = 5
	tagOID         = 6
	tagSequence    = 48
	tagGetRequest  = 160
	tagGetResponse = 162
	tagTimeTicks   = 67
)

// MaxCommunityLen bounds one community string. Communities are short
// secrets; anything larger is rejected before it reaches the wire.
const MaxCommunityLen = 256

// DefaultEnvKey names the community variable used unless the caller selects another.
const DefaultEnvKey = "BEACON_SNMP_COMMUNITY"

// Fields holds the four validated system values.
type Fields struct {
	Description string `json:"description"`
	ObjectID    string `json:"object_id"`
	UptimeTicks uint32 `json:"uptime_ticks"`
	Name        string `json:"name"`
}

// Observation is one typed poll result. It carries no secret.
type Observation struct {
	SchemaVersion int       `json:"schema_version"`
	TargetID      string    `json:"target_id"`
	Target        string    `json:"target"`
	ObservedAt    time.Time `json:"observed_at"`
	Protocol      string    `json:"protocol"`
	Fields        Fields    `json:"fields"`
}

// orderedOIDs freezes request/response order.
var orderedOIDs = []string{OIDDescr, OIDObjectID, OIDUptime, OIDName}

// expectedTag maps each OID to its wire tag.
var expectedTag = map[string]byte{
	OIDDescr:    tagOctetString,
	OIDObjectID: tagOID,
	OIDUptime:   tagTimeTicks,
	OIDName:     tagOctetString,
}

// fieldName maps each OID to its Fields member for error-free reporting.
func fieldName(oid string) string {
	switch oid {
	case OIDDescr:
		return "description"
	case OIDObjectID:
		return "object_id"
	case OIDUptime:
		return "uptime_ticks"
	case OIDName:
		return "name"
	default:
		return ""
	}
}

// CommunityFromEnv reads one community secret from key (DefaultEnvKey when
// empty). The value is returned but never included in errors.
func CommunityFromEnv(key string) (string, error) {
	if key == "" {
		key = DefaultEnvKey
	}
	v := os.Getenv(key)
	if v == "" || len(v) > MaxCommunityLen {
		return "", errors.New("snmp: community is required")
	}
	return v, nil
}

// TLV encodes one BER type-length-value with a single-byte tag.
func tlv(tag byte, value []byte) []byte {
	out := []byte{tag}
	n := len(value)
	if n < 128 {
		out = append(out, byte(n))
	} else {
		var lb [8]byte
		w := 0
		tmp := n
		for tmp > 0 {
			w++
			tmp >>= 8
		}
		binary.BigEndian.PutUint64(lb[:], uint64(n))
		out = append(out, byte(0x80|w))
		out = append(out, lb[8-w:]...)
	}
	return append(out, value...)
}

// base128 encodes one OID arc set per X.690.
func base128(n uint64) []byte {
	if n < 128 {
		return []byte{byte(n)}
	}
	var tmp [10]byte
	i := len(tmp)
	tmp[i-1] = byte(n & 0x7f)
	n >>= 7
	i--
	for n > 0 {
		tmp[i-1] = byte(n&0x7f) | 0x80
		n >>= 7
		i--
	}
	return append([]byte(nil), tmp[i:]...)
}

// EncodeOID encodes a dotted OID.
func EncodeOID(oid string) ([]byte, error) {
	parts := strings.Split(oid, ".")
	if len(parts) < 2 {
		return nil, errors.New("snmp: invalid OID")
	}
	arcs := make([]uint64, 0, len(parts))
	for _, p := range parts {
		if p == "" {
			return nil, errors.New("snmp: invalid OID")
		}
		v, err := strconv.ParseUint(p, 10, 64)
		if err != nil {
			return nil, errors.New("snmp: invalid OID")
		}
		arcs = append(arcs, v)
	}
	if arcs[0] > 2 {
		return nil, errors.New("snmp: invalid OID")
	}
	if arcs[0] < 2 && arcs[1] >= 40 {
		return nil, errors.New("snmp: invalid OID")
	}
	out := base128(40*arcs[0] + arcs[1])
	for _, a := range arcs[2:] {
		out = append(out, base128(a)...)
	}
	return out, nil
}

// DecodeOID decodes BER OID content bytes to dotted form.
func DecodeOID(b []byte) (string, error) {
	if len(b) == 0 || b[len(b)-1]&0x80 != 0 {
		return "", errors.New("snmp: incomplete OID")
	}
	var arcs []uint64
	var num uint64
	for _, c := range b {
		num = (num << 7) | uint64(c&0x7f)
		if num > 1<<63 {
			return "", errors.New("snmp: oversized OID arc")
		}
		if c&0x80 == 0 {
			arcs = append(arcs, num)
			num = 0
		}
	}
	if len(arcs) == 0 {
		return "", errors.New("snmp: incomplete OID")
	}
	first := arcs[0] / 40
	if first > 2 {
		first = 2
	}
	out := []string{strconv.FormatUint(first, 10), strconv.FormatUint(arcs[0]-first*40, 10)}
	for _, a := range arcs[1:] {
		out = append(out, strconv.FormatUint(a, 10))
	}
	return strings.Join(out, "."), nil
}

// tlvItem is one decoded TLV.
type tlvItem struct {
	Tag   byte
	Value []byte
}

// readTLV decodes one TLV at offset.
func readTLV(data []byte, offset int) (tlvItem, int, error) {
	if offset+2 > len(data) {
		return tlvItem{}, 0, errors.New("snmp: truncated BER header")
	}
	tag := data[offset]
	length := int(data[offset+1])
	offset += 2
	if length&0x80 != 0 {
		count := length & 0x7f
		if count < 1 || count > 4 || offset+count > len(data) {
			return tlvItem{}, 0, errors.New("snmp: invalid BER length")
		}
		length = 0
		for _, c := range data[offset : offset+count] {
			length = (length << 8) | int(c)
		}
		offset += count
	}
	end := offset + length
	if end > len(data) {
		return tlvItem{}, 0, errors.New("snmp: truncated BER value")
	}
	return tlvItem{Tag: tag, Value: data[offset:end]}, end, nil
}

// items splits concatenated TLVs.
func items(data []byte) ([]tlvItem, error) {
	var out []tlvItem
	off := 0
	for off < len(data) {
		it, next, err := readTLV(data, off)
		if err != nil {
			return nil, err
		}
		out = append(out, it)
		off = next
	}
	return out, nil
}

// parseInteger decodes a BER INTEGER (1..8 bytes, signed).
func parseInteger(it tlvItem) (int64, error) {
	if it.Tag != tagInteger || len(it.Value) < 1 || len(it.Value) > 8 {
		return 0, errors.New("snmp: invalid integer")
	}
	v := int64(0)
	if it.Value[0]&0x80 != 0 {
		v = -1
	}
	for _, b := range it.Value {
		v = (v << 8) | int64(b)
	}
	return v, nil
}

// BuildRequest encodes one SNMPv2c GET for the four system OIDs.
func BuildRequest(community string, requestID uint32) ([]byte, error) {
	if community == "" || len(community) > MaxCommunityLen {
		return nil, errors.New("snmp: community is required")
	}
	if requestID == 0 || requestID > 0x7ffffffe {
		return nil, errors.New("snmp: invalid request ID")
	}
	var bindings []byte
	for _, oid := range orderedOIDs {
		enc, err := EncodeOID(oid)
		if err != nil {
			return nil, err
		}
		bindings = append(bindings, tlv(tagSequence, append(tlv(tagOID, enc), tlv(tagNull, nil)...))...)
	}
	var idBytes [4]byte
	binary.BigEndian.PutUint32(idBytes[:], requestID)
	pduBytes := append(tlv(tagInteger, idBytes[:]), tlv(tagInteger, []byte{0})...)
	pduBytes = append(pduBytes, tlv(tagInteger, []byte{0})...)
	pduBytes = append(pduBytes, tlv(tagSequence, bindings)...)
	msg := append(tlv(tagInteger, []byte{1}), tlv(tagOctetString, []byte(community))...)
	msg = append(msg, tlv(tagGetRequest, pduBytes)...)
	return tlv(tagSequence, msg), nil
}

// ParseResponse validates one GET response against community/requestID and
// returns the four typed fields.
func ParseResponse(data []byte, community string, requestID uint32) (Fields, error) {
	var zero Fields
	if community == "" || len(community) > MaxCommunityLen {
		return zero, errors.New("snmp: community is required")
	}
	if requestID == 0 || requestID > 0x7ffffffe {
		return zero, errors.New("snmp: invalid request ID")
	}
	top, end, err := readTLV(data, 0)
	if err != nil {
		return zero, err
	}
	if top.Tag != tagSequence || end != len(data) {
		return zero, errors.New("snmp: invalid SNMP envelope")
	}
	env, err := items(top.Value)
	if err != nil {
		return zero, err
	}
	if len(env) != 3 {
		return zero, errors.New("snmp: unexpected SNMP response envelope")
	}
	ver, err := parseInteger(env[0])
	if err != nil || ver != 1 {
		return zero, errors.New("snmp: unexpected SNMP response envelope")
	}
	if env[1].Tag != tagOctetString || string(env[1].Value) != community {
		return zero, errors.New("snmp: unexpected SNMP response envelope")
	}
	if env[2].Tag != tagGetResponse {
		return zero, errors.New("snmp: unexpected SNMP response envelope")
	}
	pdu, err := items(env[2].Value)
	if err != nil {
		return zero, err
	}
	if len(pdu) != 4 {
		return zero, errors.New("snmp: unexpected SNMP response envelope")
	}
	gotID, err := parseInteger(pdu[0])
	if err != nil || gotID != int64(requestID) {
		return zero, errors.New("snmp: unexpected SNMP request ID")
	}
	errStatus, err := parseInteger(pdu[1])
	if err != nil {
		return zero, err
	}
	errIndex, err := parseInteger(pdu[2])
	if err != nil {
		return zero, err
	}
	if errStatus != 0 || errIndex != 0 || pdu[3].Tag != tagSequence {
		return zero, errors.New("snmp: SNMP agent returned an error")
	}
	bindings, err := items(pdu[3].Value)
	if err != nil {
		return zero, err
	}
	seen := map[string]bool{}
	var f Fields
	for _, b := range bindings {
		if b.Tag != tagSequence {
			return zero, errors.New("snmp: invalid variable binding")
		}
		pair, err := items(b.Value)
		if err != nil || len(pair) != 2 || pair[0].Tag != tagOID {
			return zero, errors.New("snmp: invalid variable binding")
		}
		oid, err := DecodeOID(pair[0].Value)
		if err != nil {
			return zero, err
		}
		want, ok := expectedTag[oid]
		if !ok {
			return zero, errors.New("snmp: unexpected response OID")
		}
		val := pair[1]
		if seen[oid] || val.Tag != want {
			return zero, errors.New("snmp: duplicate, missing or incorrectly typed SNMP value")
		}
		seen[oid] = true
		switch fieldName(oid) {
		case "description":
			f.Description = string(val.Value)
		case "object_id":
			s, err := DecodeOID(val.Value)
			if err != nil {
				return zero, err
			}
			f.ObjectID = s
		case "uptime_ticks":
			if len(val.Value) < 1 || len(val.Value) > 5 {
				return zero, errors.New("snmp: invalid TimeTicks")
			}
			var v uint64
			for _, c := range val.Value {
				v = (v << 8) | uint64(c)
			}
			if v > 0xffffffff {
				return zero, errors.New("snmp: TimeTicks out of range")
			}
			f.UptimeTicks = uint32(v)
		case "name":
			f.Name = string(val.Value)
		}
	}
	if len(seen) != len(orderedOIDs) {
		return zero, errors.New("snmp: Incomplete observation")
	}
	return f, nil
}

// newRequestID draws 1..0x7ffffffe from crypto/rand.
func newRequestID() (uint32, error) {
	n, err := rand.Int(rand.Reader, big.NewInt(0x7ffffffe))
	if err != nil {
		return 0, errors.New("snmp: poll failed")
	}
	return uint32(n.Int64()) + 1, nil
}

// Collect performs one bounded unicast GET against host:port and returns a
// typed observation. Only the single resolved target is contacted; there is
// no scan, no retry storm, no SET, and no secret in the result or errors.
func Collect(host string, port int, targetID, community string, timeout time.Duration) (Observation, error) {
	var zero Observation
	if strings.TrimSpace(host) == "" || strings.TrimSpace(targetID) == "" {
		return zero, errors.New("snmp: target and target-id are required")
	}
	if community == "" || len(community) > MaxCommunityLen {
		return zero, errors.New("snmp: community is required")
	}
	if port < 1 || port > 65535 {
		return zero, errors.New("snmp: invalid port")
	}
	if timeout <= 0 || timeout > 30*time.Second {
		return zero, errors.New("snmp: invalid timeout")
	}
	reqID, err := newRequestID()
	if err != nil {
		return zero, err
	}
	pkt, err := BuildRequest(community, reqID)
	if err != nil {
		return zero, err
	}
	raddr, err := net.ResolveUDPAddr("udp", net.JoinHostPort(host, strconv.Itoa(port)))
	if err != nil {
		return zero, errors.New("snmp: poll failed")
	}
	conn, err := net.DialUDP("udp", nil, raddr)
	if err != nil {
		return zero, errors.New("snmp: poll failed")
	}
	defer conn.Close()
	deadline := time.Now().Add(timeout)
	_ = conn.SetDeadline(deadline)
	if _, err := conn.Write(pkt); err != nil {
		// Surface timeout distinctly so callers can distinguish a silent
		// agent from a malformed reply without seeing any secret.
		var nerr net.Error
		if errors.As(err, &nerr) && nerr.Timeout() {
			return zero, errors.New("snmp: poll timed out")
		}
		return zero, errors.New("snmp: poll failed")
	}
	buf := make([]byte, 65535)
	n, err := conn.Read(buf)
	if err != nil {
		var nerr net.Error
		if errors.As(err, &nerr) && nerr.Timeout() {
			return zero, errors.New("snmp: poll timed out")
		}
		return zero, errors.New("snmp: poll failed")
	}
	fields, err := ParseResponse(buf[:n], community, reqID)
	if err != nil {
		return zero, err
	}
	return Observation{
		SchemaVersion: 1,
		TargetID:      targetID,
		Target:        host,
		ObservedAt:    time.Now().UTC(),
		Protocol:      "snmpv2c",
		Fields:        fields,
	}, nil
}
