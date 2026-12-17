package netconfrpc

import (
	"encoding/xml"
	"errors"
	"fmt"
	"strings"
)

// Discovery filter namespaces. Synthetic stand-ins for the unqualified
// controller YANG; the fake peer speaks these shapes in loopback tests.
const (
	FilterSystem     = "urn:example:beacon:controller-oa-system"
	FilterInterfaces = "urn:example:beacon:controller-oa-interfaces"
	FilterNeighbors  = "urn:example:beacon:controller-oa-topology"
)

// escapeAttr escapes a message-id for an XML attribute.
func escapeAttr(s string) string {
	var b strings.Builder
	for _, r := range s {
		switch r {
		case '&':
			b.WriteString("&amp;")
		case '<':
			b.WriteString("&lt;")
		case '>':
			b.WriteString("&gt;")
		case '"':
			b.WriteString("&quot;")
		case '\'':
			b.WriteString("&apos;")
		default:
			b.WriteRune(r)
		}
	}
	return b.String()
}

func checkMessageID(id string) error {
	if id == "" {
		return errors.New("netconfrpc: message-id is empty")
	}
	if strings.Contains(id, "]]>]]>") {
		return errors.New("netconfrpc: message-id contains delimiter")
	}
	for _, r := range id {
		if r == '"' || r == '<' || r == '>' || r == '&' {
			// Escapable, but keep ids simple for digest-stable tests.
			return fmt.Errorf("netconfrpc: message-id %q contains XML metacharacter", id)
		}
		if r <= 0x1f && r != '\t' && r != '\n' && r != '\r' {
			return fmt.Errorf("netconfrpc: message-id %q contains control character", id)
		}
	}
	return nil
}

// BuildGet renders a <get> request with the given subtree filter payload
// (for example `<system xmlns="..."/>`). The filter must be non-empty and
// must not contain the 1.0 delimiter. Returned bytes exclude the delimiter;
// callers frame with EncodeNETCONF10.
func BuildGet(messageID, filter string) ([]byte, error) {
	if err := checkMessageID(messageID); err != nil {
		return nil, err
	}
	if strings.TrimSpace(filter) == "" {
		return nil, errors.New("netconfrpc: filter is empty")
	}
	if strings.Contains(filter, "]]>]]>") {
		return nil, ErrDelimiterInBody
	}
	var b strings.Builder
	b.WriteString(`<rpc message-id="`)
	b.WriteString(escapeAttr(messageID))
	b.WriteString(`" xmlns="urn:ietf:params:xml:ns:netconf:base:1.0"><get><filter type="subtree">`)
	b.WriteString(filter)
	b.WriteString(`</filter></get></rpc>`)
	return []byte(b.String()), nil
}

// BuildSystemGet renders a discovery <get> for system data.
func BuildSystemGet(messageID string) ([]byte, error) {
	return BuildGet(messageID, `<system xmlns="`+FilterSystem+`"/>`)
}

// BuildInterfacesGet renders a discovery <get> for interfaces data.
func BuildInterfacesGet(messageID string) ([]byte, error) {
	return BuildGet(messageID, `<interfaces xmlns="`+FilterInterfaces+`"/>`)
}

// BuildNeighborsGet renders a discovery <get> for neighbor/topology data.
func BuildNeighborsGet(messageID string) ([]byte, error) {
	return BuildGet(messageID, `<neighbors xmlns="`+FilterNeighbors+`"/>`)
}

// RpcError is one parsed <rpc-error>.
type RpcError struct {
	Type     string
	Tag      string
	Severity string
	Message  string
}

func (e RpcError) Error() string {
	if e.Message != "" {
		return fmt.Sprintf("netconfrpc: rpc-error %s/%s: %s", e.Tag, e.Severity, e.Message)
	}
	return fmt.Sprintf("netconfrpc: rpc-error %s/%s", e.Tag, e.Severity)
}

// SystemInfo is parsed discovery data for one managed device.
type SystemInfo struct {
	Hostname string
	Model    string
	Firmware string
	Serial   string
}

// InterfaceInfo is parsed discovery data for one interface.
type InterfaceInfo struct {
	Name        string
	MAC         string
	Status      string
	Description string
}

// NeighborInfo is parsed discovery data for one LLDP/topology neighbor.
type NeighborInfo struct {
	LocalPort    string
	RemoteDevice string
	RemotePort   string
}

// DeviceData aggregates the data section of one <rpc-reply>.
type DeviceData struct {
	System     *SystemInfo
	Interfaces []InterfaceInfo
	Neighbors  []NeighborInfo
}

// Reply is one parsed <rpc-reply>.
type Reply struct {
	MessageID string
	OK        bool
	Data      DeviceData
	Errors    []RpcError
}

// Err returns the first rpc-error in the reply, or nil when the reply
// carries none. An ok reply and a data reply both return nil; callers
// writing with edit-config additionally require OK (see DirectSession).
func (r Reply) Err() error {
	if len(r.Errors) == 0 {
		return nil
	}
	return r.Errors[0]
}

type rpcErrorWire struct {
	Type     string `xml:"error-type"`
	Tag      string `xml:"error-tag"`
	Severity string `xml:"error-severity"`
	Message  string `xml:"error-message"`
}

type systemWire struct {
	Hostname  string `xml:"hostname"`
	HostAlt   string `xml:"host-name"`
	Model     string `xml:"model"`
	Firmware  string `xml:"firmware"`
	FWAlt     string `xml:"firmware-version"`
	Serial    string `xml:"serial"`
	SerialAlt string `xml:"serial-number"`
}

type interfaceWire struct {
	Name        string `xml:"name"`
	IfName      string `xml:"if-name"`
	Description string `xml:"description"`
	MAC         string `xml:"mac"`
	Phys        string `xml:"phys-address"`
	PhysAlt     string `xml:"physical-address"`
	Status      string `xml:"status"`
	Oper        string `xml:"oper-status"`
	OperAlt     string `xml:"operational-status"`
	Enabled     string `xml:"enabled"`
	AdminAlt    string `xml:"admin-status"`
}

type interfacesWire struct {
	Ifaces []interfaceWire `xml:"interface"`
}

type neighborWire struct {
	LocalPort  string `xml:"local-port"`
	LocalIf    string `xml:"local-interface"`
	RemoteDev  string `xml:"remote-device"`
	RemoteSys  string `xml:"remote-system-name"`
	RemotePort string `xml:"remote-port"`
	RemoteIf   string `xml:"remote-interface"`
}

type neighborsWire struct {
	Entries []neighborWire `xml:"neighbor"`
}

type dataWrapper struct {
	XMLName    xml.Name        `xml:"wrapper"`
	System     *systemWire     `xml:"system"`
	Interfaces *interfacesWire `xml:"interfaces"`
	Neighbors  *neighborsWire  `xml:"neighbors"`
	Topology   *neighborsWire  `xml:"topology"`
}

// ParseReply parses one <rpc-reply> document (without the 1.0 delimiter).
// It accepts ok, data, and rpc-error shapes. A reply with rpc-error still
// parses successfully; the caller decides whether to treat Errors as fatal.
// A missing message-id is an error: ids scope duplicate suppression.
func ParseReply(doc []byte) (Reply, error) {
	var empty Reply
	if len(doc) == 0 {
		return empty, errors.New("netconfrpc: empty rpc-reply")
	}
	if strings.Contains(string(doc), "]]>]]>") {
		return empty, errors.New("netconfrpc: rpc-reply contains delimiter")
	}
	var wire struct {
		XMLName   xml.Name  `xml:"rpc-reply"`
		MessageID string    `xml:"message-id,attr"`
		OK        *struct{} `xml:"ok"`
		Data      *struct {
			Inner string `xml:",innerxml"`
		} `xml:"data"`
		Errors []rpcErrorWire `xml:"rpc-error"`
	}
	if err := xml.Unmarshal(doc, &wire); err != nil {
		return empty, errors.New("netconfrpc: invalid rpc-reply")
	}
	if wire.XMLName.Local != "rpc-reply" {
		return empty, errors.New("netconfrpc: invalid rpc-reply")
	}
	if wire.MessageID == "" {
		return empty, errors.New("netconfrpc: rpc-reply missing message-id")
	}
	out := Reply{MessageID: wire.MessageID, OK: wire.OK != nil}
	for _, e := range wire.Errors {
		out.Errors = append(out.Errors, RpcError{
			Type:     strings.TrimSpace(e.Type),
			Tag:      strings.TrimSpace(e.Tag),
			Severity: strings.TrimSpace(e.Severity),
			Message:  strings.TrimSpace(e.Message),
		})
	}
	if wire.Data != nil && strings.TrimSpace(wire.Data.Inner) != "" {
		var w dataWrapper
		wrapped := "<wrapper>" + wire.Data.Inner + "</wrapper>"
		if err := xml.Unmarshal([]byte(wrapped), &w); err != nil {
			return empty, errors.New("netconfrpc: invalid rpc-reply data")
		}
		if w.System != nil {
			sys := &SystemInfo{
				Hostname: firstNonEmpty(strings.TrimSpace(w.System.Hostname), strings.TrimSpace(w.System.HostAlt)),
				Model:    strings.TrimSpace(w.System.Model),
				Firmware: firstNonEmpty(strings.TrimSpace(w.System.Firmware), strings.TrimSpace(w.System.FWAlt)),
				Serial:   firstNonEmpty(strings.TrimSpace(w.System.Serial), strings.TrimSpace(w.System.SerialAlt)),
			}
			// Drop a wholly-empty system element: it carries no observation.
			if sys.Hostname != "" || sys.Model != "" || sys.Firmware != "" || sys.Serial != "" {
				out.Data.System = sys
			}
		}
		if w.Interfaces != nil {
			for _, f := range w.Interfaces.Ifaces {
				name := firstNonEmpty(strings.TrimSpace(f.Name), strings.TrimSpace(f.IfName))
				if name == "" {
					continue
				}
				mac := firstNonEmpty(strings.TrimSpace(f.MAC), strings.TrimSpace(f.Phys), strings.TrimSpace(f.PhysAlt))
				status := firstNonEmpty(strings.TrimSpace(f.Status), strings.TrimSpace(f.Oper), strings.TrimSpace(f.OperAlt), strings.TrimSpace(f.Enabled), strings.TrimSpace(f.AdminAlt))
				out.Data.Interfaces = append(out.Data.Interfaces, InterfaceInfo{Name: name, MAC: mac, Status: status, Description: strings.TrimSpace(f.Description)})
			}
		}
		mergeNeighbors := func(nw *neighborsWire) {
			if nw == nil {
				return
			}
			for _, n := range nw.Entries {
				local := firstNonEmpty(strings.TrimSpace(n.LocalPort), strings.TrimSpace(n.LocalIf))
				remote := firstNonEmpty(strings.TrimSpace(n.RemoteDev), strings.TrimSpace(n.RemoteSys))
				rport := firstNonEmpty(strings.TrimSpace(n.RemotePort), strings.TrimSpace(n.RemoteIf))
				if local == "" || remote == "" {
					continue
				}
				out.Data.Neighbors = append(out.Data.Neighbors, NeighborInfo{LocalPort: local, RemoteDevice: remote, RemotePort: rport})
			}
		}
		mergeNeighbors(w.Neighbors)
		mergeNeighbors(w.Topology)
	}
	return out, nil
}

func firstNonEmpty(vals ...string) string {
	for _, v := range vals {
		if v != "" {
			return v
		}
	}
	return ""
}
