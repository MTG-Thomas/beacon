package netconfrpc

import (
	"bytes"
	"encoding/xml"
	"errors"
	"fmt"
	"strings"
)

// This file is the NETCONF write framework (P4). It builds <edit-config>
// requests for simple standard YANG models from an xpath-ish target and a
// leaf value, and reads values back with <get> subtree filters. It proves
// writes only against a virtual NETCONF device (netopeer2); the C1200 /
// Cisco write wire has never been observed and is out of scope here. The callhome Poller in poll.go stays
// read-only; writes happen only through a DirectSession (client.go) driven
// by the guarded `beacon netconf-set` command.

// Edit-config operations (RFC 6241 section 7.2), carried as nc:operation.
const (
	EditMerge   = "merge"
	EditReplace = "replace"
	EditCreate  = "create"
	EditDelete  = "delete"
	EditRemove  = "remove"
)

// Standard module namespaces the write framework names in targets. The
// first target segment carries the module as a prefix
// (ietf-interfaces:interfaces); the namespace is declared on the root
// config element.
const (
	NamespaceIetfInterfaces = "urn:ietf:params:xml:ns:yang:ietf-interfaces"
	NamespaceIetfIP         = "urn:ietf:params:xml:ns:yang:ietf-ip"
	NamespaceIetfSystem     = "urn:ietf:params:xml:ns:yang:ietf-system"
	NamespaceIetfNetconfACM = "urn:ietf:params:xml:ns:yang:ietf-netconf-acm"

	netconfBaseNamespace = "urn:ietf:params:xml:ns:netconf:base:1.0"
)

var moduleNamespaces = map[string]string{
	"ietf-interfaces":  NamespaceIetfInterfaces,
	"ietf-ip":          NamespaceIetfIP,
	"ietf-system":      NamespaceIetfSystem,
	"ietf-netconf-acm": NamespaceIetfNetconfACM,
}

// ValidateEditOperation reports whether op is a supported edit operation.
func ValidateEditOperation(op string) error {
	switch op {
	case EditMerge, EditReplace, EditCreate, EditDelete, EditRemove:
		return nil
	default:
		return fmt.Errorf("netconfrpc: unsupported edit operation %q (want merge, replace, create, delete or remove)", op)
	}
}

// EditTargetSegment is one step of an xpath-ish edit target.
type EditTargetSegment struct {
	Name string
	// KeyName/KeyValue come from a single key predicate such as
	// interface[name='eth0']; HasKey is false without a predicate.
	KeyName  string
	KeyValue string
	HasKey   bool
}

// ParsedEditTarget is a parsed xpath-ish target: an absolute path whose
// first segment is module-prefixed, e.g.
//
//	/ietf-interfaces:interfaces/interface[name='eth0']/description
//	/ietf-system:system/hostname
//
// Supported grammar (deliberately small): segments separated by '/',
// names are [A-Za-z_][A-Za-z0-9_-]*, only the first segment carries a
// "module:" prefix, and a segment may carry one predicate
// "[key='value']" (single or double quotes). The last segment is the
// leaf being written or read.
type ParsedEditTarget struct {
	Module    string
	Namespace string
	Segments  []EditTargetSegment
}

// Leaf returns the final segment name.
func (t ParsedEditTarget) Leaf() string {
	if len(t.Segments) == 0 {
		return ""
	}
	return t.Segments[len(t.Segments)-1].Name
}

const maxTargetSegments = 16

func validName(s string) bool {
	if s == "" {
		return false
	}
	for i, r := range s {
		switch {
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r == '_':
		case i > 0 && (r >= '0' && r <= '9' || r == '-'):
		default:
			return false
		}
	}
	return true
}

func splitTargetSegments(target string) ([]string, error) {
	var out []string
	var cur strings.Builder
	var quote rune
	depth := 0
	for _, r := range target {
		switch {
		case quote != 0:
			cur.WriteRune(r)
			if r == quote {
				quote = 0
			}
		case r == '\'' || r == '"':
			quote = r
			cur.WriteRune(r)
		case r == '[':
			depth++
			cur.WriteRune(r)
		case r == ']':
			depth--
			if depth < 0 {
				return nil, fmt.Errorf("netconfrpc: malformed target %q: unbalanced ']'", target)
			}
			cur.WriteRune(r)
		case r == '/' && depth == 0:
			out = append(out, cur.String())
			cur.Reset()
		default:
			cur.WriteRune(r)
		}
	}
	if quote != 0 {
		return nil, fmt.Errorf("netconfrpc: malformed target %q: unterminated quote", target)
	}
	if depth != 0 {
		return nil, fmt.Errorf("netconfrpc: malformed target %q: unbalanced '['", target)
	}
	out = append(out, cur.String())
	return out, nil
}

// parseSegment parses one raw segment, returning the module prefix when
// the segment carries one ("module:name") and the local segment.
func parseSegment(raw string) (seg EditTargetSegment, prefix string, err error) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return seg, "", errors.New("netconfrpc: target contains an empty segment")
	}
	namePart := s
	if i := strings.IndexByte(s, '['); i >= 0 {
		if !strings.HasSuffix(s, "]") || strings.Count(s, "[") != 1 {
			return seg, "", fmt.Errorf("netconfrpc: malformed target segment %q", s)
		}
		namePart = s[:i]
		pred := strings.TrimSpace(s[i+1 : len(s)-1])
		key, quoted, ok := strings.Cut(pred, "=")
		if !ok {
			return seg, "", fmt.Errorf("netconfrpc: malformed key predicate [%s] (want [key='value'])", pred)
		}
		key = strings.TrimSpace(key)
		quoted = strings.TrimSpace(quoted)
		if len(quoted) < 2 || (quoted[0] != '\'' && quoted[0] != '"') || quoted[len(quoted)-1] != quoted[0] {
			return seg, "", fmt.Errorf("netconfrpc: malformed key predicate [%s] (want [key='value'])", pred)
		}
		val := quoted[1 : len(quoted)-1]
		if strings.ContainsRune(val, rune(quoted[0])) {
			return seg, "", fmt.Errorf("netconfrpc: malformed key predicate [%s]", pred)
		}
		if !validName(key) {
			return seg, "", fmt.Errorf("netconfrpc: invalid key name %q in target", key)
		}
		seg.KeyName, seg.KeyValue, seg.HasKey = key, val, true
	}
	if strings.Count(namePart, ":") > 1 {
		return seg, "", fmt.Errorf("netconfrpc: malformed target segment %q", s)
	}
	if p, local, ok := strings.Cut(namePart, ":"); ok {
		prefix, seg.Name = p, local
	} else {
		seg.Name = namePart
	}
	return seg, prefix, nil
}

// ParseEditTarget parses an xpath-ish target (see ParsedEditTarget).
func ParseEditTarget(target string) (ParsedEditTarget, error) {
	var out ParsedEditTarget
	t := strings.TrimSpace(target)
	if t == "" {
		return out, errors.New("netconfrpc: target is empty")
	}
	if !strings.HasPrefix(t, "/") {
		return out, fmt.Errorf("netconfrpc: target %q must be absolute (start with '/')", target)
	}
	if strings.HasSuffix(t, "/") {
		return out, fmt.Errorf("netconfrpc: target %q must not end with '/'", target)
	}
	if strings.Contains(t, "]]>]]>") {
		return out, ErrDelimiterInBody
	}
	rawSegs, err := splitTargetSegments(t)
	if err != nil {
		return out, err
	}
	// rawSegs[0] is "" (the leading slash).
	rawSegs = rawSegs[1:]
	if len(rawSegs) == 0 {
		return out, fmt.Errorf("netconfrpc: target %q names no element", target)
	}
	if len(rawSegs) > maxTargetSegments {
		return out, fmt.Errorf("netconfrpc: target %q has more than %d segments", target, maxTargetSegments)
	}
	for i, raw := range rawSegs {
		seg, prefix, err := parseSegment(raw)
		if err != nil {
			return out, err
		}
		if prefix != "" {
			if i != 0 {
				return out, fmt.Errorf("netconfrpc: target %q: module prefix only allowed on the first segment", target)
			}
			if !validName(prefix) {
				return out, fmt.Errorf("netconfrpc: invalid module %q in target", prefix)
			}
			ns, ok := moduleNamespaces[prefix]
			if !ok {
				return out, fmt.Errorf("netconfrpc: unknown module %q in target (known: ietf-interfaces, ietf-ip, ietf-netconf-acm, ietf-system)", prefix)
			}
			out.Module, out.Namespace = prefix, ns
		} else if i == 0 {
			return out, fmt.Errorf("netconfrpc: target %q must start with a module-prefixed segment (e.g. ietf-interfaces:interfaces)", target)
		}
		if !validName(seg.Name) {
			return out, fmt.Errorf("netconfrpc: invalid element name %q in target %q", seg.Name, target)
		}
		if seg.HasKey {
			if err := checkXMLText(seg.KeyValue); err != nil {
				return out, err
			}
		}
		out.Segments = append(out.Segments, seg)
	}
	return out, nil
}

func checkXMLText(s string) error {
	if strings.Contains(s, "]]>]]>") {
		return ErrDelimiterInBody
	}
	for _, r := range s {
		if r < 0x20 && r != '\t' && r != '\n' && r != '\r' {
			return errors.New("netconfrpc: value contains a control character")
		}
	}
	return nil
}

func escapeXMLText(s string) string {
	var b strings.Builder
	_ = xml.EscapeText(&b, []byte(s))
	return b.String()
}

// targetFragment renders the nested config/filter elements for a parsed
// target. For an edit, operation is stamped as nc:operation on the root
// element (RFC 6241: the operation applies to that subtree); for a get
// filter the leaf is an empty subtree-filter element.
func targetFragment(t ParsedEditTarget, operation, value string, forGet bool) string {
	var b strings.Builder
	for i, seg := range t.Segments {
		last := i == len(t.Segments)-1
		if last && !seg.HasKey && (forGet || value == "") {
			b.WriteString("<")
			b.WriteString(seg.Name)
			if i == 0 {
				b.WriteString(` xmlns="`)
				b.WriteString(t.Namespace)
				b.WriteString(`"`)
				if !forGet {
					b.WriteString(` xmlns:nc="`)
					b.WriteString(netconfBaseNamespace)
					b.WriteString(`" nc:operation="`)
					b.WriteString(operation)
					b.WriteString(`"`)
				}
			}
			b.WriteString("/>")
			// Close ancestors (everything before the leaf) in reverse.
			for j := i - 1; j >= 0; j-- {
				b.WriteString("</")
				b.WriteString(t.Segments[j].Name)
				b.WriteString(">")
			}
			break
		}
		b.WriteString("<")
		b.WriteString(seg.Name)
		if i == 0 {
			b.WriteString(` xmlns="`)
			b.WriteString(t.Namespace)
			b.WriteString(`"`)
			if !forGet {
				b.WriteString(` xmlns:nc="`)
				b.WriteString(netconfBaseNamespace)
				b.WriteString(`" nc:operation="`)
				b.WriteString(operation)
				b.WriteString(`"`)
			}
		}
		b.WriteString(">")
		if seg.HasKey {
			b.WriteString("<")
			b.WriteString(seg.KeyName)
			b.WriteString(">")
			b.WriteString(escapeXMLText(seg.KeyValue))
			b.WriteString("</")
			b.WriteString(seg.KeyName)
			b.WriteString(">")
		}
		if last {
			b.WriteString(escapeXMLText(value))
			b.WriteString("</")
			b.WriteString(seg.Name)
			b.WriteString(">")
			for j := i - 1; j >= 0; j-- {
				b.WriteString("</")
				b.WriteString(t.Segments[j].Name)
				b.WriteString(">")
			}
			break
		}
	}
	return b.String()
}

// BuildEditConfig renders an <edit-config> request writing value at the
// xpath-ish target (see ParsedEditTarget) with the given operation. The
// edit targets the running datastore. delete/remove require an empty
// value; other operations write the leaf text (empty value writes an
// empty leaf). Returned bytes exclude the 1.0 delimiter.
func BuildEditConfig(messageID, operation, target, value string) ([]byte, error) {
	if err := checkMessageID(messageID); err != nil {
		return nil, err
	}
	if err := ValidateEditOperation(operation); err != nil {
		return nil, err
	}
	if (operation == EditDelete || operation == EditRemove) && value != "" {
		return nil, fmt.Errorf("netconfrpc: %s requires an empty value", operation)
	}
	if err := checkXMLText(value); err != nil {
		return nil, err
	}
	parsed, err := ParseEditTarget(target)
	if err != nil {
		return nil, err
	}
	var b strings.Builder
	b.WriteString(`<rpc message-id="`)
	b.WriteString(escapeAttr(messageID))
	b.WriteString(`" xmlns="`)
	b.WriteString(netconfBaseNamespace)
	b.WriteString(`"><edit-config><target><running/></target><config>`)
	b.WriteString(targetFragment(parsed, operation, value, false))
	b.WriteString(`</config></edit-config></rpc>`)
	return []byte(b.String()), nil
}

// BuildTargetGet renders a <get> with a subtree filter selecting exactly
// the leaf named by the xpath-ish target.
func BuildTargetGet(messageID, target string) ([]byte, error) {
	if err := checkMessageID(messageID); err != nil {
		return nil, err
	}
	parsed, err := ParseEditTarget(target)
	if err != nil {
		return nil, err
	}
	var b strings.Builder
	b.WriteString(`<rpc message-id="`)
	b.WriteString(escapeAttr(messageID))
	b.WriteString(`" xmlns="`)
	b.WriteString(netconfBaseNamespace)
	b.WriteString(`"><get><filter type="subtree">`)
	b.WriteString(targetFragment(parsed, "", "", true))
	b.WriteString(`</filter></get></rpc>`)
	return []byte(b.String()), nil
}

// xmlNode is a minimal element tree for target value extraction.
type xmlNode struct {
	Local    string
	Text     string
	Children []*xmlNode
}

func parseXMLTree(doc []byte) (*xmlNode, error) {
	dec := xml.NewDecoder(bytes.NewReader(doc))
	var stack []*xmlNode
	var root *xmlNode
	for {
		tok, err := dec.Token()
		if err != nil {
			if err.Error() == "EOF" {
				break
			}
			return nil, err
		}
		switch t := tok.(type) {
		case xml.StartElement:
			n := &xmlNode{Local: t.Name.Local}
			if len(stack) == 0 {
				if root != nil {
					return nil, errors.New("netconfrpc: multiple root elements")
				}
				root = n
			} else {
				parent := stack[len(stack)-1]
				parent.Children = append(parent.Children, n)
			}
			stack = append(stack, n)
		case xml.EndElement:
			if len(stack) == 0 {
				return nil, errors.New("netconfrpc: unbalanced element")
			}
			stack = stack[:len(stack)-1]
		case xml.CharData:
			if len(stack) > 0 {
				stack[len(stack)-1].Text += string(t)
			}
		}
	}
	if root == nil || len(stack) != 0 {
		return nil, errors.New("netconfrpc: incomplete XML document")
	}
	return root, nil
}

func (n *xmlNode) childByKey(name, keyName, keyValue string) *xmlNode {
	for _, c := range n.Children {
		if c.Local != name {
			continue
		}
		if keyName == "" {
			return c
		}
		for _, k := range c.Children {
			if k.Local == keyName && strings.TrimSpace(k.Text) == keyValue {
				return c
			}
		}
	}
	return nil
}

// ExtractTargetValue reads the leaf named by target from an rpc-reply
// document (or a bare data fragment). present is false when any segment
// (including a key predicate) does not match; a present empty leaf
// returns ("", true).
func ExtractTargetValue(doc []byte, target string) (string, bool, error) {
	parsed, err := ParseEditTarget(target)
	if err != nil {
		return "", false, err
	}
	if len(doc) == 0 {
		return "", false, errors.New("netconfrpc: empty document")
	}
	root, err := parseXMLTree(doc)
	if err != nil {
		return "", false, errors.New("netconfrpc: invalid XML document")
	}
	// Unwrap an rpc-reply/data container when present.
	cur := root
	if cur.Local == "rpc-reply" {
		var data *xmlNode
		for _, c := range cur.Children {
			if c.Local == "data" {
				data = c
				break
			}
		}
		if data == nil {
			return "", false, nil
		}
		cur = data
	}
	node := cur
	for i, seg := range parsed.Segments {
		keyName, keyValue := "", ""
		if seg.HasKey {
			keyName, keyValue = seg.KeyName, seg.KeyValue
		}
		var found *xmlNode
		if i == 0 && node.Local == seg.Name {
			// Bare fragment whose root is the first segment.
			if keyName == "" || node.childByKey(seg.Name, keyName, keyValue) != nil {
				found = node
			}
		}
		if found == nil {
			found = node.childByKey(seg.Name, keyName, keyValue)
		}
		if found == nil {
			return "", false, nil
		}
		node = found
	}
	return strings.TrimSpace(node.Text), true, nil
}
