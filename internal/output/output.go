package output

import (
	"bytes"
	"encoding/json"
	"encoding/xml"
	"fmt"
	"io"
	"math"
	"net/netip"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/comarcat/miautrix-networkassetscanner-go/internal/model"
)

type versionJSON struct {
	Tool    string `json:"tool"`
	Version string `json:"version"`
	OS      string `json:"os"`
	Arch    string `json:"arch"`
	Go      string `json:"go"`
}
type hostJSON struct {
	OS            string `json:"os,omitempty"`
	OSVersion     string `json:"osVersion,omitempty"`
	Arch          string `json:"arch,omitempty"`
	User          string `json:"user,omitempty"`
	Elevated      bool   `json:"elevated"`
	Admin         bool   `json:"admin"`
	Integrity     string `json:"integrity,omitempty"`
	RestrictedSid bool   `json:"restrictedSid"`
	Service       bool   `json:"service"`
}
type docJSON struct {
	Tool        string   `json:"tool"`
	Version     string   `json:"version"`
	Command     string   `json:"command"`
	StartedAt   *string  `json:"startedAt,omitempty"`
	CompletedAt *string  `json:"completedAt,omitempty"`
	DurationMs  int64    `json:"durationMs"`
	Host        hostJSON `json:"host"`
}
type optsJSON struct {
	Methods          []string `json:"methods,omitempty"`
	Ports            []int    `json:"ports,omitempty"`
	Rate             int      `json:"rate"`
	Concurrency      int      `json:"concurrency"`
	TimeoutMs        int64    `json:"timeoutMs"`
	TCPTimeoutMs     int64    `json:"tcpTimeoutMs"`
	Retries          int      `json:"retries"`
	RefusalThreshold float64  `json:"refusalThreshold"`
	RefusalMin       int      `json:"refusalMin"`
	Redacted         bool     `json:"redacted"`
}
type errJSON struct {
	Scope   model.ErrorScope `json:"scope"`
	Target  string           `json:"target,omitempty"`
	Method  string           `json:"method,omitempty"`
	Message string           `json:"message,omitempty"`
}
type hostResultJSON struct {
	IP           string   `json:"ip"`
	Alive        bool     `json:"alive"`
	Methods      []string `json:"methods,omitempty"`
	MAC          string   `json:"mac,omitempty"`
	MACPrivate   bool     `json:"macPrivate"`
	Vendor       string   `json:"vendor,omitempty"`
	Hostname     string   `json:"hostname,omitempty"`
	Type         string   `json:"type,omitempty"`
	Confidence   *int     `json:"confidence,omitempty"`
	RTTMs        *float64 `json:"rttMs,omitempty"`
	OpenPorts    []int    `json:"openPorts,omitempty"`
	RefusedPorts []int    `json:"refusedPorts,omitempty"`
	Suspect      bool     `json:"suspect"`
}
type rangeJSON struct {
	Target          string           `json:"target"`
	Interface       string           `json:"interface,omitempty"`
	InterfaceIndex  *int             `json:"interfaceIndex,omitempty"`
	Reach           model.Reach      `json:"reach,omitempty"`
	Addresses       int              `json:"addresses"`
	Alive           int              `json:"alive"`
	Suspect         int              `json:"suspect"`
	RefusalRatio    float64          `json:"refusalRatio"`
	SuspectRefusals bool             `json:"suspectRefusals"`
	DurationMs      int64            `json:"durationMs"`
	Hosts           []hostResultJSON `json:"hosts,omitempty"`
	Errors          []errJSON        `json:"errors,omitempty"`
}
type scanJSON struct {
	docJSON
	Options  optsJSON    `json:"options"`
	Excluded []string    `json:"excluded,omitempty"`
	Ranges   []rangeJSON `json:"ranges,omitempty"`
	Errors   []errJSON   `json:"errors,omitempty"`
}
type ifaceJSON struct {
	Name     string              `json:"name"`
	Index    int                 `json:"index"`
	MAC      string              `json:"mac,omitempty"`
	Type     model.InterfaceType `json:"type,omitempty"`
	Up       bool                `json:"up"`
	IPv4     []string            `json:"ipv4,omitempty"`
	IPv6     []string            `json:"ipv6,omitempty"`
	Gateways []string            `json:"gateways,omitempty"`
	MTU      *int                `json:"mtu,omitempty"`
}
type interfacesJSON struct {
	docJSON
	Interfaces []ifaceJSON `json:"interfaces,omitempty"`
	Errors     []errJSON   `json:"errors,omitempty"`
}
type neighborJSON struct {
	IP             string              `json:"ip"`
	MAC            string              `json:"mac,omitempty"`
	Interface      string              `json:"interface,omitempty"`
	InterfaceIndex *int                `json:"interfaceIndex,omitempty"`
	State          model.NeighborState `json:"state,omitempty"`
	Vendor         string              `json:"vendor,omitempty"`
}
type neighborsJSON struct {
	docJSON
	Neighbors []neighborJSON `json:"neighbors,omitempty"`
	Errors    []errJSON      `json:"errors,omitempty"`
}
type benchOptsJSON struct {
	ConcurrencyLevels []int    `json:"concurrencyLevels,omitempty"`
	Repeat            int      `json:"repeat"`
	Methods           []string `json:"methods,omitempty"`
	Rates             []int    `json:"rates,omitempty"`
	Ports             []int    `json:"ports,omitempty"`
	TimeoutMs         int64    `json:"timeoutMs"`
	TCPTimeoutMs      int64    `json:"tcpTimeoutMs"`
	Events            bool     `json:"events"`
	Redacted          bool     `json:"redacted"`
}
type arpRunJSON struct {
	Concurrency    int     `json:"concurrency"`
	Repeat         int     `json:"repeat"`
	DurationMs     int64   `json:"durationMs"`
	Found          int     `json:"found"`
	MissedBaseline int     `json:"missedBaseline"`
	Timeouts       int     `json:"timeouts"`
	AvgCallMs      float64 `json:"avgCallMs"`
	P95CallMs      float64 `json:"p95CallMs"`
}
type arpJSON struct {
	docJSON
	Kind      model.BenchKind `json:"kind"`
	Target    string          `json:"target"`
	Addresses int             `json:"addresses"`
	Baseline  int             `json:"baseline"`
	Options   benchOptsJSON   `json:"options"`
	Errors    []errJSON       `json:"errors,omitempty"`
	Runs      []arpRunJSON    `json:"runs,omitempty"`
}
type securityJSON struct {
	DefenderVersion  string `json:"defenderVersion,omitempty"`
	EngineVersion    string `json:"engineVersion,omitempty"`
	SignatureVersion string `json:"signatureVersion,omitempty"`
	Realtime         string `json:"realtime,omitempty"`
}
type rateRunJSON struct {
	Method     string  `json:"method"`
	Rate       int     `json:"rate"`
	Ports      []int   `json:"ports,omitempty"`
	Sent       int     `json:"sent"`
	Answered   int     `json:"answered"`
	Open       int     `json:"open"`
	Refused    int     `json:"refused"`
	DurationMs int64   `json:"durationMs"`
	ActualRate float64 `json:"actualRate"`
	Events     int     `json:"events"`
}
type eventJSON struct {
	Run      int     `json:"run"`
	Time     *string `json:"time,omitempty"`
	ID       int     `json:"id"`
	Level    string  `json:"level"`
	Provider string  `json:"provider,omitempty"`
	Message  string  `json:"message,omitempty"`
}
type rateJSON struct {
	docJSON
	Kind      model.BenchKind `json:"kind"`
	Targets   string          `json:"targets"`
	Addresses int             `json:"addresses"`
	Options   benchOptsJSON   `json:"options"`
	Errors    []errJSON       `json:"errors,omitempty"`
	Security  *securityJSON   `json:"security,omitempty"`
	Runs      []rateRunJSON   `json:"runs,omitempty"`
	Events    []eventJSON     `json:"events,omitempty"`
}

func base(d model.Document, h model.Host) docJSON {
	return docJSON{d.Tool, d.Version, d.Command, stampPtr(d.StartedAt), stampPtr(d.CompletedAt), d.DurationMs, hostJSON{h.OS, h.OSVersion, h.Arch, h.User, h.Elevated, h.Admin, h.Integrity, h.RestrictedSid, h.Service}}
}
func stampPtr(t time.Time) *string {
	if t.IsZero() {
		return nil
	}
	v := stamp(t)
	return &v
}
func stamp(t time.Time) string {
	if t.IsZero() {
		return ""
	}
	return t.UTC().Format("2006-01-02T15:04:05.000Z")
}
func intp(v int) *int {
	if v == 0 {
		return nil
	}
	return &v
}
func floatp(v float64, measured bool) *float64 {
	if !measured {
		return nil
	}
	return &v
}
func hasString(xs []string, want string) bool {
	for _, x := range xs {
		if x == want {
			return true
		}
	}
	return false
}
func options(o model.Options) optsJSON {
	o.RefusalThreshold = round(o.RefusalThreshold, 2)
	return optsJSON{o.Methods, o.Ports, o.Rate, o.Concurrency, int64(o.TimeoutMs), int64(o.TCPTimeoutMs), o.Retries, o.RefusalThreshold, o.RefusalMin, o.Redacted}
}
func boptions(o model.BenchOptions) benchOptsJSON {
	return benchOptsJSON{o.ConcurrencyLevels, o.Repeat, o.Methods, o.Rates, o.Ports, o.TimeoutMs, o.TCPTimeoutMs, o.Events, o.Redacted}
}
func errorsView(es []model.Error) []errJSON {
	out := make([]errJSON, 0, len(es))
	for _, e := range es {
		out = append(out, errJSON{e.Scope, e.Target, e.Method, e.Message})
	}
	return out
}
func scanView(d model.ScanReport) any {
	v := scanJSON{docJSON: base(d.Document, d.Host), Options: options(d.Options), Excluded: d.Excluded, Errors: errorsView(d.Errors)}
	for _, r := range d.Ranges {
		hosts := append([]model.HostResult(nil), r.Hosts...)
		sort.Slice(hosts, func(i, j int) bool {
			a, ea := netip.ParseAddr(hosts[i].IP)
			b, eb := netip.ParseAddr(hosts[j].IP)
			if ea == nil && eb == nil {
				return a.Compare(b) < 0
			}
			return hosts[i].IP < hosts[j].IP
		})
		q := rangeJSON{r.Target, r.Interface, intp(r.InterfaceIndex), r.Reach, r.Addresses, r.Alive, r.Suspect, round(r.RefusalRatio, 2), r.SuspectRefusals, r.DurationMs, []hostResultJSON{}, errorsView(r.Errors)}
		for _, h := range hosts {
			q.Hosts = append(q.Hosts, hostResultJSON{h.IP, h.Alive, h.Methods, h.MAC, h.MACPrivate, h.Vendor, h.Hostname, h.Type, intp(h.Confidence), floatp(round(h.RTTMs, 1), h.RTTMs != 0 || hasString(h.Methods, "icmp")), h.OpenPorts, h.RefusedPorts, h.Suspect})
		}
		v.Ranges = append(v.Ranges, q)
	}
	return v
}
func interfacesView(d model.InterfacesReport) any {
	v := interfacesJSON{docJSON: base(d.Document, d.Host), Errors: errorsView(d.Errors)}
	for _, x := range d.Interfaces {
		v.Interfaces = append(v.Interfaces, ifaceJSON{x.Name, x.Index, x.MAC, x.Type, x.Up, x.IPv4, x.IPv6, x.Gateways, intp(x.MTU)})
	}
	return v
}
func neighborsView(d model.NeighborsReport) any {
	v := neighborsJSON{docJSON: base(d.Document, d.Host), Errors: errorsView(d.Errors)}
	for _, x := range d.Neighbors {
		v.Neighbors = append(v.Neighbors, neighborJSON{x.IP, x.MAC, x.Interface, intp(x.InterfaceIndex), x.State, x.Vendor})
	}
	return v
}
func arpView(d model.BenchArpReport) any {
	v := arpJSON{docJSON: base(d.Document, d.Host), Kind: d.Kind, Target: d.Target, Addresses: d.Addresses, Baseline: d.Baseline, Options: boptions(d.Options), Errors: errorsView(d.Errors)}
	for _, x := range d.Runs {
		v.Runs = append(v.Runs, arpRunJSON{x.Concurrency, x.Repeat, x.DurationMs, x.Found, x.MissedBaseline, x.Timeouts, round(x.AvgCallMs, 1), round(x.P95CallMs, 1)})
	}
	return v
}
func rateView(d model.BenchRateReport) any {
	v := rateJSON{docJSON: base(d.Document, d.Host), Kind: d.Kind, Targets: d.Targets, Addresses: d.Addresses, Options: boptions(d.Options), Errors: errorsView(d.Errors)}
	if d.Security != nil {
		q := d.Security
		v.Security = &securityJSON{q.DefenderVersion, q.EngineVersion, q.SignatureVersion, q.Realtime}
	}
	for _, x := range d.Runs {
		v.Runs = append(v.Runs, rateRunJSON{x.Method, x.Rate, x.Ports, x.Sent, x.Answered, x.Open, x.Refused, x.DurationMs, round(x.ActualRate, 1), x.Events})
	}
	for _, x := range d.Events {
		v.Events = append(v.Events, eventJSON{x.Run, stampPtr(x.Time), x.ID, x.Level, x.Provider, x.Message})
	}
	return v
}
func round(v float64, n int) float64 {
	p := 1.0
	for i := 0; i < n; i++ {
		p *= 10
	}
	return math.Round(v*p) / p
}
func WriteVersion(w io.Writer, f string, v model.VersionReport) error {
	if f == "json" {
		return jsonWrite(w, versionJSON{v.Tool, v.Version, v.OS, v.Arch, v.Go})
	}
	if f == "xml" {
		var out bytes.Buffer
		out.WriteString("<version tool=\"")
		xml.EscapeText(&out, []byte(v.Tool))
		out.WriteString("\" version=\"")
		xml.EscapeText(&out, []byte(v.Version))
		out.WriteString("\" os=\"")
		xml.EscapeText(&out, []byte(v.OS))
		out.WriteString("\" arch=\"")
		xml.EscapeText(&out, []byte(v.Arch))
		out.WriteString("\" go=\"")
		xml.EscapeText(&out, []byte(v.Go))
		out.WriteString("\"/>\n")
		_, e := w.Write(out.Bytes())
		return e
	}
	return fmt.Errorf("unsupported format %q", f)
}
func jsonWrite(w io.Writer, v any) error {
	b, e := json.MarshalIndent(v, "", "  ")
	if e != nil {
		return e
	}
	b = append(b, '\n')
	_, e = w.Write(b)
	return e
}
func Write(w io.Writer, f string, doc any) error {
	if f != "json" && f != "xml" {
		return fmt.Errorf("unsupported format %q", f)
	}
	var v any
	switch d := doc.(type) {
	case model.ScanReport:
		return Write(w, f, &d)
	case model.InterfacesReport:
		return Write(w, f, &d)
	case model.NeighborsReport:
		return Write(w, f, &d)
	case model.BenchArpReport:
		return Write(w, f, &d)
	case model.BenchRateReport:
		return Write(w, f, &d)
	case model.VersionReport:
		if f == "xml" {
			return WriteVersion(w, f, d)
		}
		v = versionJSON{d.Tool, d.Version, d.OS, d.Arch, d.Go}
	case *model.VersionReport:
		if d == nil {
			break
		}
		return Write(w, f, *d)
	case *model.ScanReport:
		if d != nil {
			v = scanView(*d)
		}
	case *model.InterfacesReport:
		if d != nil {
			v = interfacesView(*d)
		}
	case *model.NeighborsReport:
		if d != nil {
			v = neighborsView(*d)
		}
	case *model.BenchArpReport:
		if d != nil {
			v = arpView(*d)
		}
	case *model.BenchRateReport:
		if d != nil {
			v = rateView(*d)
		}
	default:
		return fmt.Errorf("unsupported document type %T", doc)
	}
	if v == nil {
		return fmt.Errorf("unsupported document type %T", doc)
	}
	if f == "json" {
		return jsonWrite(w, v)
	}
	return writeXML(w, doc)
}
func Redact(doc any) (any, error) {
	clone := func(src, dst any) error {
		b, err := json.Marshal(src)
		if err != nil {
			return err
		}
		return json.Unmarshal(b, dst)
	}
	maskMAC := func(s string) string {
		s = strings.ToLower(s)
		p := strings.Split(s, ":")
		if len(p) == 6 {
			return strings.Join(p[:3], ":") + ":xx:xx:xx"
		}
		return s
	}
	switch d := doc.(type) {
	case model.ScanReport:
		return Redact(&d)
	case model.InterfacesReport:
		return Redact(&d)
	case model.NeighborsReport:
		return Redact(&d)
	case model.BenchArpReport:
		return Redact(&d)
	case model.BenchRateReport:
		return Redact(&d)
	case *model.ScanReport:
		if d == nil {
			return d, nil
		}
		v := new(model.ScanReport)
		if err := clone(d, v); err != nil {
			return nil, err
		}
		v.Options.Redacted = true
		v.Host.User = "redacted"
		mapIP := map[string]string{}
		mapText := map[string]string{}
		hostNumber := 0
		for i := range v.Ranges {
			r := &v.Ranges[i]
			mapIP[r.Target] = fmt.Sprintf("range%d", i+1)
			r.Target = fmt.Sprintf("range%d", i+1)
			sort.Slice(r.Hosts, func(a, b int) bool {
				x, ex := netip.ParseAddr(r.Hosts[a].IP)
				y, ey := netip.ParseAddr(r.Hosts[b].IP)
				if ex == nil && ey == nil {
					return x.Compare(y) < 0
				}
				return r.Hosts[a].IP < r.Hosts[b].IP
			})
			for j := range r.Hosts {
				h := &r.Hosts[j]
				mask := fmt.Sprintf("r%d.h%d", i+1, j+1)
				mapIP[h.IP] = mask
				h.IP = mask
				h.MAC = maskMAC(h.MAC)
				if h.Hostname != "" {
					hostNumber++
					replacement := fmt.Sprintf("host-%d", hostNumber)
					mapText[h.Hostname] = replacement
					h.Hostname = replacement
				}
			}
			if r.Interface != "" {
				r.Interface = fmt.Sprintf("if%d", r.InterfaceIndex)
			}
		}
		for ip, replacement := range mapIP {
			mapText[ip] = replacement
		}
		replacerPairs := []string{}
		for old, newv := range mapText {
			replacerPairs = append(replacerPairs, old, newv)
		}
		textReplace := strings.NewReplacer(replacerPairs...)
		unknown := 0
		replace := func(s string) string {
			if x, ok := mapIP[s]; ok {
				return x
			}
			unknown++
			return fmt.Sprintf("r0.h%d", unknown)
		}
		for i := range v.Excluded {
			v.Excluded[i] = replace(v.Excluded[i])
		}
		for i := range v.Errors {
			v.Errors[i].Message = textReplace.Replace(v.Errors[i].Message)
			if v.Errors[i].Target != "" {
				v.Errors[i].Target = replace(v.Errors[i].Target)
			}
		}
		for i := range v.Ranges {
			for j := range v.Ranges[i].Errors {
				v.Ranges[i].Errors[j].Message = textReplace.Replace(v.Ranges[i].Errors[j].Message)
				if v.Ranges[i].Errors[j].Target != "" {
					v.Ranges[i].Errors[j].Target = replace(v.Ranges[i].Errors[j].Target)
				}
			}
		}
		return v, nil
	case *model.NeighborsReport:
		if d == nil {
			return d, nil
		}
		v := new(model.NeighborsReport)
		if err := clone(d, v); err != nil {
			return nil, err
		}
		v.Host.User = "redacted"
		for i := range v.Neighbors {
			v.Neighbors[i].IP = fmt.Sprintf("r1.h%d", i+1)
			v.Neighbors[i].MAC = maskMAC(v.Neighbors[i].MAC)
			if v.Neighbors[i].Interface != "" {
				v.Neighbors[i].Interface = fmt.Sprintf("if%d", v.Neighbors[i].InterfaceIndex)
			}
		}
		return v, nil
	case *model.InterfacesReport:
		if d == nil {
			return d, nil
		}
		v := new(model.InterfacesReport)
		if err := clone(d, v); err != nil {
			return nil, err
		}
		v.Host.User = "redacted"
		for i := range v.Interfaces {
			v.Interfaces[i].Name = fmt.Sprintf("if%d", v.Interfaces[i].Index)
			v.Interfaces[i].MAC = maskMAC(v.Interfaces[i].MAC)
		}
		for i := range v.Interfaces {
			renameAddresses := func(xs []string, prefix string) []string {
				out := []string{}
				for j, s := range xs {
					p, bits, ok := strings.Cut(s, "/")
					if !ok {
						p = s
						bits = ""
					}
					suffix := fmt.Sprintf("%s.a%d", prefix, j+1)
					if bits != "" {
						suffix += "/" + bits
					}
					_ = p
					out = append(out, suffix)
				}
				return out
			}
			prefix := fmt.Sprintf("if%d", v.Interfaces[i].Index)
			v.Interfaces[i].IPv4 = renameAddresses(v.Interfaces[i].IPv4, prefix)
			v.Interfaces[i].IPv6 = renameAddresses(v.Interfaces[i].IPv6, prefix)
			for j := range v.Interfaces[i].Gateways {
				v.Interfaces[i].Gateways[j] = fmt.Sprintf("%s.gw%d", prefix, j+1)
			}
		}
		return v, nil
	case *model.BenchArpReport:
		if d == nil {
			return d, nil
		}
		v := new(model.BenchArpReport)
		if err := clone(d, v); err != nil {
			return nil, err
		}
		v.Options.Redacted = true
		v.Host.User = "redacted"
		v.Target = "range1"
		return v, nil
	case *model.BenchRateReport:
		if d == nil {
			return d, nil
		}
		v := new(model.BenchRateReport)
		if err := clone(d, v); err != nil {
			return nil, err
		}
		v.Options.Redacted = true
		v.Host.User = "redacted"
		parts := strings.Split(v.Targets, ",")
		for i := range parts {
			parts[i] = fmt.Sprintf("range%d", i+1)
		}
		v.Targets = strings.Join(parts, ",")
		for i := range v.Events {
			v.Events[i].Message = ""
		}
		return v, nil
	case *model.VersionReport:
		if d == nil {
			return d, nil
		}
		v := *d
		return &v, nil
	case model.VersionReport:
		return d, nil
	default:
		return nil, fmt.Errorf("unsupported document type %T", doc)
	}
}
func writeXML(w io.Writer, doc any) error {
	var b bytes.Buffer
	escape := func(s string) string {
		var q bytes.Buffer
		_ = xml.EscapeText(&q, []byte(s))
		x := q.String()
		x = strings.ReplaceAll(x, "\"", "&#34;")
		x = strings.ReplaceAll(x, "\n", "&#xA;")
		x = strings.ReplaceAll(x, "\r", "&#xD;")
		x = strings.ReplaceAll(x, "\t", "&#x9;")
		return x
	}
	attrs := func(p ...string) string {
		var q strings.Builder
		for i := 0; i+1 < len(p); i += 2 {
			if p[i+1] == "" || p[i+1] == "0" && (p[i] == "interfaceIndex" || p[i] == "mtu" || p[i] == "confidence") {
				continue
			}
			q.WriteByte(' ')
			q.WriteString(p[i])
			q.WriteString("=\"")
			q.WriteString(escape(p[i+1]))
			q.WriteByte('"')
		}
		return q.String()
	}
	open := func(depth int, n string, p ...string) {
		b.WriteString(strings.Repeat("  ", depth))
		b.WriteByte('<')
		b.WriteString(n)
		b.WriteString(attrs(p...))
		b.WriteString(">\n")
	}
	close := func(depth int, n string) {
		b.WriteString(strings.Repeat("  ", depth))
		b.WriteString("</")
		b.WriteString(n)
		b.WriteString(">\n")
	}
	empty := func(depth int, n string, p ...string) {
		b.WriteString(strings.Repeat("  ", depth))
		b.WriteByte('<')
		b.WriteString(n)
		b.WriteString(attrs(p...))
		b.WriteString("/>\n")
	}
	list := func(v any) string {
		switch x := v.(type) {
		case []int:
			a := []string{}
			for _, n := range x {
				a = append(a, strconv.Itoa(n))
			}
			return strings.Join(a, ",")
		case []string:
			return strings.Join(x, ",")
		}
		return ""
	}
	hdr := func(d model.Document, h model.Host) []string {
		attrs := []string{"tool", d.Tool, "version", d.Version, "command", d.Command, "startedAt", stamp(d.StartedAt), "completedAt", stamp(d.CompletedAt), "durationMs", strconv.FormatInt(d.DurationMs, 10), "os", h.OS, "osVersion", h.OSVersion, "arch", h.Arch, "user", h.User, "elevated", strconv.FormatBool(h.Elevated), "admin", strconv.FormatBool(h.Admin)}
		if h.Integrity != "" {
			attrs = append(attrs, "integrity", h.Integrity)
		}
		return append(attrs, "restrictedSid", strconv.FormatBool(h.RestrictedSid), "service", strconv.FormatBool(h.Service))
	}
	noChildrenClose := func(depth int, name string, pairs []string) {
		b.WriteString(strings.Repeat("  ", depth))
		b.WriteByte('<')
		b.WriteString(name)
		b.WriteString(attrs(pairs...))
		b.WriteString("/>\n")
	}
	switch d := doc.(type) {
	case *model.ScanReport:
		p := hdr(d.Document, d.Host)
		p = append(p, "methods", list(d.Options.Methods), "ports", list(d.Options.Ports), "rate", strconv.Itoa(d.Options.Rate), "concurrency", strconv.Itoa(d.Options.Concurrency), "timeoutMs", strconv.Itoa(d.Options.TimeoutMs), "tcpTimeoutMs", strconv.Itoa(d.Options.TCPTimeoutMs), "retries", strconv.Itoa(d.Options.Retries), "refusalThreshold", strconv.FormatFloat(round(d.Options.RefusalThreshold, 2), 'f', -1, 64), "refusalMin", strconv.Itoa(d.Options.RefusalMin), "redacted", strconv.FormatBool(d.Options.Redacted), "excluded", list(d.Excluded))
		open(0, "scan", p...)
		for _, r := range d.Ranges {
			rp := []string{"target", r.Target, "interface", r.Interface, "interfaceIndex", strconv.Itoa(r.InterfaceIndex), "reach", string(r.Reach), "addresses", strconv.Itoa(r.Addresses), "alive", strconv.Itoa(r.Alive), "suspect", strconv.Itoa(r.Suspect), "refusalRatio", strconv.FormatFloat(round(r.RefusalRatio, 2), 'f', -1, 64), "suspectRefusals", strconv.FormatBool(r.SuspectRefusals), "durationMs", strconv.FormatInt(r.DurationMs, 10)}
			if len(r.Hosts) == 0 && len(r.Errors) == 0 {
				noChildrenClose(1, "range", rp)
				continue
			}
			open(1, "range", rp...)
			hosts := append([]model.HostResult(nil), r.Hosts...)
			sort.Slice(hosts, func(i, j int) bool {
				a, ea := netip.ParseAddr(hosts[i].IP)
				z, ez := netip.ParseAddr(hosts[j].IP)
				if ea == nil && ez == nil {
					return a.Compare(z) < 0
				}
				return hosts[i].IP < hosts[j].IP
			})
			for _, h := range hosts {
				rtt := ""
				if h.RTTMs != 0 || hasString(h.Methods, "icmp") {
					rtt = strconv.FormatFloat(round(h.RTTMs, 1), 'f', -1, 64)
				}
				empty(2, "host", "ip", h.IP, "alive", strconv.FormatBool(h.Alive), "methods", list(h.Methods), "mac", h.MAC, "macPrivate", strconv.FormatBool(h.MACPrivate), "vendor", h.Vendor, "hostname", h.Hostname, "type", h.Type, "confidence", strconv.Itoa(h.Confidence), "rttMs", rtt, "openPorts", list(h.OpenPorts), "refusedPorts", list(h.RefusedPorts), "suspect", strconv.FormatBool(h.Suspect))
			}
			for _, x := range r.Errors {
				empty(2, "error", "scope", string(x.Scope), "target", x.Target, "method", x.Method, "message", x.Message)
			}
			close(1, "range")
		}
		for _, x := range d.Errors {
			empty(1, "error", "scope", string(x.Scope), "target", x.Target, "method", x.Method, "message", x.Message)
		}
		close(0, "scan")
	case *model.InterfacesReport:
		if len(d.Interfaces) == 0 && len(d.Errors) == 0 {
			noChildrenClose(0, "interfaces", hdr(d.Document, d.Host))
		} else {
			open(0, "interfaces", hdr(d.Document, d.Host)...)
			for _, x := range d.Interfaces {
				empty(1, "interface", "name", x.Name, "index", strconv.Itoa(x.Index), "mac", x.MAC, "type", string(x.Type), "up", strconv.FormatBool(x.Up), "ipv4", list(x.IPv4), "ipv6", list(x.IPv6), "gateways", list(x.Gateways), "mtu", strconv.Itoa(x.MTU))
			}
			for _, x := range d.Errors {
				empty(1, "error", "scope", string(x.Scope), "target", x.Target, "method", x.Method, "message", x.Message)
			}
			close(0, "interfaces")
		}
	case *model.NeighborsReport:
		if len(d.Neighbors) == 0 && len(d.Errors) == 0 {
			noChildrenClose(0, "neighbors", hdr(d.Document, d.Host))
		} else {
			open(0, "neighbors", hdr(d.Document, d.Host)...)
			for _, x := range d.Neighbors {
				empty(1, "neighbor", "ip", x.IP, "mac", x.MAC, "interface", x.Interface, "interfaceIndex", strconv.Itoa(x.InterfaceIndex), "state", string(x.State), "vendor", x.Vendor)
			}
			for _, x := range d.Errors {
				empty(1, "error", "scope", string(x.Scope), "target", x.Target, "method", x.Method, "message", x.Message)
			}
			close(0, "neighbors")
		}
	case *model.BenchArpReport:
		p := hdr(d.Document, d.Host)
		p = append(p, "kind", string(d.Kind), "target", d.Target, "addresses", strconv.Itoa(d.Addresses), "baseline", strconv.Itoa(d.Baseline), "concurrencyLevels", list(d.Options.ConcurrencyLevels), "repeat", strconv.Itoa(d.Options.Repeat), "timeoutMs", strconv.FormatInt(d.Options.TimeoutMs, 10), "tcpTimeoutMs", strconv.FormatInt(d.Options.TCPTimeoutMs, 10), "redacted", strconv.FormatBool(d.Options.Redacted))
		if len(d.Runs) == 0 && len(d.Errors) == 0 {
			noChildrenClose(0, "bench", p)
		} else {
			open(0, "bench", p...)
			for _, x := range d.Runs {
				empty(1, "run", "concurrency", strconv.Itoa(x.Concurrency), "repeat", strconv.Itoa(x.Repeat), "durationMs", strconv.FormatInt(x.DurationMs, 10), "found", strconv.Itoa(x.Found), "missedBaseline", strconv.Itoa(x.MissedBaseline), "timeouts", strconv.Itoa(x.Timeouts), "avgCallMs", strconv.FormatFloat(round(x.AvgCallMs, 1), 'f', -1, 64), "p95CallMs", strconv.FormatFloat(round(x.P95CallMs, 1), 'f', -1, 64))
			}
			for _, x := range d.Errors {
				empty(1, "error", "scope", string(x.Scope), "target", x.Target, "method", x.Method, "message", x.Message)
			}
			close(0, "bench")
		}
	case *model.BenchRateReport:
		p := hdr(d.Document, d.Host)
		p = append(p, "kind", string(d.Kind), "targets", d.Targets, "addresses", strconv.Itoa(d.Addresses), "methods", list(d.Options.Methods), "rates", list(d.Options.Rates), "ports", list(d.Options.Ports), "timeoutMs", strconv.FormatInt(d.Options.TimeoutMs, 10), "tcpTimeoutMs", strconv.FormatInt(d.Options.TCPTimeoutMs, 10), "events", strconv.FormatBool(d.Options.Events), "redacted", strconv.FormatBool(d.Options.Redacted))
		if d.Security != nil {
			p = append(p, "defenderVersion", d.Security.DefenderVersion, "engineVersion", d.Security.EngineVersion, "signatureVersion", d.Security.SignatureVersion)
			p = append(p, "realtime", d.Security.Realtime)
		}
		if len(d.Runs) == 0 && len(d.Events) == 0 && len(d.Errors) == 0 {
			noChildrenClose(0, "bench", p)
		} else {
			open(0, "bench", p...)
			for _, x := range d.Runs {
				empty(1, "run", "method", x.Method, "rate", strconv.Itoa(x.Rate), "ports", list(x.Ports), "sent", strconv.Itoa(x.Sent), "answered", strconv.Itoa(x.Answered), "open", strconv.Itoa(x.Open), "refused", strconv.Itoa(x.Refused), "durationMs", strconv.FormatInt(x.DurationMs, 10), "actualRate", strconv.FormatFloat(round(x.ActualRate, 1), 'f', -1, 64), "events", strconv.Itoa(x.Events))
			}
			for _, x := range d.Events {
				empty(1, "event", "run", strconv.Itoa(x.Run), "time", stamp(x.Time), "id", strconv.Itoa(x.ID), "level", x.Level, "provider", x.Provider, "message", x.Message)
			}
			for _, x := range d.Errors {
				empty(1, "error", "scope", string(x.Scope), "target", x.Target, "method", x.Method, "message", x.Message)
			}
			close(0, "bench")
		}
	case *model.VersionReport:
		return WriteVersion(w, "xml", *d)
	default:
		return fmt.Errorf("unsupported document type %T", doc)
	}
	_, err := w.Write(b.Bytes())
	return err
}
