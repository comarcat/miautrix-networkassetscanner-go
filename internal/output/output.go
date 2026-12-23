package output

import (
	"bytes"
	"encoding/json"
	"encoding/xml"
	"fmt"
	"io"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/comarcat/miautrix-network-asset-scanner/src/Miautrix.NetworkScanner.Cli.Go/internal/model"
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
	RestrictedSid bool   `json:"restrictedSid"`
	Service       bool   `json:"service"`
}
type docJSON struct {
	Tool        string   `json:"tool"`
	Version     string   `json:"version"`
	Command     string   `json:"command"`
	StartedAt   string   `json:"startedAt"`
	CompletedAt string   `json:"completedAt"`
	DurationMs  int64    `json:"durationMs"`
	Host        hostJSON `json:"host"`
}
type optsJSON struct {
	Methods          []string `json:"methods,omitempty"`
	Ports            []int    `json:"ports,omitempty"`
	Rate             int      `json:"rate,omitempty"`
	Concurrency      int      `json:"concurrency,omitempty"`
	TimeoutMs        int64    `json:"timeoutMs,omitempty"`
	Retries          int      `json:"retries,omitempty"`
	RefusalThreshold float64  `json:"refusalThreshold,omitempty"`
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
	RefusalRatio    float64          `json:"refusalRatio"`
	SuspectRefusals bool             `json:"suspectRefusals"`
	DurationMs      int64            `json:"durationMs"`
	Hosts           []hostResultJSON `json:"hosts"`
	Errors          []errJSON        `json:"errors"`
}
type scanJSON struct {
	docJSON
	Options  optsJSON    `json:"options"`
	Excluded []string    `json:"excluded,omitempty"`
	Ranges   []rangeJSON `json:"ranges"`
	Errors   []errJSON   `json:"errors"`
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
	Interfaces []ifaceJSON `json:"interfaces"`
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
	Neighbors []neighborJSON `json:"neighbors"`
}
type benchOptsJSON struct {
	ConcurrencyLevels []int    `json:"concurrencyLevels,omitempty"`
	Repeat            int      `json:"repeat,omitempty"`
	Methods           []string `json:"methods,omitempty"`
	Rates             []int    `json:"rates,omitempty"`
	Ports             []int    `json:"ports,omitempty"`
	TimeoutMs         int64    `json:"timeoutMs,omitempty"`
	Events            bool     `json:"events,omitempty"`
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
	Runs      []arpRunJSON    `json:"runs"`
}
type securityJSON struct {
	DefenderVersion  string `json:"defenderVersion,omitempty"`
	EngineVersion    string `json:"engineVersion,omitempty"`
	SignatureVersion string `json:"signatureVersion,omitempty"`
	Realtime         *bool  `json:"realtime,omitempty"`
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
	Run      int    `json:"run"`
	Time     string `json:"time"`
	ID       int    `json:"id"`
	Level    string `json:"level"`
	Provider string `json:"provider,omitempty"`
	Message  string `json:"message,omitempty"`
}
type rateJSON struct {
	docJSON
	Kind      model.BenchKind `json:"kind"`
	Targets   string          `json:"targets"`
	Addresses int             `json:"addresses"`
	Options   benchOptsJSON   `json:"options"`
	Security  *securityJSON   `json:"security,omitempty"`
	Runs      []rateRunJSON   `json:"runs"`
	Events    []eventJSON     `json:"events"`
}

func base(d model.Document, h model.Host) docJSON {
	return docJSON{d.Tool, d.Version, d.Command, stamp(d.StartedAt), stamp(d.CompletedAt), d.DurationMs, hostJSON{h.OS, h.OSVersion, h.Arch, h.User, h.Elevated, h.RestrictedSid, h.Service}}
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
func floatp(v float64) *float64 {
	if v == 0 {
		return nil
	}
	return &v
}
func options(o model.Options) optsJSON {
	o.RefusalThreshold = round(o.RefusalThreshold, 2)
	return optsJSON{o.Methods, o.Ports, o.Rate, o.Concurrency, int64(o.TimeoutMs), o.Retries, o.RefusalThreshold, o.Redacted}
}
func boptions(o model.BenchOptions) benchOptsJSON {
	return benchOptsJSON{o.ConcurrencyLevels, o.Repeat, o.Methods, o.Rates, o.Ports, o.TimeoutMs, o.Events, o.Redacted}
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
		q := rangeJSON{r.Target, r.Interface, intp(r.InterfaceIndex), r.Reach, r.Addresses, r.Alive, round(r.RefusalRatio, 2), r.SuspectRefusals, r.DurationMs, []hostResultJSON{}, errorsView(r.Errors)}
		for _, h := range r.Hosts {
			q.Hosts = append(q.Hosts, hostResultJSON{h.IP, h.Alive, h.Methods, h.MAC, h.MACPrivate, h.Vendor, h.Hostname, h.Type, intp(h.Confidence), floatp(round(h.RTTMs, 1)), h.OpenPorts, h.RefusedPorts, h.Suspect})
		}
		v.Ranges = append(v.Ranges, q)
	}
	if v.Ranges == nil {
		v.Ranges = []rangeJSON{}
	}
	if v.Errors == nil {
		v.Errors = []errJSON{}
	}
	return v
}
func interfacesView(d model.InterfacesReport) any {
	v := interfacesJSON{docJSON: base(d.Document, d.Host)}
	for _, x := range d.Interfaces {
		v.Interfaces = append(v.Interfaces, ifaceJSON{x.Name, x.Index, x.MAC, x.Type, x.Up, x.IPv4, x.IPv6, x.Gateways, intp(x.MTU)})
	}
	if v.Interfaces == nil {
		v.Interfaces = []ifaceJSON{}
	}
	return v
}
func neighborsView(d model.NeighborsReport) any {
	v := neighborsJSON{docJSON: base(d.Document, d.Host)}
	for _, x := range d.Neighbors {
		v.Neighbors = append(v.Neighbors, neighborJSON{x.IP, x.MAC, x.Interface, intp(x.InterfaceIndex), x.State, x.Vendor})
	}
	if v.Neighbors == nil {
		v.Neighbors = []neighborJSON{}
	}
	return v
}
func arpView(d model.BenchArpReport) any {
	v := arpJSON{docJSON: base(d.Document, d.Host), Kind: d.Kind, Target: d.Target, Addresses: d.Addresses, Baseline: d.Baseline, Options: boptions(d.Options)}
	for _, x := range d.Runs {
		v.Runs = append(v.Runs, arpRunJSON{x.Concurrency, x.Repeat, x.DurationMs, x.Found, x.MissedBaseline, x.Timeouts, round(x.AvgCallMs, 1), round(x.P95CallMs, 1)})
	}
	if v.Runs == nil {
		v.Runs = []arpRunJSON{}
	}
	return v
}
func rateView(d model.BenchRateReport) any {
	v := rateJSON{docJSON: base(d.Document, d.Host), Kind: d.Kind, Targets: d.Targets, Addresses: d.Addresses, Options: boptions(d.Options)}
	if d.Security != nil {
		q := d.Security
		v.Security = &securityJSON{q.DefenderVersion, q.EngineVersion, q.SignatureVersion, &q.Realtime}
	}
	for _, x := range d.Runs {
		v.Runs = append(v.Runs, rateRunJSON{x.Method, x.Rate, x.Ports, x.Sent, x.Answered, x.Open, x.Refused, x.DurationMs, round(x.ActualRate, 1), x.Events})
	}
	for _, x := range d.Events {
		v.Events = append(v.Events, eventJSON{x.Run, stamp(x.Time), x.ID, x.Level, x.Provider, x.Message})
	}
	if v.Runs == nil {
		v.Runs = []rateRunJSON{}
	}
	if v.Events == nil {
		v.Events = []eventJSON{}
	}
	return v
}
func round(v float64, n int) float64 {
	p := 1.0
	for i := 0; i < n; i++ {
		p *= 10
	}
	return float64(int(v*p+0.5)) / p
}
func WriteVersion(w io.Writer, f string, v model.VersionReport) error {
	if f == "json" {
		return jsonWrite(w, versionJSON{v.Tool, v.Version, v.OS, v.Arch, v.Go})
	}
	if f == "xml" {
		b := []byte(fmt.Sprintf("<version tool=%q version=%q os=%q arch=%q go=%q/>\n", v.Tool, v.Version, v.OS, v.Arch, v.Go)) // retained legacy escaping and byte order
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
		_ = b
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
func Redact(doc any) any {
	clone := func(src, dst any) bool {
		b, err := json.Marshal(src)
		return err == nil && json.Unmarshal(b, dst) == nil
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
			return d
		}
		v := new(model.ScanReport)
		if !clone(d, v) {
			return nil
		}
		v.Options.Redacted = true
		v.Host.User = "redacted"
		mapIP := map[string]string{}
		for i := range v.Ranges {
			r := &v.Ranges[i]
			mapIP[r.Target] = fmt.Sprintf("range%d", i+1)
			r.Target = fmt.Sprintf("range%d", i+1)
			sort.Slice(r.Hosts, func(a, b int) bool { return r.Hosts[a].IP < r.Hosts[b].IP })
			for j := range r.Hosts {
				h := &r.Hosts[j]
				mask := fmt.Sprintf("r%d.h%d", i+1, j+1)
				mapIP[h.IP] = mask
				h.IP = mask
				h.MAC = maskMAC(h.MAC)
				if h.Hostname != "" {
					h.Hostname = fmt.Sprintf("host-%d", j+1)
				}
			}
			if r.Interface != "" {
				r.Interface = fmt.Sprintf("if%d", r.InterfaceIndex)
			}
		}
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
			if v.Errors[i].Target != "" {
				v.Errors[i].Target = replace(v.Errors[i].Target)
			}
		}
		for i := range v.Ranges {
			for j := range v.Ranges[i].Errors {
				if v.Ranges[i].Errors[j].Target != "" {
					v.Ranges[i].Errors[j].Target = replace(v.Ranges[i].Errors[j].Target)
				}
			}
		}
		return v
	case *model.NeighborsReport:
		if d == nil {
			return d
		}
		v := new(model.NeighborsReport)
		clone(d, v)
		v.Host.User = "redacted"
		for i := range v.Neighbors {
			v.Neighbors[i].IP = fmt.Sprintf("r1.h%d", i+1)
			v.Neighbors[i].MAC = maskMAC(v.Neighbors[i].MAC)
			v.Neighbors[i].Interface = fmt.Sprintf("if%d", v.Neighbors[i].InterfaceIndex)
		}
		return v
	case *model.InterfacesReport:
		if d == nil {
			return d
		}
		v := new(model.InterfacesReport)
		clone(d, v)
		v.Host.User = "redacted"
		for i := range v.Interfaces {
			v.Interfaces[i].Name = fmt.Sprintf("if%d", v.Interfaces[i].Index)
			v.Interfaces[i].MAC = maskMAC(v.Interfaces[i].MAC)
		}
		return v
	case *model.BenchArpReport:
		if d == nil {
			return d
		}
		v := new(model.BenchArpReport)
		clone(d, v)
		v.Options.Redacted = true
		v.Host.User = "redacted"
		v.Target = "range1"
		return v
	case *model.BenchRateReport:
		if d == nil {
			return d
		}
		v := new(model.BenchRateReport)
		clone(d, v)
		v.Options.Redacted = true
		v.Host.User = "redacted"
		v.Targets = "range1"
		for i := range v.Events {
			v.Events[i].Message = ""
		}
		return v
	case *model.VersionReport:
		if d == nil {
			return d
		}
		v := *d
		return &v
	case model.VersionReport:
		return d
	default:
		return nil
	}
}
func writeXML(w io.Writer, doc any) error {
	var b bytes.Buffer
	e := xml.NewEncoder(&b)
	e.Indent("", "  ")
	attrs := func(p ...string) []xml.Attr {
		a := []xml.Attr{}
		for i := 0; i+1 < len(p); i += 2 {
			if p[i+1] != "" && !(p[i+1] == "0" && (p[i] == "interfaceIndex" || p[i] == "mtu" || p[i] == "confidence" || p[i] == "rttMs")) {
				a = append(a, xml.Attr{Name: xml.Name{Local: p[i]}, Value: p[i+1]})
			}
		}
		return a
	}
	start := func(n string, p ...string) error {
		return e.EncodeToken(xml.StartElement{Name: xml.Name{Local: n}, Attr: attrs(p...)})
	}
	end := func(n string) error { return e.EncodeToken(xml.EndElement{Name: xml.Name{Local: n}}) }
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
		return []string{"tool", d.Tool, "version", d.Version, "command", d.Command, "startedAt", stamp(d.StartedAt), "completedAt", stamp(d.CompletedAt), "durationMs", strconv.FormatInt(d.DurationMs, 10), "os", h.OS, "osVersion", h.OSVersion, "arch", h.Arch, "user", h.User, "elevated", strconv.FormatBool(h.Elevated), "restrictedSid", strconv.FormatBool(h.RestrictedSid), "service", strconv.FormatBool(h.Service)}
	}
	child := func(n string, p ...string) error {
		if er := e.EncodeToken(xml.StartElement{Name: xml.Name{Local: n}, Attr: attrs(p...)}); er != nil {
			return er
		}
		return e.EncodeToken(xml.EndElement{Name: xml.Name{Local: n}})
	}
	switch d := doc.(type) {
	case *model.ScanReport:
		p := hdr(d.Document, d.Host)
		p = append(p, "methods", list(d.Options.Methods), "ports", list(d.Options.Ports), "rate", strconv.Itoa(d.Options.Rate), "concurrency", strconv.Itoa(d.Options.Concurrency), "timeoutMs", strconv.Itoa(d.Options.TimeoutMs), "retries", strconv.Itoa(d.Options.Retries), "refusalThreshold", strconv.FormatFloat(round(d.Options.RefusalThreshold, 2), 'f', -1, 64), "redacted", strconv.FormatBool(d.Options.Redacted), "excluded", list(d.Excluded))
		if er := start("scan", p...); er != nil {
			return er
		}
		for _, r := range d.Ranges {
			if er := start("range", "target", r.Target, "interface", r.Interface, "interfaceIndex", strconv.Itoa(r.InterfaceIndex), "reach", string(r.Reach), "addresses", strconv.Itoa(r.Addresses), "alive", strconv.Itoa(r.Alive), "refusalRatio", strconv.FormatFloat(round(r.RefusalRatio, 2), 'f', -1, 64), "suspectRefusals", strconv.FormatBool(r.SuspectRefusals), "durationMs", strconv.FormatInt(r.DurationMs, 10)); er != nil {
				return er
			}
			for _, h := range r.Hosts {
				if er := child("host", "ip", h.IP, "alive", strconv.FormatBool(h.Alive), "methods", list(h.Methods), "mac", h.MAC, "macPrivate", strconv.FormatBool(h.MACPrivate), "vendor", h.Vendor, "hostname", h.Hostname, "type", h.Type, "confidence", strconv.Itoa(h.Confidence), "rttMs", strconv.FormatFloat(round(h.RTTMs, 1), 'f', -1, 64), "openPorts", list(h.OpenPorts), "refusedPorts", list(h.RefusedPorts), "suspect", strconv.FormatBool(h.Suspect)); er != nil {
					return er
				}
			}
			for _, x := range r.Errors {
				if er := child("error", "scope", string(x.Scope), "target", x.Target, "method", x.Method, "message", x.Message); er != nil {
					return er
				}
			}
			if er := end("range"); er != nil {
				return er
			}
		}
		for _, x := range d.Errors {
			if er := child("error", "scope", string(x.Scope), "target", x.Target, "method", x.Method, "message", x.Message); er != nil {
				return er
			}
		}
		if er := end("scan"); er != nil {
			return er
		}
	case *model.InterfacesReport:
		p := hdr(d.Document, d.Host)
		if er := start("interfaces", p...); er != nil {
			return er
		}
		for _, x := range d.Interfaces {
			if er := child("interface", "name", x.Name, "index", strconv.Itoa(x.Index), "mac", x.MAC, "type", string(x.Type), "up", strconv.FormatBool(x.Up), "ipv4", list(x.IPv4), "ipv6", list(x.IPv6), "gateways", list(x.Gateways), "mtu", strconv.Itoa(x.MTU)); er != nil {
				return er
			}
		}
		if er := end("interfaces"); er != nil {
			return er
		}
	case *model.NeighborsReport:
		if er := start("neighbors", hdr(d.Document, d.Host)...); er != nil {
			return er
		}
		for _, x := range d.Neighbors {
			if er := child("neighbor", "ip", x.IP, "mac", x.MAC, "interface", x.Interface, "interfaceIndex", strconv.Itoa(x.InterfaceIndex), "state", string(x.State), "vendor", x.Vendor); er != nil {
				return er
			}
		}
		if er := end("neighbors"); er != nil {
			return er
		}
	case *model.BenchArpReport:
		p := hdr(d.Document, d.Host)
		p = append(p, "kind", string(d.Kind), "target", d.Target, "addresses", strconv.Itoa(d.Addresses), "baseline", strconv.Itoa(d.Baseline), "concurrencyLevels", list(d.Options.ConcurrencyLevels), "repeat", strconv.Itoa(d.Options.Repeat), "timeoutMs", strconv.FormatInt(d.Options.TimeoutMs, 10), "redacted", strconv.FormatBool(d.Options.Redacted))
		if er := start("bench", p...); er != nil {
			return er
		}
		for _, x := range d.Runs {
			if er := child("run", "concurrency", strconv.Itoa(x.Concurrency), "repeat", strconv.Itoa(x.Repeat), "durationMs", strconv.FormatInt(x.DurationMs, 10), "found", strconv.Itoa(x.Found), "missedBaseline", strconv.Itoa(x.MissedBaseline), "timeouts", strconv.Itoa(x.Timeouts), "avgCallMs", strconv.FormatFloat(round(x.AvgCallMs, 1), 'f', -1, 64), "p95CallMs", strconv.FormatFloat(round(x.P95CallMs, 1), 'f', -1, 64)); er != nil {
				return er
			}
		}
		if er := end("bench"); er != nil {
			return er
		}
	case *model.VersionReport:
		return WriteVersion(w, "xml", *d)
	case *model.BenchRateReport:
		p := hdr(d.Document, d.Host)
		p = append(p, "kind", string(d.Kind), "targets", d.Targets, "addresses", strconv.Itoa(d.Addresses), "methods", list(d.Options.Methods), "rates", list(d.Options.Rates), "ports", list(d.Options.Ports), "timeoutMs", strconv.FormatInt(d.Options.TimeoutMs, 10), "events", strconv.FormatBool(d.Options.Events), "redacted", strconv.FormatBool(d.Options.Redacted))
		if d.Security != nil {
			p = append(p, "defenderVersion", d.Security.DefenderVersion, "engineVersion", d.Security.EngineVersion, "signatureVersion", d.Security.SignatureVersion, "realtime", strconv.FormatBool(d.Security.Realtime))
		}
		if er := start("bench", p...); er != nil {
			return er
		}
		for _, x := range d.Runs {
			if er := child("run", "method", x.Method, "rate", strconv.Itoa(x.Rate), "ports", list(x.Ports), "sent", strconv.Itoa(x.Sent), "answered", strconv.Itoa(x.Answered), "open", strconv.Itoa(x.Open), "refused", strconv.Itoa(x.Refused), "durationMs", strconv.FormatInt(x.DurationMs, 10), "actualRate", strconv.FormatFloat(round(x.ActualRate, 1), 'f', -1, 64), "events", strconv.Itoa(x.Events)); er != nil {
				return er
			}
		}
		for _, x := range d.Events {
			if er := child("event", "run", strconv.Itoa(x.Run), "time", stamp(x.Time), "id", strconv.Itoa(x.ID), "level", x.Level, "provider", x.Provider, "message", x.Message); er != nil {
				return er
			}
		}
		if er := end("bench"); er != nil {
			return er
		}
	default:
		return fmt.Errorf("unsupported document type %T", doc)
	}
	if er := e.Flush(); er != nil {
		return er
	}
	// encoding/xml emits explicit end tags for empty token pairs; use XML's
	// canonical self-closing form for the leaf records in this format.
	s := b.String()
	for _, n := range []string{"host", "error", "interface", "neighbor", "run", "event", "range", "scan", "interfaces", "neighbors", "bench"} {
		s = strings.ReplaceAll(s, "></"+n+">", "/>")
	}
	b.Reset()
	b.WriteString(s)
	b.WriteByte('\n')
	_, er := w.Write(b.Bytes())
	return er
}
