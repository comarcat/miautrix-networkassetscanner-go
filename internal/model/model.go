package model

import "time"

type Document struct {
	Tool        string
	Version     string
	Command     string
	StartedAt   time.Time
	CompletedAt time.Time
	DurationMs  int64
}
type Host struct {
	OS            string
	OSVersion     string
	Arch          string
	User          string
	Elevated      bool
	Admin         bool
	Integrity     string
	RestrictedSid bool
	Service       bool
}
type Options struct {
	Methods          []string
	Ports            []int
	Rate             int
	Concurrency      int
	TimeoutMs        int
	TCPTimeoutMs     int
	Retries          int
	RefusalThreshold float64
	RefusalMin       int
	Redacted         bool
}
type ScanReport struct {
	Document
	Host     Host
	Options  Options
	Excluded []string
	Ranges   []Range
	Errors   []Error
}
type Range struct {
	Target          string
	Interface       string
	InterfaceIndex  int
	Reach           Reach
	Addresses       int
	Alive           int
	Suspect         int
	RefusalRatio    float64
	SuspectRefusals bool
	DurationMs      int64
	Hosts           []HostResult
	Errors          []Error
}
type HostResult struct {
	IP           string
	Alive        bool
	Methods      []string
	MAC          string
	MACPrivate   bool
	Vendor       string
	Hostname     string
	Type         string
	Confidence   int
	RTTMs        float64
	OpenPorts    []int
	RefusedPorts []int
	Suspect      bool
}
type ErrorScope string
type Error struct {
	Scope   ErrorScope
	Target  string
	Method  string
	Message string
}
type InterfacesReport struct {
	Document
	Host       Host
	Interfaces []Interface
	Errors     []Error
}
type Interface struct {
	Name     string
	Index    int
	MAC      string
	Type     InterfaceType
	Up       bool
	IPv4     []string
	IPv6     []string
	Gateways []string
	MTU      int
}
type NeighborsReport struct {
	Document
	Host      Host
	Neighbors []Neighbor
	Errors    []Error
}
type Neighbor struct {
	IP             string
	MAC            string
	Interface      string
	InterfaceIndex int
	State          NeighborState
	Vendor         string
}
type BenchArpReport struct {
	Document
	Host      Host
	Kind      BenchKind
	Target    string
	Addresses int
	Baseline  int
	Options   BenchOptions
	Errors    []Error
	Runs      []BenchArpRun
}
type BenchOptions struct {
	ConcurrencyLevels []int
	Repeat            int
	Methods           []string
	Rates             []int
	Ports             []int
	TimeoutMs         int64
	TCPTimeoutMs      int64
	Events            bool
	Redacted          bool
}
type BenchArpRun struct {
	Concurrency    int
	Repeat         int
	DurationMs     int64
	Found          int
	MissedBaseline int
	Timeouts       int
	AvgCallMs      float64
	P95CallMs      float64
}
type BenchRateReport struct {
	Document
	Host      Host
	Kind      BenchKind
	Targets   string
	Addresses int
	Options   BenchOptions
	Security  *Security
	Runs      []BenchRateRun
	Errors    []Error
	Events    []BenchEvent
}
type BenchRateRun struct {
	Method     string
	Rate       int
	Ports      []int
	Sent       int
	Answered   int
	Open       int
	Refused    int
	DurationMs int64
	ActualRate float64
	Events     int
}
type BenchEvent struct {
	Run      int // 1-based index of the run this event fell in.
	Time     time.Time
	ID       int
	Level    string
	Provider string
	Message  string
}
type Security struct {
	DefenderVersion  string
	EngineVersion    string
	SignatureVersion string
	Realtime         string
}
type VersionReport struct {
	Tool    string
	Version string
	OS      string
	Arch    string
	Go      string
}

const (
	DeviceUnknown             = "Unknown"
	DeviceWindowsWorkstation  = "WindowsWorkstation"
	DeviceWindowsServer       = "WindowsServer"
	DeviceLinuxServer         = "LinuxServer"
	DeviceUnix                = "Unix"
	DeviceVMwareHost          = "VMwareHost"
	DeviceHyperVHost          = "HyperVHost"
	DeviceSwitch              = "Switch"
	DeviceRouter              = "Router"
	DeviceFirewall            = "Firewall"
	DeviceWirelessAccessPoint = "WirelessAccessPoint"
	DevicePrinter             = "Printer"
	DeviceNas                 = "Nas"
	DeviceUps                 = "Ups"
	DeviceIpCamera            = "IpCamera"
	DeviceVoipPhone           = "VoipPhone"
	DeviceIoT                 = "IoT"
	DeviceVirtualMachine      = "VirtualMachine"
)

const (
	MethodARP  = "arp"
	MethodICMP = "icmp"
	MethodTCP  = "tcp"
	MethodDNS  = "dns"
)

type Reach string

const (
	ReachOnlink Reach = "onlink"
	ReachRouted Reach = "routed"
)

type NeighborState string

const (
	NeighborReachable  NeighborState = "reachable"
	NeighborStale      NeighborState = "stale"
	NeighborDelay      NeighborState = "delay"
	NeighborProbe      NeighborState = "probe"
	NeighborIncomplete NeighborState = "incomplete"
	NeighborPermanent  NeighborState = "permanent"
	NeighborUnknown    NeighborState = "unknown"
)

type BenchKind string

const (
	BenchARP  BenchKind = "arp"
	BenchRate BenchKind = "rate"
)

type InterfaceType string

const (
	InterfaceEthernet InterfaceType = "ethernet"
	InterfaceWiFi     InterfaceType = "wifi"
	InterfaceLoopback InterfaceType = "loopback"
	InterfaceTunnel   InterfaceType = "tunnel"
	InterfaceOther    InterfaceType = "other"
)
const (
	ScopeGlobal ErrorScope = "global"
	ScopeRange  ErrorScope = "range"
	ScopeHost   ErrorScope = "host"
)
