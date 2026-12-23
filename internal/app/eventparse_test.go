package app

import (
	"github.com/comarcat/miautrix-network-asset-scanner/src/Miautrix.NetworkScanner.Cli.Go/internal/model"
	"testing"
	"time"
)

func TestParseRenderedEvents(t *testing.T) {
	b := []byte(`<Events><Event><System><Provider Name="Microsoft-Windows-Windows Defender"/><EventID>1116</EventID><Level>3</Level><TimeCreated SystemTime="2026-12-22T12:00:00.123Z"/></System><RenderingInfo><Message>threat</Message></RenderingInfo></Event></Events>`)
	e, err := parseRenderedEvents(b)
	if err != nil || len(e) != 1 || e[0].ID != 1116 || e[0].Level != "warning" || e[0].Message != "threat" {
		t.Fatalf("%+v, %v", e, err)
	}
}
func TestAssignEventRuns(t *testing.T) {
	s := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	ev := []model.BenchEvent{{Time: s.Add(time.Second)}, {Time: s.Add(3 * time.Second)}}
	got, c := assignEventRuns(ev, []time.Time{s, s.Add(2 * time.Second)}, []time.Time{s.Add(2 * time.Second), s.Add(4 * time.Second)})
	if got[0].Run != 1 || got[1].Run != 2 || c[0] != 1 || c[1] != 1 {
		t.Fatalf("events=%+v counts=%v", got, c)
	}
}
