package app

import (
	"github.com/comarcat/miautrix-network-asset-scanner/src/Miautrix.NetworkScanner.Cli.Go/internal/model"
	"testing"
	"time"
)

const defenderEventFixture = `<?xml version="1.0" encoding="utf-8"?>
<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event"><System><Provider Name="Microsoft-Windows-Windows Defender"/><EventID>1116</EventID><Level>3</Level><TimeCreated SystemTime="2026-12-22T12:00:00.123Z"/><Computer>workstation-1</Computer></System><EventData><Data Name="Threat Name">Test.Threat</Data><Data Name="Path">C:\\sample.exe</Data><Data Name="Detection User">DOMAIN\\user</Data></EventData><RenderingInfo><Message>Threat detected</Message></RenderingInfo></Event>
<?xml version="1.0" encoding="utf-8"?>
<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event"><System><Provider Name="Microsoft-Windows-Windows Defender"/><EventID>1117</EventID><Level>4</Level><TimeCreated SystemTime="2026-12-22T12:00:01.000Z"/><Computer>workstation-1</Computer></System><EventData><Data Name="Threat Name">Test.Threat</Data><Data Name="Action">Quarantine</Data><Data Name="Status">Success</Data></EventData><RenderingInfo><Message>Action taken</Message></RenderingInfo></Event>
<?xml version="1.0" encoding="utf-8"?>
<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event"><System><Provider Name="Microsoft-Windows-Windows Defender"/><EventID>5007</EventID><Level>4</Level><TimeCreated SystemTime="2026-12-22T12:00:02.000Z"/><Computer>workstation-1</Computer></System><EventData><Data Name="Old Value">0</Data><Data Name="New Value">1</Data><Data Name="Path">Real-Time Protection</Data></EventData><RenderingInfo><Message>Configuration changed</Message></RenderingInfo></Event>`

func TestParseRenderedEvents(t *testing.T) {
	e, err := parseRenderedEvents([]byte(defenderEventFixture))
	if err != nil || len(e) != 3 || e[0].ID != 1116 || e[1].ID != 1117 || e[2].ID != 5007 || e[0].Level != "warning" || e[1].Level != "information" {
		t.Fatalf("%+v, %v", e, err)
	}
}
func TestParseRenderedEventsEmpty(t *testing.T) {
	e, err := parseRenderedEvents(nil)
	if err != nil || len(e) != 0 {
		t.Fatalf("%v %v", e, err)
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
