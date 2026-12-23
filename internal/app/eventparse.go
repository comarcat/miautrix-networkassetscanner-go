package app

import (
	"bytes"
	"encoding/xml"
	"fmt"
	"github.com/comarcat/miautrix-network-asset-scanner/src/Miautrix.NetworkScanner.Cli.Go/internal/model"
	"io"
	"strings"
	"time"
)

type rendered struct {
	System struct {
		Provider struct {
			Name string `xml:"Name,attr"`
		} `xml:"Provider"`
		EventID int `xml:"EventID"`
		Level   int `xml:"Level"`
		Time    struct {
			System string `xml:"SystemTime,attr"`
		} `xml:"TimeCreated"`
	} `xml:"System"`
	Rendering struct {
		Message string `xml:"Message"`
	} `xml:"RenderingInfo"`
}

func parseRenderedEvents(b []byte) ([]model.BenchEvent, error) {
	if strings.TrimSpace(string(b)) == "" {
		return []model.BenchEvent{}, nil
	}
	out := []model.BenchEvent{}
	levels := map[int]string{1: "critical", 2: "error", 3: "warning", 4: "information", 5: "verbose"}
	d := xml.NewDecoder(bytes.NewReader(b))
	for {
		tok, e := d.Token()
		if e == io.EOF {
			break
		}
		if e != nil {
			return nil, e
		}
		start, ok := tok.(xml.StartElement)
		if !ok || start.Name.Local != "Event" {
			continue
		}
		var x rendered
		if e := d.DecodeElement(&x, &start); e != nil {
			return nil, e
		}
		t, e := time.Parse(time.RFC3339Nano, x.System.Time.System)
		if e != nil {
			return nil, fmt.Errorf("parse event time: %w", e)
		}
		out = append(out, model.BenchEvent{Time: t, ID: x.System.EventID, Level: levels[x.System.Level], Provider: x.System.Provider.Name, Message: x.Rendering.Message})
	}
	return out, nil
}

func assignEventRuns(events []model.BenchEvent, starts, ends []time.Time) ([]model.BenchEvent, []int) {
	counts := make([]int, len(starts))
	for i := range events {
		for j := range starts {
			if !events[i].Time.Before(starts[j]) && events[i].Time.Before(ends[j]) {
				events[i].Run = j + 1
				counts[j]++
				break
			}
		}
	}
	return events, counts
}
