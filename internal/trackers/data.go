package trackers

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
)

// Tracker is a tracker of the Exodus Privacy database, enriched with the
// data types tweasel has observed it transmit.
type Tracker struct {
	ID               int      `json:"id"`
	Name             string   `json:"name"`
	Website          string   `json:"website,omitempty"`
	Categories       []string `json:"categories,omitempty"`
	CodeSignatures   []string `json:"code_signatures"`
	NetworkSignature string   `json:"network_signature,omitempty"`

	// DataTypes are human-readable names of the data the tracker is known
	// to transmit, from tweasel; empty if tweasel does not cover it.
	DataTypes []string `json:"-"`
}

// Database is the tracker data shipped with Jarsight.
type Database struct {
	// Attribution must be shown in reports that use the database (ODbL).
	Attribution string
	Retrieved   string
	Trackers    []*Tracker
}

type exodusFile struct {
	Source      string     `json:"source"`
	License     string     `json:"license"`
	Attribution string     `json:"attribution"`
	Retrieved   string     `json:"retrieved"`
	Trackers    []*Tracker `json:"trackers"`
}

type tweaselFile struct {
	Source    string            `json:"source"`
	License   string            `json:"license"`
	Retrieved string            `json:"retrieved"`
	Labels    map[string]string `json:"labels"`
	Trackers  []struct {
		Slug      string   `json:"slug"`
		Name      string   `json:"name"`
		ExodusID  int      `json:"exodus_id"`
		DataTypes []string `json:"data_types"`
	} `json:"trackers"`
}

func decodeStrict(b []byte, v any) error {
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.DisallowUnknownFields()
	return dec.Decode(v)
}

// loadDatabase parses and validates the Exodus file and merges the tweasel
// data into it by Exodus ID.
func loadDatabase(exodus, tweasel []byte) (*Database, error) {
	var ef exodusFile
	if err := decodeStrict(exodus, &ef); err != nil {
		return nil, fmt.Errorf("exodus trackers: %w", err)
	}
	if ef.Attribution == "" || !strings.Contains(ef.License, "ODbL") {
		return nil, errors.New("exodus trackers: missing attribution or license")
	}
	byID := map[int]*Tracker{}
	for _, t := range ef.Trackers {
		switch {
		case t.ID <= 0 || t.Name == "":
			return nil, fmt.Errorf("exodus trackers: entry without id or name: %+v", t)
		case byID[t.ID] != nil:
			return nil, fmt.Errorf("exodus trackers: duplicate id %d", t.ID)
		case len(t.CodeSignatures) == 0:
			return nil, fmt.Errorf("exodus trackers: %d (%s) has no code signature", t.ID, t.Name)
		}
		for _, s := range t.CodeSignatures {
			if strings.Trim(s, ".") == "" {
				return nil, fmt.Errorf("exodus trackers: %d (%s): empty signature", t.ID, t.Name)
			}
		}
		byID[t.ID] = t
	}

	var tf tweaselFile
	if err := decodeStrict(tweasel, &tf); err != nil {
		return nil, fmt.Errorf("tweasel trackers: %w", err)
	}
	for _, tt := range tf.Trackers {
		t := byID[tt.ExodusID]
		if t == nil {
			continue // not in Exodus, or no Exodus ID: no code signature to attach it to
		}
		for _, d := range tt.DataTypes {
			label := tf.Labels[d]
			if label == "" {
				return nil, fmt.Errorf("tweasel trackers: %s: no label for data type %q", tt.Slug, d)
			}
			t.DataTypes = append(t.DataTypes, label)
		}
	}
	return &Database{Attribution: ef.Attribution, Retrieved: ef.Retrieved, Trackers: ef.Trackers}, nil
}
