// Copyright 2026 OpenSourceOM
// SPDX-License-Identifier: Apache-2.0

package prowler

import (
	"encoding/json"
	"fmt"
	"io"
	"os"
	"strings"
)

type ocsfFinding struct {
	StatusCode string `json:"status_code"`
	Severity   string `json:"severity"`
	Metadata   struct {
		EventCode string `json:"event_code"`
	} `json:"metadata"`
	FindingInfo struct {
		Title string `json:"title"`
		Desc  string `json:"desc"`
	} `json:"finding_info"`
	Resources []struct {
		UID    string `json:"uid"`
		Region string `json:"region"`
		Group  struct {
			Name string `json:"name"`
		} `json:"group"`
	} `json:"resources"`
	Cloud struct {
		Provider string `json:"provider"`
		Region   string `json:"region"`
		Account  struct {
			UID string `json:"uid"`
		} `json:"account"`
	} `json:"cloud"`
}

// failRecord is one AWS FAIL. NodeID is empty when the ARN does not map onto
// an om scan aws id.
type failRecord struct {
	Account  string
	NodeID   string
	Service  string
	CheckID  string
	Title    string
	Desc     string
	Severity string
}

type parsedFile struct {
	Fails           []failRecord
	Accounts        []string
	SkippedPass     int
	SkippedManual   int
	SkippedOther    int
	SkippedProvider int
	SkippedNoCheck  int
}

func parseFile(path string) (parsedFile, error) {
	f, err := os.Open(path)
	if err != nil {
		return parsedFile{}, err
	}
	defer f.Close()
	parsed, err := parse(f)
	if err != nil {
		return parsedFile{}, fmt.Errorf("parse %s: %w", path, err)
	}
	return parsed, nil
}

func parse(r io.Reader) (parsedFile, error) {
	dec := json.NewDecoder(r)
	tok, err := dec.Token()
	if err != nil {
		return parsedFile{}, fmt.Errorf("prowler OCSF file must be a JSON array: %w", err)
	}
	delim, ok := tok.(json.Delim)
	if !ok || delim != '[' {
		return parsedFile{}, fmt.Errorf("prowler OCSF file must be a JSON array")
	}

	var parsed parsedFile
	seenAccounts := map[string]struct{}{}
	for dec.More() {
		var finding ocsfFinding
		if err := dec.Decode(&finding); err != nil {
			return parsedFile{}, err
		}
		note(&parsed, finding, seenAccounts)
	}
	tok, err = dec.Token()
	if err != nil {
		return parsedFile{}, err
	}
	if delim, ok = tok.(json.Delim); !ok || delim != ']' {
		return parsedFile{}, fmt.Errorf("prowler OCSF file must be a JSON array")
	}
	if dec.More() {
		return parsedFile{}, fmt.Errorf("prowler OCSF file must be a JSON array")
	}
	return parsed, nil
}

func note(parsed *parsedFile, finding ocsfFinding, seenAccounts map[string]struct{}) {
	if !isAWS(finding) {
		parsed.SkippedProvider++
		return
	}
	status := strings.ToUpper(strings.TrimSpace(finding.StatusCode))
	switch status {
	case "PASS":
		parsed.SkippedPass++
		addAccount(parsed, seenAccounts, accountOf(finding))
	case "MANUAL":
		parsed.SkippedManual++
		addAccount(parsed, seenAccounts, accountOf(finding))
	case "FAIL":
		addAccount(parsed, seenAccounts, accountOf(finding))
		checkID := strings.TrimSpace(finding.Metadata.EventCode)
		if checkID == "" {
			parsed.SkippedNoCheck++
			return
		}
		uid := ""
		if len(finding.Resources) > 0 {
			uid = finding.Resources[0].UID
		}
		nodeID, _ := graphNodeID(accountOf(finding), uid)
		title := strings.TrimSpace(finding.FindingInfo.Title)
		if title == "" {
			title = checkID
		}
		parsed.Fails = append(parsed.Fails, failRecord{
			Account:  accountOf(finding),
			NodeID:   nodeID,
			Service:  serviceName(finding),
			CheckID:  checkID,
			Title:    title,
			Desc:     strings.TrimSpace(finding.FindingInfo.Desc),
			Severity: finding.Severity,
		})
	default:
		parsed.SkippedOther++
	}
}

func addAccount(parsed *parsedFile, seen map[string]struct{}, account string) {
	account = strings.TrimSpace(account)
	if account == "" {
		return
	}
	if _, ok := seen[account]; ok {
		return
	}
	seen[account] = struct{}{}
	parsed.Accounts = append(parsed.Accounts, account)
}

func isAWS(finding ocsfFinding) bool {
	provider := strings.ToLower(strings.TrimSpace(finding.Cloud.Provider))
	if provider == "aws" {
		return true
	}
	if provider != "" || len(finding.Resources) == 0 {
		return false
	}
	return strings.HasPrefix(finding.Resources[0].UID, "arn:aws")
}

func accountOf(finding ocsfFinding) string {
	if account := strings.TrimSpace(finding.Cloud.Account.UID); account != "" {
		return account
	}
	if len(finding.Resources) == 0 {
		return ""
	}
	_, _, account, _, ok := arnParts(finding.Resources[0].UID)
	if !ok {
		return ""
	}
	return account
}

func serviceName(finding ocsfFinding) string {
	if len(finding.Resources) > 0 {
		if name := strings.ToLower(strings.TrimSpace(finding.Resources[0].Group.Name)); name != "" {
			return name
		}
		if service := arnService(finding.Resources[0].UID); service != "" {
			return service
		}
	}
	return "unknown"
}
