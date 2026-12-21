// Package honeydetect evaluates passive service observations against static
// honeypot fingerprints. Scores describe fingerprint matches, not proof that a
// service is a honeypot: real services can share the same default banners.
package honeydetect

import (
	_ "embed"
	"encoding/json"
	"fmt"
	"os"
	"strings"
)

// ServiceView contains observations collected from a single service.
type ServiceView struct {
	Port        int    `json:"port"`
	Banner      string `json:"banner"`
	Title       string `json:"title"`
	Body        string `json:"body"`
	CertSubject string `json:"cert_subject"`
	CertIssuer  string `json:"cert_issuer"`
	FaviconHash string `json:"favicon_hash"`
}

// Signature associates an AND rule with its product and public source.
type Signature struct {
	Name       string    `json:"name"`
	Product    string    `json:"product"`
	Source     string    `json:"source"`
	Confidence float64   `json:"confidence"`
	Match      MatchRule `json:"match"`
}

// MatchRule requires every populated field to match. A nil Port is unrestricted;
// FaviconHash requires exact equality, while Substr fields ignore case.
type MatchRule struct {
	Port              *int   `json:"port,omitempty"`
	BannerSubstr      string `json:"banner_substr,omitempty"`
	HTTPTitleSubstr   string `json:"http_title_substr,omitempty"`
	HTTPBodySubstr    string `json:"http_body_substr,omitempty"`
	CertSubjectSubstr string `json:"cert_subject_substr,omitempty"`
	CertIssuerSubstr  string `json:"cert_issuer_substr,omitempty"`
	FaviconHash       string `json:"favicon_hash,omitempty"`
}

//go:embed signatures.json
var embeddedSignatures []byte

// Embedded returns a fresh copy of the bundled signature set.
func Embedded() ([]Signature, error) {
	var sigs []Signature
	err := json.Unmarshal(embeddedSignatures, &sigs)
	return sigs, err
}

// Load reads a JSON signature array, falling back to Embedded on read or parse
// errors. A valid empty array intentionally disables all signatures.
func Load(path string) ([]Signature, error) {
	data, err := os.ReadFile(path)
	if err == nil {
		var sigs []Signature
		if err := json.Unmarshal(data, &sigs); err == nil {
			return sigs, nil
		}
	}
	return Embedded()
}

// Evaluate returns the highest matching confidence and evidence for every match
// in input order. An entirely empty rule never matches.
func Evaluate(view ServiceView, sigs []Signature) (score float64, evidence []string) {
	for _, sig := range sigs {
		if !sig.Match.matches(view) {
			continue
		}
		if sig.Confidence > score {
			score = sig.Confidence
		}
		evidence = append(evidence, fmt.Sprintf("%s(%s, %.2f)", sig.Name, sig.Product, sig.Confidence))
	}
	return score, evidence
}

func (rule MatchRule) matches(view ServiceView) bool {
	populated := rule.Port != nil || rule.FaviconHash != ""
	if rule.Port != nil && *rule.Port != view.Port {
		return false
	}
	if rule.FaviconHash != "" && rule.FaviconHash != view.FaviconHash {
		return false
	}
	for _, pair := range [][2]string{
		{view.Banner, rule.BannerSubstr},
		{view.Title, rule.HTTPTitleSubstr},
		{view.Body, rule.HTTPBodySubstr},
		{view.CertSubject, rule.CertSubjectSubstr},
		{view.CertIssuer, rule.CertIssuerSubstr},
	} {
		if pair[1] == "" {
			continue
		}
		populated = true
		if !strings.Contains(strings.ToLower(pair[0]), strings.ToLower(pair[1])) {
			return false
		}
	}
	return populated
}
