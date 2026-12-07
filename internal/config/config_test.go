package config

import "testing"

func TestLoad_MissingFileReturnsDefault(t *testing.T) {
	c, err := Load("/no/such/config/file.json")
	if err != nil {
		t.Fatalf("missing file should not error, got %v", err)
	}
	if c == nil {
		t.Fatal("expected a default config, got nil")
	}
}

func TestLoad_EmptyPathReturnsDefault(t *testing.T) {
	c, err := Load("")
	if err != nil || c == nil {
		t.Fatalf("empty path should yield default config, got c=%v err=%v", c, err)
	}
}

func TestIsTrustedApp_CaseInsensitive(t *testing.T) {
	c := &Config{TrustedApps: []string{"Contoso Web Portal"}}
	if !c.IsTrustedApp("contoso web portal") {
		t.Fatal("expected case-insensitive match")
	}
	if c.IsTrustedApp("Some Other App") {
		t.Fatal("unexpected match")
	}
	if c.IsTrustedApp("") {
		t.Fatal("empty string must never match")
	}
}

func TestIsTrustedOrigin(t *testing.T) {
	c := &Config{TrustedIPs: []string{"1.2.3.4"}, TrustedASNs: []int{64500}}
	if !c.IsTrustedOrigin("App", "1.2.3.4", 0) {
		t.Fatal("expected IP match")
	}
	if !c.IsTrustedOrigin("App", "9.9.9.9", 64500) {
		t.Fatal("expected ASN match")
	}
	if c.IsTrustedOrigin("App", "9.9.9.9", 1) {
		t.Fatal("unexpected match")
	}
}
