package conf

import (
	"encoding/json"
	"slices"
	"testing"

	"github.com/xtls/xray-core/proxy/tun"
)

func TestConfigBuildPassesExcludedIPsToTun(t *testing.T) {
	config := new(Config)
	if err := json.Unmarshal([]byte(`{
		"inbounds": [{
			"protocol": "tun",
			"settings": {
				"name": "xray0",
				"gateway": ["10.0.0.1/24"],
				"ipsExcluded": [
					"104.17.147.22",
					"::ffff:104.17.147.22",
					"2001:db8::1"
				]
			}
		}]
	}`), config); err != nil {
		t.Fatal(err)
	}
	built, err := config.Build()
	if err != nil {
		t.Fatal(err)
	}
	if len(built.Inbound) != 1 {
		t.Fatalf("got %d inbounds, want 1", len(built.Inbound))
	}
	message, err := built.Inbound[0].ProxySettings.GetInstance()
	if err != nil {
		t.Fatal(err)
	}
	tunConfig, ok := message.(*tun.Config)
	if !ok {
		t.Fatalf("proxy settings are %T, want *tun.Config", message)
	}
	want := []string{"104.17.147.22", "2001:db8::1"}
	if !slices.Equal(tunConfig.IpsExcluded, want) {
		t.Errorf("IpsExcluded = %v, want %v", tunConfig.IpsExcluded, want)
	}
}

func TestConfigRejectsInvalidExcludedIP(t *testing.T) {
	for _, raw := range []string{
		"104.17.147.22:443",
		"not-an-ip",
		"fe80::1%eth0",
		"127.0.0.1",
		"0.0.0.0",
		"::1",
	} {
		config := new(Config)
		payload := `{
			"inbounds": [{
				"protocol": "tun",
				"settings": {
					"name": "xray0",
					"ipsExcluded": ["` + raw + `"]
				}
			}]
		}`
		if err := json.Unmarshal([]byte(payload), config); err != nil {
			t.Fatal(err)
		}
		if _, err := config.Build(); err == nil {
			t.Errorf("Build accepted invalid ipsExcluded %q", raw)
		}
	}
}
