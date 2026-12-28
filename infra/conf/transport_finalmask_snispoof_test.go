package conf_test

import (
	"testing"

	"github.com/xtls/xray-core/infra/conf"
	"github.com/xtls/xray-core/transport/internet/finalmask/snispoof"
)

func TestFinalMaskSNISpoofMethods(t *testing.T) {
	methods := []string{
		snispoof.MethodWrongSequence,
		snispoof.MethodWrongChecksum,
		snispoof.MethodWrongAck,
		snispoof.MethodWrongMD5,
		snispoof.MethodWrongTimestamp,
		snispoof.MethodWrongTTL,
	}
	for _, method := range methods {
		mask, err := (&conf.SNISpoof{Method: method, SNI: "decoy.example"}).Build()
		if err != nil {
			t.Errorf("%s: %v", method, err)
			continue
		}
		config, ok := mask.(*snispoof.Config)
		if !ok || config.Method != method || config.Sni != "decoy.example" ||
			method == snispoof.MethodWrongTTL && config.Ttl != snispoof.DefaultTTL {
			t.Errorf("%s: unexpected config %#v", method, mask)
		}
	}
}

func TestFinalMaskSNISpoofTTLValidation(t *testing.T) {
	for _, ttl := range []int32{1, 8, 255} {
		mask, err := (&conf.SNISpoof{Method: snispoof.MethodWrongTTL, SNI: "decoy.example", TTL: ttl}).Build()
		if err != nil {
			t.Errorf("TTL %d: %v", ttl, err)
			continue
		}
		if got := mask.(*snispoof.Config).Ttl; got != ttl {
			t.Errorf("TTL %d built as %d", ttl, got)
		}
	}
	for _, ttl := range []int32{-1, 256} {
		if _, err := (&conf.SNISpoof{Method: snispoof.MethodWrongTTL, SNI: "decoy.example", TTL: ttl}).Build(); err == nil {
			t.Errorf("accepted TTL %d", ttl)
		}
	}
}

func TestFinalMaskSNISpoofMethodDefaultsAndRejectsUnknown(t *testing.T) {
	mask, err := (&conf.SNISpoof{SNI: "decoy.example"}).Build()
	if err != nil {
		t.Fatal(err)
	}
	if got := mask.(*snispoof.Config).Method; got != snispoof.MethodWrongAck {
		t.Fatalf("default method = %q", got)
	}
	if _, err := (&conf.SNISpoof{Method: "unknown", SNI: "decoy.example"}).Build(); err == nil {
		t.Fatal("expected unknown method to fail")
	}
}
