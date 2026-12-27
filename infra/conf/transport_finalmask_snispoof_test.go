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
	}
	for _, method := range methods {
		mask, err := (&conf.SNISpoof{Method: method, SNI: "decoy.example"}).Build()
		if err != nil {
			t.Errorf("%s: %v", method, err)
			continue
		}
		config, ok := mask.(*snispoof.Config)
		if !ok || config.Method != method || config.Sni != "decoy.example" {
			t.Errorf("%s: unexpected config %#v", method, mask)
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
