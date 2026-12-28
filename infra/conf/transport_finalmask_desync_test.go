package conf_test

import (
	"encoding/json"
	"testing"

	"github.com/xtls/xray-core/infra/conf"
	"github.com/xtls/xray-core/transport/internet"
	"github.com/xtls/xray-core/transport/internet/finalmask/desync"
)

func TestFinalMaskDesyncMethods(t *testing.T) {
	for _, method := range []string{desync.MethodDisorder, desync.MethodOOB, desync.MethodDISOOB} {
		mask, err := (&conf.Desync{Method: method, Position: "1+e"}).Build()
		if err != nil {
			t.Errorf("%s: %v", method, err)
			continue
		}
		config, ok := mask.(*desync.Config)
		if !ok || config.Method != method || config.Position != "1+e" {
			t.Errorf("%s: unexpected config %#v", method, mask)
		}
	}
	mask, err := (&conf.Desync{}).Build()
	if err != nil {
		t.Fatal(err)
	}
	config := mask.(*desync.Config)
	if config.Method != desync.MethodDisorder || config.Position != desync.DefaultPosition {
		t.Fatalf("defaults = %#v", config)
	}
}

func TestFinalMaskDesyncRejectsInvalidSettings(t *testing.T) {
	if _, err := (&conf.Desync{Method: "unknown"}).Build(); err == nil {
		t.Fatal("expected unknown method to fail")
	}
	if _, err := (&conf.Desync{Position: "1+x"}).Build(); err == nil {
		t.Fatal("expected invalid position to fail")
	}
}

func TestFinalMaskDesyncJSON(t *testing.T) {
	settings := json.RawMessage(`{"method":"oob","position":"3+s"}`)
	mask, err := (&conf.Mask{Type: "desync", Settings: &settings}).Build(true)
	if err != nil {
		t.Fatal(err)
	}
	config, ok := mask.(*desync.Config)
	if !ok || config.Method != desync.MethodOOB || config.Position != "3+s" {
		t.Fatalf("unexpected config %#v", mask)
	}
}

func TestFinalMaskDesyncStreamConfig(t *testing.T) {
	var config conf.StreamConfig
	if err := json.Unmarshal([]byte(`{"finalmask":{"tcp":[`+
		`{"type":"desync","settings":{"method":"disoob","position":"1+sm"}}]}}`), &config); err != nil {
		t.Fatal(err)
	}
	built, err := config.Build()
	if err != nil {
		t.Fatal(err)
	}
	if len(built.Tcpmasks) != 1 {
		t.Fatalf("expected one TCP mask, got %d", len(built.Tcpmasks))
	}
	instance, err := built.Tcpmasks[0].GetInstance()
	if err != nil {
		t.Fatal(err)
	}
	mask, ok := instance.(*desync.Config)
	if !ok || mask.Method != desync.MethodDISOOB || mask.Position != "1+sm" {
		t.Fatalf("unexpected mask instance %#v", instance)
	}
	if _, err := internet.ToMemoryStreamConfig(built); err != nil {
		t.Fatalf("failed to initialize runtime finalmask: %v", err)
	}
}
