package conf

import (
	"github.com/xtls/xray-core/common/errors"
	"github.com/xtls/xray-core/transport/internet/finalmask/noise"
	"github.com/xtls/xray-core/transport/internet/finalmask/wgnoise"
	"google.golang.org/protobuf/proto"
)

// WgNoiseMask takes the settings of NoiseMask except "reset": every handshake sends the noise.
type WgNoiseMask struct {
	NoiseMask
}

func (c *WgNoiseMask) Build() (proto.Message, error) {
	if c.Reset.From != 0 || c.Reset.To != 0 {
		return nil, errors.New(`"wg-noise" has no "reset"`)
	}
	msg, err := c.NoiseMask.Build()
	if err != nil {
		return nil, err
	}
	return &wgnoise.Config{Noise: msg.(*noise.Config)}, nil
}
