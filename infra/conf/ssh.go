package conf

import (
	"github.com/xtls/xray-core/common/errors"
	"github.com/xtls/xray-core/common/protocol"
	"github.com/xtls/xray-core/proxy/ssh"
	"google.golang.org/protobuf/proto"
)

type SSHClientConfig struct {
	Address           *Address `json:"address"`
	Port              uint16   `json:"port"`
	Level             uint32   `json:"level"`
	User              string   `json:"user"`
	Password          string   `json:"password"`
	PrivateKey        string   `json:"privateKey"`
	Passphrase        string   `json:"passphrase"`
	HostKey           string   `json:"hostKey"`
	KeepAliveInterval uint32   `json:"keepAliveInterval"`
}

func (v *SSHClientConfig) Build() (proto.Message, error) {
	if v.Address == nil || v.Port == 0 {
		return nil, errors.New(`SSH outbound: "address" and "port" are required`)
	}
	if v.User == "" {
		return nil, errors.New(`SSH outbound: "user" is required`)
	}
	if v.Password == "" && v.PrivateKey == "" {
		return nil, errors.New(`SSH outbound: "password" or "privateKey" is required`)
	}
	return &ssh.ClientConfig{
		Server:            &protocol.ServerEndpoint{Address: v.Address.Build(), Port: uint32(v.Port)},
		User:              v.User,
		Password:          v.Password,
		PrivateKey:        v.PrivateKey,
		Passphrase:        v.Passphrase,
		HostKey:           v.HostKey,
		KeepAliveInterval: v.KeepAliveInterval,
		UserLevel:         v.Level,
	}, nil
}
