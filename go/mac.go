//go:build unix

package netd

import (
	"crypto/rand"
	"net"
)

// NewMAC returns a random MAC address for a VM.
func NewMAC() string {
	mac := net.HardwareAddr{0x52, 0x54, 0, 0, 0, 0} // locally administered
	_, _ = rand.Read(mac[2:])
	return mac.String()
}
