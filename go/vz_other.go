//go:build unix && !(darwin && cgo)

package netd

import "errors"

// Device is what vz needs for a VM. On macOS, in a program that is built with cgo, it is
// vz.CustomVirtioDeviceConfiguration of github.com/Code-Hex/vz/v4, for vz.WithCustomVirtioDevices.
// Elsewhere there is none.
type Device struct{}

var errNoVZ = errors.New("netd: vz needs a Mac, and a program built with cgo")

func (n *Network) addVZ(VM) (VM, error) { return VM{}, errNoVZ }

func inProcess(Options) (*Network, error) { return nil, errNoVZ }
