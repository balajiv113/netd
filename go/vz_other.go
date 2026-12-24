//go:build unix && !(darwin && cgo)

package netd

import "errors"

// Device is what vz needs. There is none on this system, or in a program that is
// built without cgo, as vz needs that.
type Device struct{}

var errNoVZ = errors.New("netd: vz needs a Mac, and a program built with cgo")

func (n *Network) addVZ(VM) (VM, error) { return VM{}, errNoVZ }

func inProcess(Options) (*Network, error) { return nil, errNoVZ }
