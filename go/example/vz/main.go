//go:build darwin && cgo

// A Linux VM of Apple's Virtualization framework that netd connects, with its
// port 22 as port 2222 of the Mac:
//
//	go build -o example ./example/vz
//	codesign -s - --entitlements vz.entitlements example
//	./example KERNEL INITRD
//
// Needs macOS 27. vz.entitlements is next to this file.
package main

import (
	"log"
	"os"

	"github.com/Code-Hex/vz/v4"

	netd "github.com/balajiv113/netd/go"
)

func must[T any](v T, err error) T {
	if err != nil {
		log.Fatal(err)
	}
	return v
}

func main() {
	if len(os.Args) != 3 {
		log.Fatal("usage: example KERNEL INITRD")
	}

	// One network for all VMs of this program.
	n := must(netd.Spawn(netd.Options{}))
	defer n.Close()
	vm := must(n.AddVM(netd.VM{Name: "web", Hypervisor: netd.VZ}))
	host := must(n.Forward("127.0.0.1:2222", "web", 22))
	log.Printf("the VM gets the address %s; %s leads to its port 22", vm.IP, host)

	loader := must(vz.NewLinuxBootLoader(os.Args[1], vz.WithCommandLine("console=hvc0"), vz.WithInitrd(os.Args[2])))
	config := must(vz.NewVirtualMachineConfiguration(loader, 2, 1<<30,
		vz.WithCustomVirtioDevices(vm.Device))) // this is all that netd needs
	port := must(vz.NewVirtioConsoleDeviceSerialPortConfiguration(must(vz.NewFileHandleSerialPortAttachment(os.Stdin, os.Stdout))))
	config.SetSerialPortsVirtualMachineConfiguration([]*vz.VirtioConsoleDeviceSerialPortConfiguration{port})
	must(config.Validate())

	machine := must(vz.NewVirtualMachine(config))
	changes := make(chan vz.VirtualMachineState, 16)
	stop := must(machine.StateChangedNotify(changes))
	defer stop()
	if err := machine.Start(); err != nil {
		log.Fatal(err)
	}
	for s := machine.State(); s != vz.VirtualMachineStateStopped && s != vz.VirtualMachineStateError; {
		s = <-changes
	}
}
