//go:build darwin

// Boots Linux guests that are connected by netd:
//
//	example KERNEL INITRD {CMDLINE MAC NETD_SOCKET LINK LOG}...
//
// $LIBNETDVZ is the path of libnetdvz.dylib. netd runs in this program if
// $NETD_OPTIONS has options for it, one per line. LINK is ignored. The guest's
// console goes to LOG, or to standard output if that is "-". The
// program has to be signed with the entitlement com.apple.security.virtualization.
// bench/vmtest/vz.sh uses it with GO=go.
package main

import (
	"log"
	"net"
	"os"
	"strings"

	"github.com/Code-Hex/vz/v4"
	netdvz "github.com/balajiv113/netd/hooks/vz/go"
)

func must[T any](v T, err error) T {
	check(err)
	return v
}

func check(err error) {
	if err != nil {
		log.Fatal(err)
	}
}

func boot(lib *netdvz.Library, cmdline, mac, socket, console string) *vz.VirtualMachine {
	loader := must(vz.NewLinuxBootLoader(os.Args[1], vz.WithCommandLine(cmdline), vz.WithInitrd(os.Args[2])))
	card := must(lib.NewDevice(socket, must(net.ParseMAC(mac))))
	config := must(vz.NewVirtualMachineConfiguration(loader, 2, 1<<30, vz.WithCustomVirtioDevices(card)))
	out := os.Stdout
	if console != "-" {
		out = must(os.Create(console))
	}
	port := must(vz.NewVirtioConsoleDeviceSerialPortConfiguration(must(vz.NewFileHandleSerialPortAttachment(must(os.Open(os.DevNull)), out))))
	config.SetSerialPortsVirtualMachineConfiguration([]*vz.VirtioConsoleDeviceSerialPortConfiguration{port})
	must(config.Validate())
	vm := must(vz.NewVirtualMachine(config))
	check(vm.Start())
	return vm
}

func main() {
	args := os.Args[1:]
	if len(args) < 7 || len(args)%5 != 2 {
		log.Fatal("wrong arguments")
	}
	lib := must(netdvz.Load(os.Getenv("LIBNETDVZ")))
	if lines := strings.TrimSpace(os.Getenv("NETD_OPTIONS")); lines != "" {
		var options []string
		for _, l := range strings.Split(lines, "\n") {
			name, value, _ := strings.Cut(l, " ")
			options = append(options, name, value)
		}
		check(lib.Start(options...))
	}
	var vms []*vz.VirtualMachine
	for a := args[2:]; len(a) > 0; a = a[5:] {
		vms = append(vms, boot(lib, a[0], a[1], a[2], a[4]))
	}
	for _, vm := range vms {
		changes := make(chan vz.VirtualMachineState, 16)
		stop, err := vm.StateChangedNotify(changes)
		check(err)
		for s := vm.State(); s != vz.VirtualMachineStateStopped && s != vz.VirtualMachineStateError; {
			s = <-changes
		}
		stop()
	}
}
