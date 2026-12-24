//go:build darwin

// Boots Linux guests that are connected by netd:
//
//	example KERNEL INITRD {CMDLINE MAC SOCKET LINK LOG}...
//
// LINK is where netd is:
//
//	spawn  in a process that this program starts
//	local  in this program
//	hook   elsewhere, started with --net-vz SOCKET
//
// The first two take $NETD_CONTROL, $NETD_DNS and $NETD_FORWARD (ADDR=[IP:]PORT)
// as the netd program has them. A guest's console goes to LOG, or to standard
// output if that is "-". The program has to be signed with the entitlement
// com.apple.security.virtualization. bench/vmtest/vz.sh uses it with GO=go.
package main

import (
	"log"
	"net"
	"net/netip"
	"os"
	"strconv"
	"strings"

	"github.com/Code-Hex/vz/v4"

	netd "github.com/balajiv113/netd/go"
	netdvz "github.com/balajiv113/netd/go/vz"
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

func boot(device *vz.CustomVirtioDeviceConfiguration, cmdline, console string) *vz.VirtualMachine {
	loader := must(vz.NewLinuxBootLoader(os.Args[1], vz.WithCommandLine(cmdline), vz.WithInitrd(os.Args[2])))
	config := must(vz.NewVirtualMachineConfiguration(loader, 2, 1<<30, vz.WithCustomVirtioDevices(device)))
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

// start returns netd's network, or nil if it is not this program's.
func start(link string) *netd.Network {
	o := netd.Options{Control: os.Getenv("NETD_CONTROL"), Program: os.Getenv("NETD"), Log: os.Stderr}
	if s := os.Getenv("NETD_DNS"); s != "" {
		o.Resolver = must(netip.ParseAddrPort(s))
	}
	switch link {
	case "spawn":
		return must(netd.Spawn(o))
	case "local":
		return must(netdvz.Start(o))
	}
	return nil
}

func main() {
	args := os.Args[1:]
	if len(args) < 7 || len(args)%5 != 2 {
		log.Fatal("wrong arguments")
	}
	netdvz.Library = os.Getenv("LIBNETDVZ")
	n := start(args[5])
	var vms []*vz.VirtualMachine
	for a := args[2:]; len(a) > 0; a = a[5:] {
		cmdline, mac, socket, console := a[0], a[1], a[2], a[4]
		if n != nil {
			vm, err := netdvz.AddVM(n, netd.VM{MAC: mac, Path: socket})
			check(err)
			log.Printf("%s has the address %s", vm.Name, vm.IP)
			vms = append(vms, boot(vm.Device, cmdline, console))
		} else {
			vms = append(vms, boot(must(netdvz.NewDevice(socket, must(net.ParseMAC(mac)))), cmdline, console))
		}
	}
	if f := os.Getenv("NETD_FORWARD"); n != nil && f != "" {
		host, guest, _ := strings.Cut(f, "=")
		i := strings.LastIndexByte(guest, ':')
		must(n.Forward(host, guest[:max(i, 0)], uint16(must(strconv.ParseUint(guest[i+1:], 10, 16)))))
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
	if n != nil {
		check(n.Close())
	}
}
