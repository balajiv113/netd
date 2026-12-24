//go:build darwin && cgo

// Boots Linux guests for bench/vmtest/vz.sh and bench/compare_mac.py:
//
//	vztest KERNEL INITRD LINK {CMDLINE MAC SOCKET LOG}...
//
// LINK is how they are connected:
//
//	spawn    netd in a process that this program starts
//	local    netd in this program
//	connect  a netd that runs already, at $NETD_CONTROL
//	socket   no netd: datagrams at SOCKET, with the MTU $MTU
//	nat      no netd: the framework's own NAT
//
// The first two take $NETD_CONTROL and $NETD_DNS as the netd program has them,
// and those with netd $NETD_FORWARD (ADDR=[IP:]PORT). A guest's console goes to
// LOG, or to standard output if that is "-". See example/vz for a program to
// start from.
package main

import (
	"log"
	"net"
	"net/netip"
	"os"
	"strconv"
	"strings"
	"syscall"

	"github.com/Code-Hex/vz/v4"

	netd "github.com/balajiv113/netd/go"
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

func number(name string, otherwise uint) uint {
	if s := os.Getenv(name); s != "" {
		return uint(must(strconv.ParseUint(s, 10, 32)))
	}
	return otherwise
}

func boot(cmdline, console string, network func(*vz.VirtualMachineConfiguration), options ...vz.VirtualMachineConfigurationOption) *vz.VirtualMachine {
	loader := must(vz.NewLinuxBootLoader(os.Args[1], vz.WithCommandLine(cmdline), vz.WithInitrd(os.Args[2])))
	config := must(vz.NewVirtualMachineConfiguration(loader, number("VCPUS", 2), 1<<30, options...))
	if network != nil {
		network(config)
	}
	out := os.Stdout
	if console != "-" {
		out = must(os.Create(console))
	}
	port := must(vz.NewVirtioConsoleDeviceSerialPortConfiguration(must(vz.NewFileHandleSerialPortAttachment(must(os.Open(os.DevNull)), out))))
	config.SetSerialPortsVirtualMachineConfiguration([]*vz.VirtioConsoleDeviceSerialPortConfiguration{port})
	config.SetEntropyDevicesVirtualMachineConfiguration([]*vz.VirtioEntropyDeviceConfiguration{must(vz.NewVirtioEntropyDeviceConfiguration())})
	must(config.Validate())
	vm := must(vz.NewVirtualMachine(config))
	check(vm.Start())
	return vm
}

// card is one of the framework's own.
func card(mac string, attachment vz.NetworkDeviceAttachment) func(*vz.VirtualMachineConfiguration) {
	device := must(vz.NewVirtioNetworkDeviceConfiguration(attachment))
	device.SetMACAddress(must(vz.NewMACAddress(must(net.ParseMAC(mac)))))
	return func(c *vz.VirtualMachineConfiguration) {
		c.SetNetworkDevicesVirtualMachineConfiguration([]*vz.VirtioNetworkDeviceConfiguration{device})
	}
}

func socket(path string) vz.NetworkDeviceAttachment {
	own := &net.UnixAddr{Name: path + ".vm", Net: "unixgram"}
	_ = os.Remove(own.Name)
	c := must(net.DialUnix("unixgram", own, &net.UnixAddr{Name: path, Net: "unixgram"}))
	must(c.Write([]byte("VFKT"))) // for gvproxy
	f := must(c.File())
	check(syscall.SetsockoptInt(int(f.Fd()), syscall.SOL_SOCKET, syscall.SO_SNDBUF, 4<<20))
	check(syscall.SetsockoptInt(int(f.Fd()), syscall.SOL_SOCKET, syscall.SO_RCVBUF, 4<<20))
	a := must(vz.NewFileHandleNetworkDeviceAttachment(f))
	check(a.SetMaximumTransmissionUnit(int(number("MTU", 65535))))
	return a
}

func start(link string) *netd.Network {
	control := os.Getenv("NETD_CONTROL")
	if link == "connect" {
		return must(netd.Connect(control))
	}
	o := netd.Options{Control: control, Program: os.Getenv("NETD"), Log: os.Stderr, InProcess: link == "local"}
	if s := os.Getenv("NETD_DNS"); s != "" {
		o.Resolver = must(netip.ParseAddrPort(s))
	}
	return must(netd.Spawn(o))
}

func main() {
	args := os.Args[1:]
	if len(args) < 7 || len(args)%4 != 3 {
		log.Fatal("wrong arguments")
	}
	netd.VZLibrary = os.Getenv("LIBNETDVZ")
	link := args[2]
	var n *netd.Network
	if link != "socket" && link != "nat" {
		n = start(link)
	}
	var vms []*vz.VirtualMachine
	for a := args[3:]; len(a) > 0; a = a[4:] {
		cmdline, mac, path, console := a[0], a[1], a[2], a[3]
		switch link {
		case "nat":
			vms = append(vms, boot(cmdline, console, card(mac, must(vz.NewNATNetworkDeviceAttachment()))))
		case "socket":
			vms = append(vms, boot(cmdline, console, card(mac, socket(path))))
		default:
			vm := must(n.AddVM(netd.VM{Hypervisor: netd.VZ, MAC: mac, Path: path}))
			log.Printf("%s has the address %s", vm.Name, vm.IP)
			vms = append(vms, boot(cmdline, console, nil, vz.WithCustomVirtioDevices(vm.Device)))
		}
	}
	if f := os.Getenv("NETD_FORWARD"); f != "" && n != nil {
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
