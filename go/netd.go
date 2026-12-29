//go:build unix

// Package netd is a fast network for virtual machines on Linux and macOS: with
// each other, the host, and the internet. It needs no root, and nothing
// that has to be installed, as it brings the netd program along.
//
// # Start a network, and add VMs
//
// [Spawn] starts a network, and [Network.AddVM] adds a VM to it. What that returns
// goes to the hypervisor, which this package does not start:
//
//	n, err := netd.Spawn(netd.Options{})
//	defer n.Close()
//
//	// QEMU: add vm.Args to its command line.
//	vm, err := n.AddVM(netd.VM{Name: "web", Hypervisor: netd.QEMU, MemoryMB: 2048})
//	cmd := exec.Command("qemu-system-aarch64", append(args, vm.Args...)...)
//
//	// github.com/Code-Hex/vz/v4 on macOS 27: give it db.Device.
//	db, err := n.AddVM(netd.VM{Name: "db", Hypervisor: netd.VZ})
//	config, err := vz.NewVirtualMachineConfiguration(boot, cpus, memory, vz.WithCustomVirtioDevices(db.Device))
//
//	// Any other, such as vfkit: have it connect to the socket mac.Path.
//	mac, err := n.AddVM(netd.VM{Name: "mac", Link: netd.Dgram})
//
// VMs get their addresses over DHCP, and find each other by name.
//
// # Which VM
//
// Methods that take a VM want its name, or its IPv4 or IPv6 address; "" is the first
// VM. Names of VMs are part of the DNS of all VMs: "web" is web and web.internal,
// and the host is host.internal.
//
// # Rules
//
// Rules limit what VMs may open connections to beyond their own network. Each is
// "allow" or "deny" with one of these, and may end in a port, as in "allow all:443",
// "deny host:8000-8080" or "allow dns:53/udp":
//
//   - all: everything, also the host and DNS
//   - host: this computer, at any of its addresses
//   - dns: names that netd has to ask the host for
//   - 10.0.0.0/8, 10.1.2.3, fd00::/8: addresses; IPv6 ones need brackets
//     before a port, as in [fd00::/8]:443
//
// The first rule that fits decides: those of the VM, then those of the network. If
// none fits, it is allowed. VMs of one network always reach each other.
//
// # What lasts
//
// By default nothing is written to disk. A VM that is removed and added again with
// the same MAC address gets the same IP address while the network runs, and with
// [Options.Leases] also after that. To need no file, set [VM.IP] and [VM.Rules]
// for each VM.
//
// # Requirements
//
// macOS 13 or later, or Linux, on amd64 or arm64. [VZ] needs macOS 27, Apple silicon, cgo,
// and guests with Linux 5.0 or later. [QEMU] is any release from 7.2 on. Elsewhere the package
// compiles on Unix systems, and [Spawn] needs [Options.Program].
//
// Guides for each hypervisor, the netd command and benchmarks are at
// https://github.com/balajiv113/netd.
package netd

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"sync"
	"syscall"
	"time"

	"github.com/balajiv113/netd/go/internal/embedded"
)

// Options are what a network is to be like. All are optional, and the zero value is
// fine. They last as long as the network; only Rules can be changed while it runs,
// with [Network.SetRules].
type Options struct {
	// Subnet is the IPv4 network of the VMs, from /8 to /27. In it, address 2 is the
	// host, 3 the DNS server, and VMs get 15 and up. Pick another one if the
	// host's own network has the same addresses.
	//
	// Default: "192.168.5.0/24". Command: --subnet.
	Subnet string

	// Subnet6 is the IPv6 network of the VMs, always a /64, or "none" for VMs without
	// IPv6. Address 2 is the host, 3 the DNS server, and VMs have the last digits of their
	// IPv4 address: 192.168.5.15 is ::15.
	//
	// Default: "fd6e:6574:6400::/64". Command: --subnet6.
	Subnet6 string

	// Resolver is the nameserver that DNS queries of VMs go to, like
	// netip.MustParseAddrPort("1.1.1.1:53"). Names of VMs and those of
	// [Network.AddName] are answered by netd itself in any case.
	//
	// Default: what the host itself uses, with its VPN and /etc/hosts. Command: --dns.
	Resolver netip.AddrPort

	// HostAliases are more addresses at which VMs reach the host's loopback, 127.0.0.1
	// and ::1, next to address 2 of the network.
	//
	// Default: none. Command: --host-alias, once for each.
	HostAliases []netip.Addr

	// NoHostAccess keeps VMs from servers that listen on the host's loopback. The host's
	// other addresses are not affected: the rule "deny host" is for all of them.
	//
	// Default: false, VMs reach them. Command: --host-access off.
	NoHostAccess bool

	// Rules are what VMs may open connections to beyond their own network, like
	// "allow host:8080", "deny 10.0.0.0/8" and "deny all". The first that fits
	// decides. See [the package documentation] for all forms. [VM.Rules] go before them.
	//
	// Default: none, everything is allowed. Command: --rule, once for each.
	//
	// [the package documentation]: https://pkg.go.dev/github.com/balajiv113/netd/go#hdr-Rules
	Rules []string

	// Leases is the path of a file in which netd keeps the IP addresses of VMs that are
	// added with a MAC address, so that they get the same ones from the next network. It is
	// made if it does not exist. Each network needs a file of its own. Rules
	// from SetRules and SetVMRules are not kept in it.
	//
	// Default: none. Addresses are then only remembered while the network runs, and the
	// next one begins at 15 again, in the order in which VMs are added. Command: --leases.
	Leases string

	// MTU is the largest packet that VMs are told to use over DHCP, from 1280 to
	// 65520 bytes. A large one is faster. Some network cards need 1500, like krunkit's
	// without offloading.
	//
	// Default: 65520. Command: --mtu.
	MTU int

	// Control is the path of a Unix socket, of at most 103 bytes, on which other programs of the same
	// user can control the network too, with [Connect] or the netd command.
	//
	// Default: none, only this program can. Command: --control.
	Control string

	// InProcess runs netd inside this program instead of next to it. It is only for
	// macOS with cgo, and works once in a program. With vz it is up to a fifth faster with one
	// connection, and up to twice on a busy Mac. But an internal error of netd ends the
	// program, and Close only ends this access to the network: that and its VMs
	// last as long as the program. Program and Log are not used.
	//
	// Default: false, a process of its own.
	InProcess bool

	// Program is the path of a netd to run instead of the one that comes with this
	// package.
	//
	// Default: the one of this package.
	Program string

	// Log gets netd's messages, such as which VM has which address. os.Stderr is
	// a good choice to find out what is wrong.
	//
	// Default: nil, they are dropped.
	Log io.Writer
}

// Args returns the options as the netd program takes them, names and values in
// turn, for programs that start netd themselves. InProcess, Program and Log are not
// part of it, as only [Spawn] knows them.
func (o Options) Args() []string {
	var a []string
	if o.Subnet != "" {
		a = append(a, "--subnet", o.Subnet)
	}
	if o.Subnet6 != "" {
		a = append(a, "--subnet6", o.Subnet6)
	}
	if o.Resolver.IsValid() {
		a = append(a, "--dns", o.Resolver.String())
	}
	for _, ip := range o.HostAliases {
		a = append(a, "--host-alias", ip.String())
	}
	if o.NoHostAccess {
		a = append(a, "--host-access", "off")
	}
	for _, r := range o.Rules {
		a = append(a, "--rule", r)
	}
	if o.Leases != "" {
		a = append(a, "--leases", o.Leases)
	}
	if o.MTU != 0 {
		a = append(a, "--mtu", strconv.Itoa(o.MTU))
	}
	if o.Control != "" {
		a = append(a, "--control", o.Control)
	}
	return a
}

// Hypervisor is what runs a VM. It decides what [Network.AddVM] returns.
type Hypervisor string

const (
	// QEMU is any release from 7.2 on, on Linux and macOS. AddVM returns [VM.Args].
	QEMU Hypervisor = "qemu"
	// VZ is github.com/Code-Hex/vz/v4 on macOS 27, for Linux guests. AddVM returns
	// [VM.Device]. macOS guests cannot have such a device: use [Dgram] for them.
	VZ Hypervisor = "vz"
)

// Link is how a hypervisor hands over packets.
type Link string

const (
	// VhostUser shares the VM's memory with netd: QEMU on Linux. It is the fastest there.
	VhostUser Link = "vhost-user"
	// Dgram is a Unix datagram socket with a packet per datagram, on macOS: QEMU, vfkit, and
	// VZFileHandleNetworkDeviceAttachment with an MTU of up to 65535.
	Dgram Link = "dgram"
	// Stream is a Unix stream socket as with QEMU's -netdev stream, on any system. On macOS
	// Dgram is much faster when a VM sends.
	Stream Link = "stream"
	// Vz shares the VM's memory with netd: [VZ] on macOS 27. It is the fastest there.
	Vz Link = "vz"
)

// VM is a virtual machine of the network.
//
// The first group of fields is for [Network.AddVM], and all of them are optional
// there. The second one is filled in by AddVM and [Network.VMs].
type VM struct {
	// Name is unique in the network, without spaces and colons. Other VMs find a VM "web"
	// as web and web.internal, and methods of [Network] take it.
	//
	// Default: vm1, vm2 and so on.
	Name string `json:"name,omitempty"`

	// Hypervisor is what the VM runs with: [QEMU], [VZ], or "" for any other that
	// connects to a socket.
	//
	// Default: "", and AddVM returns a Path.
	Hypervisor Hypervisor `json:"-"`

	// MemoryMB is the size of the VM's memory in MiB, the same as in QEMU's -m. QEMU on
	// Linux needs it, as it shares the memory with netd. Others ignore it.
	MemoryMB int `json:"-"`

	// MAC is the VM's Ethernet address, like "52:54:00:00:00:01". A VM that comes back
	// with the same one gets the same IP address; see [Options.Leases].
	//
	// Default: a random one with QEMU and VZ, and the one that the VM uses with others.
	MAC string `json:"mac,omitempty"`

	// IP is the VM's IPv4 address, which it gets over DHCP. One that is set has to be
	// free, and in [Options.Subnet] from address 4 on.
	//
	// Default: the one it had before if its MAC address is known, or the next free one.
	IP netip.Addr `json:"ip"`

	// Rules are what this VM may open connections to beyond the network. They go before
	// [Options.Rules]. [Network.SetVMRules] changes them; [Network.VMs] does not return them.
	//
	// Default: none, only those of the network count.
	Rules []string `json:"-"`

	// Link is how packets are handed over.
	//
	// Default: the fastest for the hypervisor and the system. That is [Vz] with VZ, and
	// otherwise [VhostUser] on Linux and [Dgram] on macOS. With QEMU on Linux, [Stream] does without
	// shared memory.
	Link Link `json:"link,omitempty"`

	// Path is the Unix socket that netd makes for a hypervisor that is neither QEMU nor VZ.
	// It has at most 103 bytes.
	//
	// Default: a new one in a directory that only this user can use.
	Path string `json:"path,omitempty"`

	// IP6 is the IPv6 address that the VM uses. It is known once the VM's
	// network is up, so ask [Network.VMs] for it. With a DHCPv6 client that is the one
	// with the last digits of IP: fd6e:6574:6400::15 for 192.168.5.15. It is ignored when a
	// VM is added.
	IP6 netip.Addr `json:"ip6"`

	// Connected tells whether the hypervisor is there. It is ignored when a VM
	// is added.
	Connected bool `json:"connected,omitempty"`

	// Args are from AddVM with [QEMU], to be added to those that QEMU is started with. On
	// macOS they are only of use to processes that this program starts, as those inherit
	// the VM's socket.
	Args []string `json:"-"`

	// Device is from AddVM with [VZ], for vz.WithCustomVirtioDevices.
	Device *Device `json:"-"`
}

// Forward is an address of the host that leads to a port of a VM, as
// [Network.Forwards] returns it.
type Forward struct {
	// Proto is "udp", or "" for TCP.
	Proto string `json:"proto,omitempty"`
	// Host is the address and port on which the host listens.
	Host netip.AddrPort `json:"host"`
	// VM is the name of the VM.
	VM string `json:"vm"`
	// Port is the VM's port.
	Port uint16 `json:"port"`
	// IP6 tells whether it leads to the VM's IPv6 address.
	IP6 bool `json:"ip6,omitempty"`
}

// Info is how a network was set up, as [Network.Info] returns it.
type Info struct {
	// Version is that of netd, like "0.1.0".
	Version string `json:"version"`
	// Protocol is the version of the requests that netd understands.
	Protocol int `json:"protocol"`
	// PID is the process that runs the network.
	PID int `json:"pid"`
	// Subnet is the IPv4 network of the VMs.
	Subnet netip.Prefix `json:"subnet"`
	// Gateway is the host as VMs see it, and their way to the internet.
	Gateway netip.Addr `json:"gateway"`
	// DNS is the DNS server for VMs.
	DNS netip.Addr `json:"dns"`
	// Subnet6 is the IPv6 network of the VMs. It is not valid without IPv6.
	Subnet6 netip.Prefix `json:"subnet6"`
	// Gateway6 is the host as VMs see it over IPv6. It is not valid without IPv6.
	Gateway6 netip.Addr `json:"gateway6"`
	// DNS6 is the DNS server over IPv6. It is not valid without IPv6.
	DNS6 netip.Addr `json:"dns6"`
	// MTU is the largest packet that VMs are told to use.
	MTU int `json:"mtu"`
	// CPUFlags is what to append to QEMU's "-cpu host" for full speed on this
	// computer, such as ",-fsrm,-erms", or "".
	CPUFlags string `json:"cpu_flags"`
}

// Error is the reason why netd refused a request, such as a name that is taken. Other
// errors mean that it could not be asked.
type Error string

// Error returns the reason, after "netd: ".
func (e Error) Error() string { return "netd: " + string(e) }

// ErrClosed is returned after Close, or if netd has ended.
var ErrClosed = errors.New("netd: the network is closed")

// Network is a running netd, from [Spawn] or [Connect]. All methods can be used at the same
// time. A VM is given by its name or IP address, and "" is the first one.
type Network struct {
	call      caller
	info      Info
	close     func() error
	once      sync.Once
	err       error
	mu        sync.Mutex
	sockets   string // directory for them, once there are any
	inherited []qemuSocket
	last      int // the number of the last one
	done      chan struct{}
	end       sync.Once
}

// caller sends a request to netd and returns the answer, both JSON as in
// docs/control.md. The file, if any, belongs to the request, and stays the
// caller's.
type caller func(ctx context.Context, request []byte, file *os.File) ([]byte, *os.File, error)

// newNetwork returns the network that `call` reaches.
func newNetwork(call caller, close func() error) (*Network, error) {
	n := &Network{call: call, close: close, done: make(chan struct{})}
	if _, err := n.ask(context.Background(), request{Cmd: "info"}, nil, &n.info); err != nil {
		return nil, err
	}
	if n.info.Protocol != 1 {
		return nil, fmt.Errorf("netd: version %s speaks another protocol", n.info.Version)
	}
	return n, nil
}

// Spawn starts a network of its own for this program: a netd in another process,
// unless [Options.InProcess] is set. It ends with [Network.Close], and also if this program ends in
// any way. A program can have several.
//
// If netd ends by itself, [Network.Done] is closed, and methods return [ErrClosed]. A new
// network from Spawn then needs its VMs, forwards, names and rules again.
func Spawn(o Options) (*Network, error) {
	if o.InProcess {
		return inProcess(o)
	}
	path := o.Program
	if path == "" {
		if len(program) == 0 {
			return nil, errors.New("netd: this package has no program for this system; set Options.Program")
		}
		var err error
		if path, err = embedded.File("netd", program); err != nil {
			return nil, fmt.Errorf("netd: unpacking the program: %w", err)
		}
	}
	ours, theirs, err := socketPair(syscall.SOCK_STREAM)
	if err != nil {
		return nil, err
	}
	defer theirs.Close()
	first, err := unixConn(ours)
	if err != nil {
		return nil, err
	}
	cmd := exec.Command(path, append([]string{"--control-fd", "3"}, o.Args()...)...)
	cmd.ExtraFiles = []*os.File{theirs}
	last := &tail{to: o.Log}
	cmd.Stderr = last
	// Ctrl-C in a terminal is for this program, whose VMs still need a network.
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	if err := cmd.Start(); err != nil {
		first.Close()
		return nil, fmt.Errorf("netd: %w", err)
	}
	theirs.Close()
	p := &pool{}
	var mu sync.Mutex // for `first`, which only gives other connections
	p.dial = func(ctx context.Context) (*net.UnixConn, error) {
		mu.Lock()
		defer mu.Unlock()
		_, f, err := exchange(context.Background(), first, []byte(`{"cmd":"control"}`), nil)
		if err != nil || f == nil {
			return nil, ErrClosed
		}
		return unixConn(f)
	}
	ended := make(chan struct{})
	go func() {
		_ = cmd.Wait()
		close(ended)
	}()
	stop := func() error {
		p.close()
		first.Close() // which ends it
		select {
		case <-ended:
		case <-time.After(5 * time.Second):
			_ = cmd.Process.Kill()
			<-ended
		}
		return nil
	}
	n, err := newNetwork(p.call, stop)
	if err != nil {
		_ = stop()
		if m := last.String(); m != "" {
			return nil, errors.New(m)
		}
		return nil, err
	}
	go func() {
		<-ended
		n.finish()
	}()
	return n, nil
}

// Connect uses a network that runs already, by the path of the socket that its netd was
// started with: the option --control of the command, or [Options.Control]. So
// several programs can share one network. Close leaves it and its VMs alone.
func Connect(path string) (*Network, error) {
	p := &pool{dial: func(ctx context.Context) (*net.UnixConn, error) {
		var d net.Dialer
		c, err := d.DialContext(ctx, "unix", path)
		if err != nil {
			return nil, fmt.Errorf("netd: %w", err)
		}
		return c.(*net.UnixConn), nil
	}}
	n, err := newNetwork(p.call, func() error { p.close(); return nil })
	if err != nil {
		p.close()
		return nil, err
	}
	return n, nil
}

// Info returns how the network was set up, with its addresses. It asks nothing, as that does
// not change.
func (n *Network) Info() Info { return n.info }

// Done returns a channel that is closed when the network was closed, or a netd from [Spawn]
// has ended.
func (n *Network) Done() <-chan struct{} { return n.done }

func (n *Network) finish() { n.end.Do(func() { close(n.done) }) }

// Close ends a network of [Spawn], and the connections of its VMs; the VMs themselves go on
// without a network. That of [Connect] goes on without this program. Closing it again does nothing.
func (n *Network) Close() error {
	n.once.Do(func() {
		n.err = n.close()
		n.finish()
		n.closeSockets(func(qemuSocket) bool { return true })
		n.mu.Lock()
		defer n.mu.Unlock()
		if n.sockets != "" {
			_ = os.RemoveAll(n.sockets)
		}
	})
	return n.err
}

// AddVM adds a VM, and returns it with what its hypervisor needs. Starting that
// is up to the program:
//
//	exec.Command("qemu-system-x86_64", append(args, vm.Args...)...)                            // QEMU
//	vz.NewVirtualMachineConfiguration(boot, cpus, memory, vz.WithCustomVirtioDevices(vm.Device)) // VZ
//
// With any other hypervisor, that connects to the socket vm.Path. With QEMU and KVM,
// "-cpu host"+n.Info().CPUFlags is the fastest processor.
//
// The VM stays until it is removed with [Network.RemoveVM]. Its hypervisor can end, and be
// started again with the same Args, Device or Path.
//
// It fails if the name, the MAC address or the IP address is in use.
func (n *Network) AddVM(vm VM) (added VM, err error) {
	switch vm.Hypervisor {
	case QEMU:
		added, err = n.addQEMU(vm)
	case VZ:
		added, err = n.addVZ(vm)
	case "":
		added, err = n.addPath(vm)
	default:
		return VM{}, fmt.Errorf("netd: unknown hypervisor %q", vm.Hypervisor)
	}
	added.Hypervisor, added.MemoryMB, added.Rules = vm.Hypervisor, vm.MemoryMB, vm.Rules
	return added, err
}

// addPath adds a VM whose hypervisor connects to a socket. Without a path it is a
// private one.
func (n *Network) addPath(vm VM) (VM, error) {
	if vm.Path == "" {
		var err error
		if vm.Path, err = n.newPath(); err != nil {
			return VM{}, err
		}
	} else if p, err := filepath.Abs(vm.Path); err == nil {
		vm.Path = p // netd may be elsewhere
	}
	return n.add(vm, nil)
}

// newPath returns a name for a socket that only this user can reach.
func (n *Network) newPath() (string, error) {
	n.mu.Lock()
	defer n.mu.Unlock()
	if n.sockets == "" {
		dir, err := os.MkdirTemp("", "netd")
		// The longest name of a socket has 103 bytes.
		if err == nil && len(dir) > 80 {
			_ = os.Remove(dir)
			dir, err = os.MkdirTemp("/tmp", "netd")
		}
		if err != nil {
			return "", fmt.Errorf("netd: %w", err)
		}
		n.sockets = dir
	}
	n.last++
	return filepath.Join(n.sockets, strconv.Itoa(n.last)+".sock"), nil
}

// add adds a VM, whose socket is given or has a path.
func (n *Network) add(vm VM, socket *os.File) (VM, error) {
	r := request{Cmd: "vm_add", Name: vm.Name, MAC: vm.MAC, Link: vm.Link, Path: vm.Path}
	if len(vm.Rules) > 0 {
		r.Rules = &vm.Rules
	}
	if vm.IP.IsValid() {
		r.IP = vm.IP.String()
	}
	var added VM
	_, err := n.ask(context.Background(), r, socket, &added)
	return added, err
}

// RemoveVM removes a VM and its forwards, and ends its connections. Its hypervisor goes on
// without a network. Its IP address is kept for its MAC address.
func (n *Network) RemoveVM(vm string) error {
	_, err := n.ask(context.Background(), request{Cmd: "vm_remove", VM: &vm}, nil, nil)
	n.closeRemoved()
	return err
}

// VMs returns all VMs in the order in which they were added, with the addresses that they use
// now. Hypervisor, MemoryMB, Rules, Args and Device are only in what [Network.AddVM] returned.
func (n *Network) VMs() (list []VM, err error) {
	_, err = n.ask(context.Background(), request{Cmd: "vm_list"}, nil, &list)
	return list, err
}

// Forward makes a TCP port of the host lead to a port of a VM.
//
//   - host is the address on which the host listens, like "127.0.0.1:8080" or
//     "[::1]:8080". With port 0 the host picks one. "0.0.0.0:8080" lets the whole
//     network in.
//   - vm is the VM's name or address. By name and by IPv4 address, connections come to its IPv4
//     address; by name they are tried over IPv6 if the VM refuses them there. With
//     an IPv6 address they come to that one.
//   - port is the VM's port.
//
// It returns the address on which the host listens, with the port that it picked. The VM
// need not listen yet. The forward ends with [Network.Unforward], or when the VM is removed.
func (n *Network) Forward(host, vm string, port uint16) (netip.AddrPort, error) {
	return n.forward("", host, vm, port)
}

// ForwardUDP is [Network.Forward] for UDP. Answers of the VM go back to who has sent; a sender
// is forgotten after 90 quiet seconds. By name, datagrams only come to the IPv4 address.
func (n *Network) ForwardUDP(host, vm string, port uint16) (netip.AddrPort, error) {
	return n.forward("udp", host, vm, port)
}

func (n *Network) forward(proto, host, vm string, port uint16) (netip.AddrPort, error) {
	var f Forward
	_, err := n.ask(context.Background(), request{Cmd: "forward_add", Proto: proto, Host: host, VM: &vm, Port: port}, nil, &f)
	return f.Host, err
}

// Unforward ends a forward of [Network.Forward], given by the address on which the host listens,
// with the port that Forward returned. Connections that were made stay.
func (n *Network) Unforward(host string) error {
	_, err := n.ask(context.Background(), request{Cmd: "forward_remove", Host: host}, nil, nil)
	return err
}

// UnforwardUDP ends a forward of [Network.ForwardUDP], given by the address on which the host
// listens.
func (n *Network) UnforwardUDP(host string) error {
	_, err := n.ask(context.Background(), request{Cmd: "forward_remove", Proto: "udp", Host: host}, nil, nil)
	return err
}

// Forwards returns all forwards, TCP and UDP, of all VMs.
func (n *Network) Forwards() (list []Forward, err error) {
	_, err = n.ask(context.Background(), request{Cmd: "forward_list"}, nil, &list)
	return list, err
}

// SetRules replaces [Options.Rules], for what VMs open from now on. Connections that
// were made stay. Without arguments there are no rules, and everything is allowed. If one
// of them is wrong, none is changed.
func (n *Network) SetRules(rules ...string) error {
	return n.setRules(nil, rules)
}

// SetVMRules replaces the rules of one VM, [VM.Rules], in the same way. They go before those of the
// network. Without arguments only those of the network count.
func (n *Network) SetVMRules(vm string, rules ...string) error {
	return n.setRules(&vm, rules)
}

func (n *Network) setRules(vm *string, rules []string) error {
	rules = append([]string{}, rules...) // null is no list
	_, err := n.ask(context.Background(), request{Cmd: "rules_set", VM: vm, Rules: &rules}, nil, nil)
	return err
}

// AddName gives a name an address, IPv4 or IPv6, in the DNS of all VMs, in place of the one that it had.
// It goes before names of VMs and of the internet. "*.example.com" is for all
// names below that have no address of their own.
func (n *Network) AddName(name string, ip netip.Addr) error {
	_, err := n.ask(context.Background(), request{Cmd: "dns_add", Name: name, IP: ip.String()}, nil, nil)
	return err
}

// RemoveName removes a name of [Network.AddName]. It is an error if there is none.
func (n *Network) RemoveName(name string) error {
	_, err := n.ask(context.Background(), request{Cmd: "dns_remove", Name: name}, nil, nil)
	return err
}

// Names returns the names of [Network.AddName] with their addresses. Those of VMs are not among them.
func (n *Network) Names() (names map[string]netip.Addr, err error) {
	_, err = n.ask(context.Background(), request{Cmd: "dns_list"}, nil, &names)
	return names, err
}

// Dial connects to a TCP port of a VM, without a port of the host that others
// could use. It waits until the deadline of ctx, or for 10 seconds if it has none. The connection is a
// *net.TCPConn.
func (n *Network) Dial(ctx context.Context, vm string, port uint16) (net.Conn, error) {
	f, err := n.ask(ctx, request{Cmd: "dial", VM: &vm, Port: port, Timeout: timeout(ctx, 10*time.Second)}, nil, nil)
	if err != nil {
		return nil, err
	}
	if f == nil {
		return nil, errors.New("netd: no connection came")
	}
	defer f.Close()
	return net.FileConn(f)
}

// WaitPort waits until a VM accepts connections to a TCP port, such as 22 to know that
// it has started. It waits until the deadline of ctx, or for a minute if it has none. The VM may be added in
// that time too.
func (n *Network) WaitPort(ctx context.Context, vm string, port uint16) error {
	_, err := n.ask(ctx, request{Cmd: "wait_port", VM: &vm, Port: port, Timeout: timeout(ctx, time.Minute)}, nil, nil)
	return err
}

func timeout(ctx context.Context, d time.Duration) int64 {
	if end, ok := ctx.Deadline(); ok {
		d = time.Until(end)
	}
	return max(d.Milliseconds(), 1)
}

type request struct {
	Cmd     string  `json:"cmd"`
	Name    string  `json:"name,omitempty"`
	MAC     string  `json:"mac,omitempty"`
	IP      string  `json:"ip,omitempty"`
	Link    Link    `json:"link,omitempty"`
	Path    string  `json:"path,omitempty"`
	VM      *string `json:"vm,omitempty"`
	Proto   string  `json:"proto,omitempty"`
	Host    string  `json:"host,omitempty"`
	Port    uint16  `json:"port,omitempty"`
	Timeout int64   `json:"timeout_ms,omitempty"`
	// None is something else than no change.
	Rules *[]string `json:"rules,omitempty"`
}

func (n *Network) ask(ctx context.Context, r request, file *os.File, result any) (*os.File, error) {
	b, err := json.Marshal(r)
	if err != nil {
		return nil, err
	}
	b, f, err := n.call(ctx, b, file)
	if err != nil {
		return nil, err
	}
	var a struct {
		OK    json.RawMessage `json:"ok"`
		Error *Error          `json:"error"`
	}
	if err = json.Unmarshal(b, &a); err == nil {
		if a.Error != nil {
			err = *a.Error
		} else if result != nil {
			err = json.Unmarshal(a.OK, result)
		}
	}
	if err != nil && f != nil {
		f.Close()
		f = nil
	}
	return f, err
}

// tail passes on netd's messages, and keeps the latest.
type tail struct {
	mu   sync.Mutex
	to   io.Writer
	last []byte
}

func (t *tail) Write(b []byte) (int, error) {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.last = append(t.last, b...)
	if len(t.last) > 64<<10 {
		t.last = t.last[len(t.last)-32<<10:]
	}
	if t.to != nil {
		_, _ = t.to.Write(b) // netd goes on without its log
	}
	return len(b), nil
}

func (t *tail) String() string {
	t.mu.Lock()
	defer t.mu.Unlock()
	return lastMessage(t.last)
}
