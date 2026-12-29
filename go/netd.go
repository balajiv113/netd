//go:build unix

// Package netd is a fast network for virtual machines on Linux and macOS: with
// each other, the host, and the internet. It needs no root, and nothing
// that has to be installed, as it brings the netd program along.
//
//	n, err := netd.Spawn(netd.Options{})
//	defer n.Close()
//
//	vm, err := n.AddVM(netd.VM{Name: "web", Hypervisor: netd.QEMU, MemoryMB: 2048}) // vm.Args are for QEMU
//	vm, err := n.AddVM(netd.VM{Name: "db", Hypervisor: netd.VZ})                    // vm.Device is for vz
//	host, err := n.Forward("127.0.0.1:8080", "web", 80)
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

// Options are what a network is to be like. The zero value is fine.
type Options struct {
	// Subnet is the network of the VMs, by default 192.168.5.0/24. Its address
	// 2 is the host, 3 the DNS server, and VMs begin at 15.
	Subnet string
	// Subnet6 is their IPv6 network, by default fd6e:6574:6400::/64, or "none".
	// 2 is the host, 3 the DNS server, and VMs have the digits of their IPv4
	// address: 192.168.5.15 is ::15.
	Subnet6 string
	// Resolver is where DNS queries of VMs go. By default they get what the
	// host itself would, also with a VPN and from its /etc/hosts.
	Resolver netip.AddrPort
	// HostAliases are more addresses that lead to the host.
	HostAliases []netip.Addr
	// NoHostAccess keeps VMs from servers on the host's loopback.
	NoHostAccess bool
	// Rules are what VMs may open connections to beyond their own network, like
	// "allow host:8080", "deny 10.0.0.0/8" and "deny all". The first that fits
	// decides, and else it is allowed. More in docs/network.md.
	Rules []string
	// Leases is a file that keeps the addresses of VMs with a MAC address for
	// the next time.
	Leases string
	// MTU is the largest packet that VMs are told to use, 1280 to 65520, by
	// default 65520. Some network cards need 1500, like krunkit's without
	// offloading.
	MTU int
	// Control is the path of a socket on which other programs can control the
	// network too, with Connect or the netd command.
	Control string

	// InProcess runs netd inside this program, on macOS, and only once. For vz
	// that is up to a fifth faster with one connection, and up to twice on a busy
	// Mac. But an internal error of netd ends the program, and Close only ends
	// this access to the network: that and its VMs last as long as the program.
	// Program and Log are not used.
	InProcess bool
	// Program is a netd to run instead of the one that comes with this package.
	Program string
	// Log gets netd's messages, by default none.
	Log io.Writer
}

// Args are the options as the netd program takes them, names and values in
// turn, without InProcess, Program and Log.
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

// Hypervisor is what runs a VM.
type Hypervisor string

const (
	// QEMU is any released version from 7.2 on, on Linux and macOS.
	QEMU Hypervisor = "qemu"
	// VZ is github.com/Code-Hex/vz/v4 on macOS 27.
	VZ Hypervisor = "vz"
)

// Link is how a hypervisor hands over packets.
type Link string

const (
	// VhostUser is shared memory with QEMU on Linux.
	VhostUser Link = "vhost-user"
	// Dgram has a packet per datagram, on macOS: QEMU, vfkit, and
	// VZFileHandleNetworkDeviceAttachment with an MTU of up to 65535.
	Dgram Link = "dgram"
	// Stream is QEMU's -netdev stream, on any system. On macOS Dgram is much
	// faster when a VM sends.
	Stream Link = "stream"
	// Vz is shared memory with VZ, on macOS 27.
	Vz Link = "vz"
)

// VM is a virtual machine of the network. Everything is optional when one is
// added.
type VM struct {
	// Name is unique. By default one is made up. Other VMs find a VM "web" as
	// web and web.internal.
	Name string `json:"name,omitempty"`
	// Hypervisor decides what AddVM returns: Args for QEMU, Device for VZ, and
	// for any other, "", the Path of a socket to connect to.
	Hypervisor Hypervisor `json:"-"`
	// MemoryMB is the size of the VM's memory, as in QEMU's -m. QEMU on Linux
	// needs it, as it shares the memory with netd.
	MemoryMB int `json:"-"`
	// MAC is its Ethernet address. A VM that comes back with the same one
	// gets the same IP address.
	MAC string `json:"mac,omitempty"`
	// IP is by default the next one that is free.
	IP netip.Addr `json:"ip"`
	// IP6 is the IPv6 address that the VM uses. It is known once the VM's
	// network is up, so ask VMs for it. With a DHCPv6 client that is the one
	// with the last digits of IP: fd6e:6574:6400::15 for 192.168.5.15.
	IP6 netip.Addr `json:"ip6"`
	// Rules go before those of the network, for this VM alone.
	Rules []string `json:"-"`
	// Link is by default the fastest there is for the hypervisor. With QEMU,
	// Stream does without sharing memory.
	Link Link `json:"link,omitempty"`
	// Path is the socket that netd makes for the hypervisor.
	Path string `json:"path,omitempty"`
	// Connected tells whether the hypervisor is there. It is ignored when a VM
	// is added.
	Connected bool `json:"connected,omitempty"`

	// Args are from AddVM, to be added to those that QEMU is started with. They
	// are only of use to processes that this program starts.
	Args []string `json:"-"`
	// Device is from AddVM, for vz.WithCustomVirtioDevices.
	Device *Device `json:"-"`
}

// Forward is an address of the host that leads to a port of a VM.
type Forward struct {
	// Proto is "udp", or "" for TCP.
	Proto string         `json:"proto,omitempty"`
	Host  netip.AddrPort `json:"host"`
	VM    string         `json:"vm"`
	Port  uint16         `json:"port"`
	// IP6 tells whether it leads to the VM's IPv6 address.
	IP6 bool `json:"ip6,omitempty"`
}

// Info is how a network was set up.
type Info struct {
	Version  string       `json:"version"`
	Protocol int          `json:"protocol"`
	PID      int          `json:"pid"`
	Subnet   netip.Prefix `json:"subnet"`
	Gateway  netip.Addr   `json:"gateway"`
	DNS      netip.Addr   `json:"dns"`
	// These are not valid without IPv6.
	Subnet6  netip.Prefix `json:"subnet6"`
	Gateway6 netip.Addr   `json:"gateway6"`
	DNS6     netip.Addr   `json:"dns6"`
	MTU      int          `json:"mtu"`
	// CPUFlags is what to append to QEMU's "-cpu host" for full speed on this
	// computer, such as ",-fsrm,-erms", or "".
	CPUFlags string `json:"cpu_flags"`
}

// Error is what netd has against a request.
type Error string

func (e Error) Error() string { return "netd: " + string(e) }

// ErrClosed is returned after Close, or if netd has ended.
var ErrClosed = errors.New("netd: the network is closed")

// Network is a running netd. All methods can be used at the same time. A VM is
// given by its name or IP address, and "" is the first one.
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

// Spawn starts a netd of its own for this program, in another process unless
// Options.InProcess is set. It ends with Close, and also if this program ends in
// any way.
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

// Connect uses a netd that runs already, by the socket of its option --control.
// Close leaves it and its VMs alone.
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

// Info returns the network's addresses.
func (n *Network) Info() Info { return n.info }

// Done is closed when the network was closed, or a netd from Spawn has ended.
func (n *Network) Done() <-chan struct{} { return n.done }

func (n *Network) finish() { n.end.Do(func() { close(n.done) }) }

// Close ends the network of Spawn. That of Connect goes on without this program.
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
// With QEMU and KVM, "-cpu host"+n.Info().CPUFlags is the fastest processor.
//
// The VM stays until it is removed with RemoveVM. Its hypervisor can end, and be
// started again with the same.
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

// RemoveVM removes a VM, and its forwards. Its connections end.
func (n *Network) RemoveVM(vm string) error {
	_, err := n.ask(context.Background(), request{Cmd: "vm_remove", VM: &vm}, nil, nil)
	n.closeRemoved()
	return err
}

// VMs returns all VMs.
func (n *Network) VMs() (list []VM, err error) {
	_, err = n.ask(context.Background(), request{Cmd: "vm_list"}, nil, &list)
	return list, err
}

// Forward has connections to a TCP address of the host, like "127.0.0.1:8080",
// go to a port of a VM, given by name or address. They come to its IPv6 address if
// that is given, and else to the IPv4 one; by name, a server that only listens on IPv6 is found too.
// The result is the address of the host; the host picks the port if
// it is 0.
func (n *Network) Forward(host, vm string, port uint16) (netip.AddrPort, error) {
	return n.forward("", host, vm, port)
}

// ForwardUDP does the same for datagrams, and leads the answers back.
func (n *Network) ForwardUDP(host, vm string, port uint16) (netip.AddrPort, error) {
	return n.forward("udp", host, vm, port)
}

func (n *Network) forward(proto, host, vm string, port uint16) (netip.AddrPort, error) {
	var f Forward
	_, err := n.ask(context.Background(), request{Cmd: "forward_add", Proto: proto, Host: host, VM: &vm, Port: port}, nil, &f)
	return f.Host, err
}

// Unforward ends what Forward has begun. Connections that were made stay.
func (n *Network) Unforward(host string) error {
	_, err := n.ask(context.Background(), request{Cmd: "forward_remove", Host: host}, nil, nil)
	return err
}

// UnforwardUDP ends what ForwardUDP has begun.
func (n *Network) UnforwardUDP(host string) error {
	_, err := n.ask(context.Background(), request{Cmd: "forward_remove", Proto: "udp", Host: host}, nil, nil)
	return err
}

// Forwards returns all forwards.
func (n *Network) Forwards() (list []Forward, err error) {
	_, err = n.ask(context.Background(), request{Cmd: "forward_list"}, nil, &list)
	return list, err
}

// SetRules replaces Options.Rules, for what VMs open from now on. Connections that
// were made stay. Without rules everything is allowed.
func (n *Network) SetRules(rules ...string) error {
	return n.setRules(nil, rules)
}

// SetVMRules replaces the rules of one VM, which go before those of the network.
func (n *Network) SetVMRules(vm string, rules ...string) error {
	return n.setRules(&vm, rules)
}

func (n *Network) setRules(vm *string, rules []string) error {
	rules = append([]string{}, rules...) // null is no list
	_, err := n.ask(context.Background(), request{Cmd: "rules_set", VM: vm, Rules: &rules}, nil, nil)
	return err
}

// AddName gives a name an address in the DNS of the VMs. "*.example.com" is for all
// names below that have no address of their own.
func (n *Network) AddName(name string, ip netip.Addr) error {
	_, err := n.ask(context.Background(), request{Cmd: "dns_add", Name: name, IP: ip.String()}, nil, nil)
	return err
}

// RemoveName removes a name.
func (n *Network) RemoveName(name string) error {
	_, err := n.ask(context.Background(), request{Cmd: "dns_remove", Name: name}, nil, nil)
	return err
}

// Names returns the names that were added.
func (n *Network) Names() (names map[string]netip.Addr, err error) {
	_, err = n.ask(context.Background(), request{Cmd: "dns_list"}, nil, &names)
	return names, err
}

// Dial connects to a TCP port of a VM, without a port of the host that others
// could use. The connection is a *net.TCPConn.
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

// WaitPort waits until a VM accepts connections to a TCP port, and by default
// for a minute. The VM may be added in that time too.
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
