//go:build unix

package netd_test

import (
	"context"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/netip"
	"os"
	"os/exec"
	"time"

	netd "github.com/balajiv113/netd/go"
)

// A VM of QEMU, whose web server is at localhost:8080.
func Example() {
	n, err := netd.Spawn(netd.Options{})
	if err != nil {
		log.Fatal(err)
	}
	defer n.Close()

	vm, err := n.AddVM(netd.VM{Name: "web", Hypervisor: netd.QEMU, MemoryMB: 2048})
	if err != nil {
		log.Fatal(err)
	}
	args := []string{"-M", "virt", "-accel", "hvf", "-cpu", "host", "-m", "2048", "disk.img"}
	cmd := exec.Command("qemu-system-aarch64", append(args, vm.Args...)...)
	if err := cmd.Start(); err != nil {
		log.Fatal(err)
	}

	if _, err := n.Forward("127.0.0.1:8080", "web", 80); err != nil {
		log.Fatal(err)
	}
	if err := n.WaitPort(context.Background(), "web", 80); err != nil {
		log.Fatal(err)
	}
	fmt.Println("http://127.0.0.1:8080 is the VM", vm.IP)
	_ = cmd.Wait()
}

// All options that a network in a process of its own has.
func ExampleSpawn() {
	n, err := netd.Spawn(netd.Options{
		Subnet:       "10.10.0.0/24",
		Subnet6:      "fd00:10:10::/64",
		Resolver:     netip.MustParseAddrPort("1.1.1.1:53"),
		HostAliases:  []netip.Addr{netip.MustParseAddr("10.10.0.4")},
		NoHostAccess: false,
		Rules:        []string{"allow host:8080", "deny host", "deny 10.0.0.0/8"},
		Leases:       "/var/tmp/my-vms.json",
		MTU:          65520,
		Control:      "/tmp/netd.sock",
		Log:          os.Stderr,
	})
	if err != nil {
		log.Fatal(err)
	}
	defer n.Close()
	fmt.Println("VMs see this computer as", n.Info().Gateway)
}

// Another program adds a VM to a network that was started with --control
// /tmp/netd.sock, or with Options.Control.
func ExampleConnect() {
	n, err := netd.Connect("/tmp/netd.sock")
	if err != nil {
		log.Fatal(err)
	}
	defer n.Close() // the network goes on
	vms, err := n.VMs()
	if err != nil {
		log.Fatal(err)
	}
	for _, vm := range vms {
		fmt.Println(vm.Name, vm.IP, vm.IP6, vm.Connected)
	}
}

// The same options for a netd that is started in another way.
func ExampleOptions_Args() {
	o := netd.Options{Subnet: "10.10.0.0/24", Rules: []string{"deny host"}, Control: "/tmp/netd.sock"}
	fmt.Printf("%q\n", o.Args())
	// Output: ["--subnet" "10.10.0.0/24" "--rule" "deny host" "--control" "/tmp/netd.sock"]
}

// A VM of vfkit, which connects to a socket.
func ExampleNetwork_AddVM_socket() {
	n, err := netd.Spawn(netd.Options{})
	if err != nil {
		log.Fatal(err)
	}
	defer n.Close()
	vm, err := n.AddVM(netd.VM{Name: "mac", Link: netd.Dgram, MAC: "52:54:00:00:00:01"})
	if err != nil {
		log.Fatal(err)
	}
	cmd := exec.Command("vfkit", "--cpus", "2", "--memory", "2048",
		"--device", "virtio-net,unixSocketPath="+vm.Path+",mac="+vm.MAC)
	fmt.Println(cmd.Run())
}

// A VM that always has the same address and rules, without a file of leases.
func ExampleNetwork_AddVM_fixed() {
	n, err := netd.Spawn(netd.Options{})
	if err != nil {
		log.Fatal(err)
	}
	defer n.Close()
	vm, err := n.AddVM(netd.VM{
		Name:       "agent",
		Hypervisor: netd.QEMU,
		MemoryMB:   2048,
		MAC:        "52:54:00:00:00:01",
		IP:         netip.MustParseAddr("192.168.5.20"),
		Rules:      []string{"allow dns", "allow all:443", "deny all"},
	})
	fmt.Println(vm.Args, err)
}

// Ports of the host that lead to a VM.
func ExampleNetwork_Forward() {
	var n *netd.Network // from Spawn or Connect

	// The host picks a port.
	host, err := n.Forward("127.0.0.1:0", "web", 80)
	fmt.Println(host, err)
	// Over IPv6 on both sides.
	host, err = n.Forward("[::1]:8080", "fd6e:6574:6400::15", 80)
	fmt.Println(host, err)
	// It ends.
	err = n.Unforward(host.String())
	fmt.Println(err)
}

// A UDP port of the host that leads to a VM.
func ExampleNetwork_ForwardUDP() {
	var n *netd.Network // from Spawn or Connect

	host, err := n.ForwardUDP("127.0.0.1:8053", "dns-server", 53)
	fmt.Println(host, err)
	err = n.UnforwardUDP("127.0.0.1:8053")
	fmt.Println(err)
}

// No VM gets into the office network.
func ExampleNetwork_SetRules() {
	var n *netd.Network // from Spawn or Connect

	err := n.SetRules("deny 10.0.0.0/8", "deny fd00::/8")
	fmt.Println(err)
	err = n.SetRules() // everything is allowed again
	fmt.Println(err)
}

// One VM can only use HTTPS.
func ExampleNetwork_SetVMRules() {
	var n *netd.Network // from Spawn or Connect

	err := n.SetVMRules("agent", "allow dns", "allow all:443", "deny all")
	fmt.Println(err)
}

// Names that all VMs can look up.
func ExampleNetwork_AddName() {
	var n *netd.Network // from Spawn or Connect

	err := n.AddName("db.internal", netip.MustParseAddr("192.168.5.16"))
	fmt.Println(err)
	err = n.AddName("*.apps.test", netip.MustParseAddr("192.168.5.16"))
	fmt.Println(err)
	err = n.RemoveName("db.internal")
	fmt.Println(err)
}

// HTTP requests to a VM without a port on the host.
func ExampleNetwork_Dial() {
	var n *netd.Network // from Spawn or Connect

	client := http.Client{Transport: &http.Transport{
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			return n.Dial(ctx, "web", 80)
		},
	}}
	r, err := client.Get("http://web/")
	if err != nil {
		log.Fatal(err)
	}
	defer r.Body.Close()
	_, _ = io.Copy(os.Stdout, r.Body)
}

// Until a VM has started, for at most two minutes.
func ExampleNetwork_WaitPort() {
	var n *netd.Network // from Spawn or Connect

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	if err := n.WaitPort(ctx, "web", 22); err != nil {
		log.Fatal(err)
	}
}

// A netd that ends by itself.
func ExampleNetwork_Done() {
	var n *netd.Network // from Spawn or Connect

	go func() {
		<-n.Done()
		log.Print("the network is gone")
	}()
}
