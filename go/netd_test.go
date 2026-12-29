//go:build linux || darwin

package netd

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"
)

func spawn(t *testing.T, o Options) *Network {
	t.Helper()
	// $NETD is another build to test.
	if o.Program = os.Getenv("NETD"); testing.Verbose() {
		o.Log = os.Stderr
	}
	n, err := Spawn(o)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { n.Close() })
	return n
}

func check(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

func fails(t *testing.T, err error, why string) {
	t.Helper()
	if err == nil || !strings.Contains(err.Error(), why) {
		t.Fatalf("%v instead of %q", err, why)
	}
}

func TestEverythingWithoutAVM(t *testing.T) {
	control := filepath.Join("/tmp", "netd-go-test-"+strconv.Itoa(os.Getpid()))
	n := spawn(t, Options{Subnet: "10.7.0.0/24", Control: control, HostAliases: []netip.Addr{netip.MustParseAddr("10.7.0.9")}, Rules: []string{"deny 10.0.0.0/8"}})
	defer os.Remove(control)
	if i := n.Info(); i.Gateway != netip.MustParseAddr("10.7.0.2") || i.Subnet != netip.MustParsePrefix("10.7.0.0/24") || i.PID == os.Getpid() {
		t.Fatal(i)
	}
	a, err := n.AddVM(VM{Name: "a", MAC: "52:54:00:00:00:01", Link: Stream})
	check(t, err)
	if a.IP != netip.MustParseAddr("10.7.0.15") || a.Path == "" || a.Connected {
		t.Fatal(a)
	}
	other, err := Connect(control)
	check(t, err)
	list, err := other.VMs()
	check(t, err)
	if !reflect.DeepEqual(list, []VM{a}) {
		t.Fatal(list, a)
	}
	_, err = other.AddVM(VM{Name: "a", Link: Stream})
	fails(t, err, "there is a VM a already")
	host, err := n.Forward("127.0.0.1:0", "a", 80)
	check(t, err)
	fs, err := other.Forwards()
	check(t, err)
	if !slices.Equal(fs, []Forward{{Host: host, VM: "a", Port: 80}}) {
		t.Fatal(fs)
	}
	check(t, n.Unforward(host.String()))
	fails(t, n.Unforward(host.String()), "not forwarded")
	if i := n.Info(); i.Subnet6 != netip.MustParsePrefix("fd6e:6574:6400::/64") || i.Gateway6 != netip.MustParseAddr("fd6e:6574:6400::2") {
		t.Fatal(i)
	}
	host, err = n.ForwardUDP("127.0.0.1:0", "a", 53)
	check(t, err)
	fs, err = other.Forwards()
	check(t, err)
	if !slices.Equal(fs, []Forward{{Proto: "udp", Host: host, VM: "a", Port: 53}}) {
		t.Fatal(fs)
	}
	fails(t, n.Unforward(host.String()), "not forwarded")
	check(t, n.UnforwardUDP(host.String()))
	b, err := n.AddVM(VM{Name: "b", Link: Stream, Rules: []string{"allow dns", "deny all"}})
	check(t, err)
	rules := func(vm string) string {
		b, _, err := n.call(context.Background(), []byte(`{"cmd":"rules_list"`+vm+`}`), nil)
		check(t, err)
		return string(b)
	}
	for _, r := range [][2]string{{"", `{"ok":["deny 10.0.0.0/8"]}`}, {`,"vm":"b"`, `{"ok":["allow dns","deny all"]}`}, {`,"vm":"a"`, `{"ok":[]}`}} {
		if got := rules(r[0]); got != r[1] {
			t.Fatal(got, r)
		}
	}
	check(t, n.SetRules())
	check(t, n.SetVMRules(b.Name, "deny host:22"))
	if rules("") != `{"ok":[]}` || rules(`,"vm":"b"`) != `{"ok":["deny host:22"]}` {
		t.Fatal(rules(""), rules(`,"vm":"b"`))
	}
	fails(t, n.SetRules("deny example.com"), "bad rule")
	check(t, n.RemoveVM("b"))
	check(t, n.AddName("db.internal", a.IP))
	names, err := n.Names()
	check(t, err)
	if len(names) != 1 || names["db.internal"] != a.IP {
		t.Fatal(names)
	}
	check(t, n.RemoveName("db.internal"))

	// Requests that take long do not hold up others, and end with their context.
	ctx, cancel := context.WithCancel(context.Background())
	var wg sync.WaitGroup
	for range 10 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if err := n.WaitPort(ctx, "a", 1); !errors.Is(err, context.Canceled) {
				t.Error(err)
			}
		}()
	}
	time.Sleep(50 * time.Millisecond)
	start := time.Now()
	_, err = n.VMs()
	check(t, err)
	cancel()
	wg.Wait()
	if d := time.Since(start); d > time.Second {
		t.Fatal(d)
	}
	short, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	if _, err = n.Dial(short, "a", 1); err == nil {
		t.Fatal("connected")
	}

	// The other one leaves the network alone.
	check(t, other.Close())
	_, err = other.VMs()
	if !errors.Is(err, ErrClosed) {
		t.Fatal(err)
	}
	check(t, n.RemoveVM("a"))
	fails(t, n.RemoveVM("a"), "no VM a")
	check(t, n.Close())
	<-n.Done()
	if _, err = n.VMs(); !errors.Is(err, ErrClosed) {
		t.Fatal(err)
	}
	if _, err := os.Stat(a.Path); err == nil {
		t.Fatal("a socket is left")
	}
}

func TestBadVMsAreExplained(t *testing.T) {
	n := spawn(t, Options{})
	for _, c := range []struct {
		vm   VM
		want string
	}{
		{VM{Hypervisor: "xen"}, "unknown hypervisor"},
		{VM{Hypervisor: QEMU, Link: VhostUser}, "MemoryMB"},
		{VM{Hypervisor: QEMU, Path: "/tmp/x"}, "no path"},
		{VM{Hypervisor: VZ, Link: Stream}, "vz"},
	} {
		if vm, err := n.AddVM(c.vm); err == nil || !strings.Contains(err.Error(), c.want) {
			t.Error(vm, err)
		}
	}
	if list, err := n.VMs(); err != nil || len(list) != 0 {
		t.Error(list, err)
	}
}

func TestBadOptionsAreExplained(t *testing.T) {
	_, err := Spawn(Options{Subnet: "10.0.0.0/30", Program: os.Getenv("NETD")})
	fails(t, err, "only /8 to /27")
	_, err = Spawn(Options{Subnet6: "fd00::/48", Program: os.Getenv("NETD")})
	fails(t, err, "bad subnet fd00::/48")
	_, err = Spawn(Options{MTU: 1000, Program: os.Getenv("NETD")})
	fails(t, err, "bad MTU 1000: it is 1280 to 65520")
	if n := spawn(t, Options{MTU: 1500}); n.Info().MTU != 1500 {
		t.Error(n.Info().MTU)
	}
	_, err = Spawn(Options{Resolver: netip.MustParseAddrPort("127.0.0.1:53"), Leases: "/", Program: os.Getenv("NETD")})
	fails(t, err, "netd: /: ")
}

func TestNetdEnds(t *testing.T) {
	n := spawn(t, Options{})
	check(t, syscall.Kill(n.Info().PID, syscall.SIGKILL))
	select {
	case <-n.Done():
	case <-time.After(5 * time.Second):
		t.Fatal("unnoticed")
	}
	if _, err := n.VMs(); !errors.Is(err, ErrClosed) {
		t.Fatal(err)
	}
}

// The program of this test is started again, and killed.
func TestNetdEndsWithItsProgram(t *testing.T) {
	if os.Getenv("NETD_TEST_CHILD") != "" {
		n := spawn(t, Options{})
		os.Stdout.WriteString("pid " + strconv.Itoa(n.Info().PID) + "\n")
		select {}
	}
	cmd := exec.Command(os.Args[0], "-test.run", "^TestNetdEndsWithItsProgram$")
	cmd.Env = append(os.Environ(), "NETD_TEST_CHILD=1")
	out, err := cmd.StdoutPipe()
	check(t, err)
	check(t, cmd.Start())
	b := make([]byte, 100)
	k, err := out.Read(b)
	check(t, err)
	_, s, _ := strings.Cut(strings.TrimSpace(string(b[:k])), "pid ")
	pid, err := strconv.Atoi(s)
	check(t, err)
	check(t, syscall.Kill(pid, 0))
	check(t, cmd.Process.Kill())
	_ = cmd.Wait()
	for range 100 {
		if syscall.Kill(pid, 0) != nil {
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatal("netd is still there")
}

// Two VMs with QEMU, which need $KERNEL and the initrd of bench/vmtest/netvm.sh
// as $INITRD. $QEMU is another QEMU, and ACCEL=tcg does without KVM.
func TestQEMU(t *testing.T) {
	kernel, initrd := os.Getenv("KERNEL"), os.Getenv("INITRD")
	if kernel == "" || initrd == "" {
		t.Skip("no $KERNEL and $INITRD")
	}
	n := spawn(t, Options{})
	kinds := []Link{"", Stream}
	var vms []VM
	for i, link := range kinds {
		vm, err := n.AddVM(VM{Name: string(rune('a' + i)), Hypervisor: QEMU, Link: link, MemoryMB: 512})
		check(t, err)
		vms = append(vms, vm)
	}
	// Again with the same arguments, as after a crash.
	for range 3 {
		runQEMU(t, n, vms, kernel, initrd)
	}
	for _, vm := range vms {
		check(t, n.RemoveVM(vm.IP.String()))
	}
	if list, err := n.VMs(); err != nil || len(list) != 0 || len(n.inherited) != 0 {
		t.Error("still there:", list, n.inherited, err)
	}
}

func runQEMU(t *testing.T, n *Network, vms []VM, kernel, initrd string) {
	t.Helper()
	for _, vm := range vms {
		cmd := qemu(t, kernel, initrd)
		cmd.Args = append(cmd.Args, vm.Args...)
		check(t, cmd.Start())
		defer func() {
			_ = cmd.Process.Kill()
			_ = cmd.Wait()
		}()
	}
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	var targets []string
	for _, vm := range vms {
		check(t, n.WaitPort(ctx, vm.Name, 7000))
		// The IPv6 address has the same digits as the other.
		ip6 := "fd6e:6574:6400::" + vm.IP.String()[strings.LastIndex(vm.IP.String(), ".")+1:]
		check(t, n.WaitPort(ctx, ip6, 7000))
		targets = append(targets, vm.Name, ip6)
		list, err := n.VMs()
		check(t, err)
		if !slices.ContainsFunc(list, func(v VM) bool { return v.Name == vm.Name && v.IP6.String() == ip6 }) {
			t.Errorf("%s has not %s: %v", vm.Name, ip6, list)
		}
	}
	for _, vm := range targets {
		c, err := n.Dial(ctx, vm, 7000)
		check(t, err)
		echo(t, c)
		host, err := n.Forward("127.0.0.1:0", vm, 7000)
		check(t, err)
		c, err = net.Dial("tcp", host.String())
		check(t, err)
		echo(t, c)
		udp, err := n.ForwardUDP("127.0.0.1:0", vm, 7000)
		check(t, err)
		c, err = net.Dial("udp", udp.String())
		check(t, err)
		echoUDP(t, c)
		check(t, n.Unforward(host.String()))
		check(t, n.UnforwardUDP(udp.String()))
	}
	// They end in the middle of transfers in both directions.
	for _, vm := range vms {
		for _, mode := range []string{"U", "D"} {
			c, err := n.Dial(ctx, vm.Name, 7000)
			check(t, err)
			defer c.Close()
			_, err = c.Write([]byte(mode + "\x00\x00\x00\x00"))
			check(t, err)
			go func() {
				if mode == "U" {
					_, _ = io.Copy(c, zeros{})
				} else {
					_, _ = io.Copy(io.Discard, c)
				}
			}()
		}
	}
	time.Sleep(200 * time.Millisecond)
}

type zeros struct{}

func (zeros) Read(b []byte) (int, error) { return len(b), nil }

func qemu(t *testing.T, kernel, initrd string) *exec.Cmd {
	program, machine, console, accel := "qemu-system-x86_64", "q35", "ttyS0", "kvm"
	if uname, _ := exec.Command("uname", "-m").Output(); strings.TrimSpace(string(uname)) != "x86_64" {
		program, machine, console = "qemu-system-aarch64", "virt", "ttyAMA0"
	}
	if _, err := os.Stat("/dev/kvm"); err != nil {
		accel = "hvf"
	}
	if q := os.Getenv("QEMU"); q != "" {
		program = q
	}
	cpu := "host"
	if a := os.Getenv("ACCEL"); a == "tcg" {
		accel, cpu = a, "max"
	}
	cmd := exec.Command(program, "-M", machine, "-accel", accel, "-cpu", cpu, "-smp", "2", "-m", "512", "-nodefaults", "-nographic",
		"-serial", "stdio", "-kernel", kernel, "-initrd", initrd, "-append", "console="+console+" rdinit=/init quiet no_timer_check tool=nbench role=b secs=1")
	var log bytes.Buffer
	cmd.Stdout, cmd.Stderr = &log, &log
	t.Cleanup(func() { // after it has ended
		if t.Failed() {
			t.Logf("%s\n%s", strings.Join(cmd.Args, " "), log.String())
		}
	})
	return cmd
}

// echoUDP uses the same server as echo.
func echoUDP(t *testing.T, c net.Conn) {
	t.Helper()
	defer c.Close()
	b := make([]byte, 9)
	for range 50 { // datagrams may get lost
		check(t, c.SetDeadline(time.Now().Add(100*time.Millisecond)))
		_, err := c.Write([]byte("ping"))
		check(t, err)
		if n, err := c.Read(b); err == nil && string(b[:n]) == "ping" {
			return
		}
	}
	t.Fatal("no answer")
}

// echo uses the server of crates/nbench.
func echo(t *testing.T, c net.Conn) {
	t.Helper()
	defer c.Close()
	check(t, c.SetDeadline(time.Now().Add(5*time.Second)))
	_, err := c.Write([]byte("R\x00\x00\x00\x01x"))
	check(t, err)
	b := make([]byte, 1)
	_, err = io.ReadFull(c, b)
	check(t, err)
	if b[0] != 'x' {
		t.Fatal(b)
	}
}
