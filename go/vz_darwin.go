//go:build cgo

package netd

// Virtual machines of github.com/Code-Hex/vz/v4. The work is done by
// libnetdvz.dylib, which comes along and is made by build.sh. Packets do
// not pass through Go: this has vz create the device, and the library then takes
// it over (see native).

import (
	"context"
	_ "embed"
	"errors"
	"fmt"
	"net"
	"os"
	"reflect"
	"runtime"
	"strings"
	"sync"
	"syscall"
	"unsafe"

	"github.com/Code-Hex/vz/v4"
	"github.com/ebitengine/purego"

	"github.com/balajiv113/netd/go/internal/embedded"
)

// VZLibrary is the path of libnetdvz.dylib to use instead of the one that comes
// with this package. A program that is signed with the hardened runtime needs
// it: such a program only loads what is signed by the same team. Set it before
// anything else is used.
var VZLibrary string

// abi is what NETD_VZ_ABI in crates/netd/include/netd.h has to be.
const abi = 4

type library struct {
	start    func(options string) unsafe.Pointer
	call     func(request string, fd int32, result *int32) unsafe.Pointer
	free     func(answer unsafe.Pointer)
	features func() uint32
	config   func(mac, config *byte)
	attach   func(device unsafe.Pointer, path string) bool
	fallback
}

var load = sync.OnceValues(func() (*library, error) {
	path := VZLibrary
	if path == "" {
		if len(dylib) == 0 {
			return nil, errors.New("netd: vz is not supported on Intel Macs")
		}
		var err error
		if path, err = embedded.File("libnetdvz.dylib", dylib); err != nil {
			return nil, fmt.Errorf("netd: unpacking the library: %w", err)
		}
	}
	h, err := purego.Dlopen(path, purego.RTLD_NOW|purego.RTLD_LOCAL)
	if err != nil {
		return nil, fmt.Errorf("netd: %w", err)
	}
	if _, err := purego.Dlsym(h, "netd_vz_abi"); err != nil {
		return nil, fmt.Errorf("netd: %s is something else: %w", path, err)
	}
	var version func() uint32
	purego.RegisterLibFunc(&version, h, "netd_vz_abi")
	if v := version(); v != abi {
		return nil, fmt.Errorf("netd: %s has version %d instead of %d", path, v, abi)
	}
	l := &library{}
	purego.RegisterLibFunc(&l.start, h, "netd_start")
	purego.RegisterLibFunc(&l.call, h, "netd_call")
	purego.RegisterLibFunc(&l.free, h, "netd_free")
	purego.RegisterLibFunc(&l.features, h, "netd_vz_device_features")
	purego.RegisterLibFunc(&l.config, h, "netd_vz_device_config")
	purego.RegisterLibFunc(&l.attach, h, "netd_vz_device_attach")
	l.fallback.register(h)
	return l, nil
})

// text copies a C string.
func text(p unsafe.Pointer) string {
	n := 0
	for *(*byte)(unsafe.Add(p, n)) != 0 {
		n++
	}
	return string(unsafe.Slice((*byte)(p), n))
}

// inProcess is Spawn with Options.InProcess.
func inProcess(o Options) (*Network, error) {
	l, err := load()
	if err != nil {
		return nil, err
	}
	var lines strings.Builder
	args := o.Args()
	for i := 0; i < len(args); i += 2 {
		if strings.ContainsAny(args[i+1], "\n\r\x00") {
			return nil, errors.New("netd: bad character in an option")
		}
		lines.WriteString(args[i] + " " + args[i+1] + "\n")
	}
	if e := l.start(lines.String()); e != nil {
		return nil, errors.New("netd: " + text(e))
	}
	var mu sync.Mutex
	closed := false
	call := func(ctx context.Context, request []byte, file *os.File) ([]byte, *os.File, error) {
		mu.Lock()
		c := closed
		mu.Unlock()
		if c {
			return nil, nil, ErrClosed
		}
		return l.request(ctx, request, file)
	}
	return newNetwork(call, func() error {
		mu.Lock()
		defer mu.Unlock()
		closed = true
		return nil
	})
}

func (l *library) request(ctx context.Context, request []byte, file *os.File) ([]byte, *os.File, error) {
	if err := ctx.Err(); err != nil {
		return nil, nil, err
	}
	fd := int32(-1)
	if file != nil {
		raw, err := file.SyscallConn()
		if err != nil {
			return nil, nil, err
		}
		var dup error
		err = raw.Control(func(f uintptr) {
			syscall.ForkLock.RLock()
			defer syscall.ForkLock.RUnlock()
			var n int
			if n, dup = syscall.Dup(int(f)); dup == nil {
				syscall.CloseOnExec(n)
				fd = int32(n)
			}
		})
		if err = errors.Join(err, dup); err != nil {
			return nil, nil, err
		}
	}
	type result struct {
		answer []byte
		file   *os.File
	}
	done := make(chan result, 1)
	go func() {
		got := int32(-1)
		p := l.call(string(request), fd, &got)
		r := result{answer: []byte(text(p))}
		l.free(p)
		if got >= 0 {
			r.file = os.NewFile(uintptr(got), "netd")
		}
		done <- r
	}()
	select {
	case r := <-done:
		return r.answer, r.file, nil
	case <-ctx.Done():
		go func() {
			if r := <-done; r.file != nil {
				r.file.Close()
			}
		}()
		return nil, nil, ctx.Err()
	}
}

// Device is for vz.WithCustomVirtioDevices.
type Device = vz.CustomVirtioDeviceConfiguration

func (n *Network) addVZ(vm VM) (VM, error) {
	if vm.Link != "" && vm.Link != Vz {
		return VM{}, fmt.Errorf("netd: vz has no link %s", vm.Link)
	}
	vm.Link = Vz
	if vm.MAC == "" {
		vm.MAC = NewMAC()
	}
	mac, err := net.ParseMAC(vm.MAC)
	if err != nil {
		return VM{}, fmt.Errorf("netd: %w", err)
	}
	if _, err := load(); err != nil {
		return VM{}, err
	}
	added, err := n.addPath(vm)
	if err != nil {
		return VM{}, err
	}
	if added.Device, err = newDevice(added.Path, mac); err != nil {
		_ = n.RemoveVM(added.Name)
		if errors.Is(err, vz.ErrUnsupportedOSVersion) {
			err = fmt.Errorf("netd: vz needs macOS 27: %w", err)
		}
		return VM{}, err
	}
	return added, nil
}

// newDevice returns a device that is served at a socket of netd. That may start
// later, and come back after a restart. The device lives until the program ends.
func newDevice(socket string, mac net.HardwareAddr) (*Device, error) {
	l, err := load()
	if err != nil {
		return nil, err
	}
	if len(mac) != 6 {
		return nil, fmt.Errorf("netd: bad MAC address %q", mac)
	}
	if len(socket) == 0 || len(socket) > 103 {
		return nil, errors.New("netd: the socket's path has to have 1 to 103 bytes")
	}
	c := &delegate{lib: l, socket: socket}
	provider, err := vz.NewCustomVirtioDeviceDelegateProvider(c)
	if err != nil {
		return nil, err
	}
	c.direct = native(provider) != nil && os.Getenv("NETD_VZ_NATIVE") != "0" // for tests
	var data [12]byte
	l.config(&mac[0], &data[0])
	config, err := vz.NewVirtioDeviceSpecificConfiguration(data[:])
	if err != nil {
		return nil, err
	}
	features := func(d *vz.CustomVirtioDeviceConfiguration) error {
		f := d.OptionalFeatures()
		f.Subset0 |= l.features()
		return vz.WithCustomVirtioOptionalFeatures(f)(d)
	}
	// Two queues, of a network device (1), as PCI class 2, network, Ethernet.
	return vz.NewCustomVirtioDeviceConfiguration(1, 2, 0, 2, features,
		vz.WithCustomVirtioDeviceSpecificConfiguration(config), vz.WithCustomVirtioProvider(provider))
}

// PRIVATE, see docs/private.md: native returns the Objective-C object behind one of vz's, or nil if vz has
// changed. It has no function for that, so this looks at its private fields. A
// device that is out of reach is served through vz's functions instead, which
// is slower; see fallback.
func native(o any) unsafe.Pointer {
	v := reflect.ValueOf(o)
	for _, name := range []string{"pointer", "managed", "reference", "pointer"} {
		if v.Kind() != reflect.Pointer || v.IsNil() || v.Elem().Kind() != reflect.Struct {
			return nil
		}
		if v = v.Elem().FieldByName(name); !v.IsValid() {
			return nil
		}
	}
	if v.Kind() != reflect.UnsafePointer {
		return nil
	}
	return v.UnsafePointer()
}

// delegate is that of a device until the library takes it over, or for good
// if that is not possible.
type delegate struct {
	lib    *library
	socket string
	direct bool // expect to serve the device natively
	served
}

// DidCreateDevice implements vz.CustomVirtioDeviceDelegate.
func (c *delegate) DidCreateDevice(_ vz.CustomVirtioContext, d *vz.CustomVirtioDevice) {
	if p := native(d); c.direct && p != nil {
		ok := c.lib.attach(p, c.socket)
		runtime.KeepAlive(d)
		if ok {
			return // the last event that comes here
		}
	}
	c.serve()
}
