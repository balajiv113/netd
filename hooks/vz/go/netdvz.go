//go:build darwin

// Package netdvz is a network card for virtual machines of
// github.com/Code-Hex/vz/v4 that is served by netd, as a process of its own
// (`netd --net-vz SOCKET`) or inside this program (Library.Start). It needs
// macOS 27.
//
// The work is done by libnetdvz.dylib, which hooks/vz/build.sh makes and which
// is loaded at run time, so this package has no C code. Packets do not pass
// through Go: the package has vz create the device, and the library then takes
// it over (see native).
package netdvz

import (
	"errors"
	"fmt"
	"net"
	"os"
	"reflect"
	"runtime"
	"slices"
	"strings"
	"sync"
	"unsafe"

	"github.com/Code-Hex/vz/v4"
	"github.com/ebitengine/purego"
)

// abi is what NETD_VZ_ABI in hooks/vz/netd_vz.h has to be.
const abi = 3

// Library is libnetdvz.dylib.
type Library struct {
	mu       sync.Mutex
	embedded []string // sockets of the netd in this program

	start     func(options string) *byte
	forward   func(spec string) *byte
	unforward func(address string) *byte
	features  func(local bool) uint32
	config    func(mac, config *byte)
	attach    func(device unsafe.Pointer, path string, local bool) bool
	fallback
}

// Load loads the library. If the program is signed with the hardened runtime,
// the library has to be signed by the same team.
func Load(path string) (*Library, error) {
	h, err := purego.Dlopen(path, purego.RTLD_NOW|purego.RTLD_LOCAL)
	if err != nil {
		return nil, fmt.Errorf("netdvz: %w", err)
	}
	if _, err := purego.Dlsym(h, "netd_vz_abi"); err != nil {
		return nil, fmt.Errorf("netdvz: %s is something else: %w", path, err)
	}
	var version func() uint32
	purego.RegisterLibFunc(&version, h, "netd_vz_abi")
	if v := version(); v != abi {
		return nil, fmt.Errorf("netdvz: %s has version %d instead of %d", path, v, abi)
	}
	l := &Library{}
	purego.RegisterLibFunc(&l.start, h, "netd_start")
	purego.RegisterLibFunc(&l.forward, h, "netd_forward")
	purego.RegisterLibFunc(&l.unforward, h, "netd_unforward")
	purego.RegisterLibFunc(&l.features, h, "netd_vz_device_features")
	purego.RegisterLibFunc(&l.config, h, "netd_vz_device_config")
	purego.RegisterLibFunc(&l.attach, h, "netd_vz_device_attach")
	l.fallback.register(h)
	return l, nil
}

// Start starts netd inside this program, once. Guests of the program that use
// its sockets get their fastest network; those of other programs, and QEMU's,
// can use the same netd. The network ends with the program. The options are
// those of the netd program for guests without an agent, names and values in
// turn:
//
//	lib.Start("--net-vz", a, "--net-dgram", b, "--forward", "127.0.0.1:8080=80")
func (l *Library) Start(options ...string) error {
	if len(options)%2 != 0 {
		return errors.New("netdvz: every option needs a value")
	}
	var lines strings.Builder
	var sockets []string
	for i := 0; i < len(options); i += 2 {
		name, value := options[i], options[i+1]
		if strings.ContainsAny(name+value, "\n\r\x00") {
			return errors.New("netdvz: bad character in an option")
		}
		if name == "--net-vz" {
			sockets = append(sockets, value)
		}
		lines.WriteString(name + " " + value + "\n")
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if err := failure(l.start(lines.String())); err != nil {
		return err
	}
	l.embedded = sockets
	return nil
}

// failure is what one of netd's functions returned.
func failure(e *byte) error {
	if e == nil {
		return nil
	}
	n := 0
	for *(*byte)(unsafe.Add(unsafe.Pointer(e), n)) != 0 {
		n++
	}
	return errors.New("netd: " + string(unsafe.Slice(e, n)))
}

// Forward has the netd in this program pass connections to a TCP address of
// the host, "127.0.0.1:8080", on to a port of a guest, "192.168.5.16:80". A
// netd outside takes the same as commands on the socket of its option
// --control.
func (l *Library) Forward(host, guest string) error {
	return failure(l.forward(host + "=" + guest))
}

// Unforward ends that. Connections that were made stay.
func (l *Library) Unforward(host string) error {
	return failure(l.unforward(host))
}

// NewDevice returns a network card for one virtual machine; pass it to
// vz.WithCustomVirtioDevices. The socket is of netd's option --net-vz. A netd
// outside of this program may start later, and come back after a restart; one
// inside has to be started first. Every guest needs a MAC address of its own.
//
// The card lives until the program ends.
func (l *Library) NewDevice(socket string, mac net.HardwareAddr) (*vz.CustomVirtioDeviceConfiguration, error) {
	if len(mac) != 6 {
		return nil, fmt.Errorf("netdvz: bad MAC address %q", mac)
	}
	if len(socket) == 0 || len(socket) > 103 {
		return nil, errors.New("netdvz: the socket's path has to have 1 to 103 bytes")
	}
	l.mu.Lock()
	c := &card{lib: l, socket: socket, embedded: slices.Contains(l.embedded, socket)}
	l.mu.Unlock()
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
		f.Subset0 |= l.features(c.embedded || !c.direct)
		return vz.WithCustomVirtioOptionalFeatures(f)(d)
	}
	// Two queues, of a network card (1), as PCI class 2, network, Ethernet.
	return vz.NewCustomVirtioDeviceConfiguration(1, 2, 0, 2, features,
		vz.WithCustomVirtioDeviceSpecificConfiguration(config), vz.WithCustomVirtioProvider(provider))
}

// native returns the Objective-C object behind one of vz's, or nil if vz has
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

// card is the delegate of a device until the library takes it over, or for good
// if that is not possible.
type card struct {
	lib      *Library
	socket   string
	embedded bool
	direct   bool // expect to serve the device natively
	served
}

// DidCreateDevice implements vz.CustomVirtioDeviceDelegate.
func (c *card) DidCreateDevice(_ vz.CustomVirtioContext, d *vz.CustomVirtioDevice) {
	if p := native(d); c.direct && p != nil {
		ok := c.lib.attach(p, c.socket, c.embedded)
		runtime.KeepAlive(d)
		if ok {
			return // the last event that comes here
		}
	}
	c.serve()
}
