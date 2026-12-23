//go:build darwin

package netdvz

import (
	"sync"
	"unsafe"

	"github.com/Code-Hex/vz/v4"
	"github.com/ebitengine/purego"
)

// fallback serves devices through the functions of vz alone. These are what
// the library then needs of the framework; see hooks/vz/netd_vz_core.h.
type fallback struct {
	newCard  func(path string, rings bool, ops *[10]uintptr, ctx uintptr, queue uintptr) unsafe.Pointer
	started  func(card unsafe.Pointer, features uint64, rx, tx uint16)
	stopped  func(card unsafe.Pointer)
	notified func(card unsafe.Pointer)
	resumed  func(card unsafe.Pointer)
}

func (f *fallback) register(h uintptr) {
	purego.RegisterLibFunc(&f.newCard, h, "netd_vz_card_new")
	purego.RegisterLibFunc(&f.started, h, "netd_vz_card_start")
	purego.RegisterLibFunc(&f.stopped, h, "netd_vz_card_stop")
	purego.RegisterLibFunc(&f.notified, h, "netd_vz_card_notified")
	purego.RegisterLibFunc(&f.resumed, h, "netd_vz_card_resumed")
}

// served is what a card needs if it is served that way. It is used on the
// device's queue only.
type served struct {
	native   unsafe.Pointer
	ctx      vz.CustomVirtioContext
	device   *vz.CustomVirtioDevice
	queues   [2]*vz.VirtioQueue
	ram      *vz.GuestMemoryMapping
	elements []*vz.VirtioQueueElement // named by their place, plus one
	free     []int
}

var (
	cards sync.Map // of *card, by the number that the library has for it
	last  uintptr
	ops   = sync.OnceValue(func() *[10]uintptr {
		// The order is that of netd_vz_ops.
		return &[10]uintptr{
			purego.NewCallback(next), purego.NewCallback(giveBack), purego.NewCallback(forget),
			purego.NewCallback(readable), purego.NewCallback(writable), purego.NewCallback(read), purego.NewCallback(write),
			0, purego.NewCallback(mapMemory), purego.NewCallback(run),
		}
	})
	newCards sync.Mutex
)

func (c *card) serve(ctx vz.CustomVirtioContext) {
	c.ctx = ctx
	newCards.Lock()
	last++
	id := last
	newCards.Unlock()
	cards.Store(id, c)
	c.native = c.lib.newCard(c.socket, true, ops(), id, 0)
}

// The rest of vz.CustomVirtioDeviceDelegate.

func (c *card) DidAcceptDriverOK(_ vz.CustomVirtioContext, d *vz.CustomVirtioDevice) {
	f := d.NegotiatedFeatures()
	c.device, c.queues = d, [2]*vz.VirtioQueue{d.QueueAtIndex(0), d.QueueAtIndex(1)}
	if c.native == nil || f == nil || c.queues[0] == nil || c.queues[1] == nil {
		return
	}
	c.lib.started(c.native, uint64(f.Subset1)<<32|uint64(f.Subset0), c.queues[0].QueueSize(), c.queues[1].QueueSize())
}

func (c *card) stop() {
	if c.native != nil {
		c.lib.stopped(c.native)
	}
	c.queues, c.ram, c.elements, c.free = [2]*vz.VirtioQueue{}, nil, nil, nil
}

func (c *card) WillReset(vz.CustomVirtioContext, *vz.CustomVirtioDevice) { c.stop() }
func (c *card) WillStop(vz.CustomVirtioContext, *vz.CustomVirtioDevice)  { c.stop() }
func (c *card) WillPause(vz.CustomVirtioContext, *vz.CustomVirtioDevice) {}

func (c *card) WillResume(vz.CustomVirtioContext, *vz.CustomVirtioDevice) {
	if c.native != nil {
		c.lib.resumed(c.native)
	}
}

func (c *card) DidReceiveNotificationForQueue(vz.CustomVirtioContext, *vz.CustomVirtioDevice, *vz.VirtioQueue) {
	if c.native != nil {
		c.lib.notified(c.native)
	}
}

func of(id uintptr) *card {
	c, _ := cards.Load(id)
	return c.(*card)
}

func truth(ok bool) uintptr {
	if ok {
		return 1
	}
	return 0
}

func next(id uintptr, queue int32) uintptr {
	c := of(id)
	e := c.queues[queue].NextElement()
	if e == nil {
		return 0
	}
	if n := len(c.free); n > 0 {
		i := c.free[n-1]
		c.free = c.free[:n-1]
		c.elements[i] = e
		return uintptr(i + 1)
	}
	c.elements = append(c.elements, e)
	return uintptr(len(c.elements))
}

func (c *card) take(element uintptr) *vz.VirtioQueueElement {
	i := int(element) - 1
	e := c.elements[i]
	c.elements[i] = nil
	c.free = append(c.free, i)
	return e
}

func giveBack(id, element uintptr) { _ = of(id).take(element).ReturnToQueue() }
func forget(id, element uintptr)   { of(id).take(element) }

func readable(id, element uintptr) uintptr {
	return uintptr(of(id).elements[element-1].ReadBuffersByteCount())
}

func writable(id, element uintptr) uintptr {
	return uintptr(of(id).elements[element-1].WriteBuffersByteCount())
}

func read(id, element uintptr, to *byte, n uintptr) uintptr {
	return truth(of(id).elements[element-1].ReadBytesIntoBuffer(unsafe.Slice(to, n)) == nil)
}

func write(id, element uintptr, from *byte, n uintptr) uintptr {
	return truth(of(id).elements[element-1].WriteBytes(unsafe.Slice(from, n)) == nil)
}

func mapMemory(id uintptr, start, n uint64) uintptr {
	c := of(id)
	m := c.device.GuestMemoryMapping(start, n)
	if m == nil {
		return 0
	}
	c.ram = m
	return uintptr(m.MutableBytes())
}

func run(id, f, arg uintptr) {
	_ = of(id).ctx.RunOnDeviceQueue(func() error {
		purego.SyscallN(f, arg)
		return nil
	})
}
