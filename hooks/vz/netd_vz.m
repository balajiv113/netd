// See netd_vz.h.
#import <Virtualization/Virtualization.h>

#include "netd_vz.h"
#include "netd_vz_core.h"

uint32_t netd_vz_abi(void) { return NETD_VZ_ABI; }
uint32_t netd_vz_device_features(_Bool local) { return (uint32_t)netd_vz_card_features(local); }
void netd_vz_device_config(const uint8_t mac[6], uint8_t config[12]) { netd_vz_card_config(mac, config); }

#if __MAC_OS_X_VERSION_MAX_ALLOWED >= 270000

API_AVAILABLE(macos(27.0))
@interface NetdVzCard : NSObject <VZCustomVirtioDeviceConfigurationDelegate, VZCustomVirtioDeviceDelegate>
@end

@implementation NetdVzCard {
    @public
    struct netd_vz_card *_card;
    dispatch_queue_t _queue;
    __weak VZCustomVirtioDevice *_device;
    VZVirtioQueue *_guest[2];
    VZGuestMemoryMapping *_ram;
}

- (void)customVirtioConfiguration:(VZCustomVirtioDeviceConfiguration *)c didCreateDevice:(VZCustomVirtioDevice *)device {
    _device = device;
    device.delegate = self;
}

- (void)customVirtioDeviceDidAcceptDriverOk:(VZCustomVirtioDevice *)device {
    VZNegotiatedVirtioFeatureSet *f = device.negotiatedFeatures;
    for (uint16_t q = 0; q < 2; q++) _guest[q] = [device queueAtIndex:q];
    netd_vz_card_start(_card, (uint64_t)f.subset1 << 32 | f.subset0, _guest[0].queueSize, _guest[1].queueSize);
}

- (void)stop {
    netd_vz_card_stop(_card);
    _guest[0] = _guest[1] = nil;
    _ram = nil;
}

- (void)customVirtioDeviceWillReset:(VZCustomVirtioDevice *)device { [self stop]; }
- (void)customVirtioDeviceWillStop:(VZCustomVirtioDevice *)device { [self stop]; }
- (void)customVirtioDeviceWillResume:(VZCustomVirtioDevice *)device { netd_vz_card_resumed(_card); }
- (void)customVirtioDevice:(VZCustomVirtioDevice *)device didReceiveNotificationForQueue:(VZVirtioQueue *)queue { netd_vz_card_notified(_card); }

@end

// The framework leaves autoreleased objects behind, and netd's thread has no pool.
#define CARD ((__bridge NetdVzCard *)ctx)
#define ELEMENT ((__bridge VZVirtioQueueElement *)element)

API_AVAILABLE(macos(27.0)) static void *next(void *ctx, int queue) {
    @autoreleasepool { return (__bridge_retained void *)[CARD->_guest[queue] nextElement]; }
}

API_AVAILABLE(macos(27.0)) static void give_back(void *ctx, void *element) {
    @autoreleasepool { [(__bridge_transfer VZVirtioQueueElement *)element returnToQueue]; }
}

static void forget(void *ctx, void *element) { CFRelease(element); }

API_AVAILABLE(macos(27.0)) static size_t readable(void *ctx, void *element) { return ELEMENT.readBuffersByteCount; }
API_AVAILABLE(macos(27.0)) static size_t writable(void *ctx, void *element) { return ELEMENT.writeBuffersByteCount; }

API_AVAILABLE(macos(27.0)) static bool readElement(void *ctx, void *element, void *to, size_t len) {
    @autoreleasepool { return [ELEMENT readBytesIntoBuffer:to exactLength:len error:nil]; }
}

API_AVAILABLE(macos(27.0)) static bool writeElement(void *ctx, void *element, const void *from, size_t len) {
    @autoreleasepool { return [ELEMENT writeBuffer:(void *)from exactLength:len error:nil]; }
}

API_AVAILABLE(macos(27.0)) static size_t parts(void *ctx, void *element, struct netd_vz_part *to, size_t max) {
    @autoreleasepool {
        NSArray<NSData *> *list = [ELEMENT readBuffers];
        size_t n = 0;
        if (list.count > max) return 0;
        for (NSData *d in list) to[n++] = (struct netd_vz_part){d.bytes, d.length};
        return n;
    }
}

API_AVAILABLE(macos(27.0)) static void *map(void *ctx, uint64_t start, uint64_t len) {
    VZGuestMemoryMapping *m = [CARD->_device guestMemoryMappingAtPhysicalAddress:start length:len];
    if (m) CARD->_ram = m;
    return m.mutableBytes;
}

API_AVAILABLE(macos(27.0)) static void run(void *ctx, void (*f)(void *), void *arg) { dispatch_sync_f(CARD->_queue, arg, f); }

// The framework does not keep its delegates, so cards are never freed.
API_AVAILABLE(macos(27.0)) static NetdVzCard *newCard(const char *path, bool rings, dispatch_queue_t queue) {
    static const struct netd_vz_ops ops = {next, give_back, forget, readable, writable, readElement, writeElement, parts, map, run};
    NetdVzCard *card = [NetdVzCard new];
    card->_queue = queue;
    card->_card = netd_vz_card_new(path, rings, &ops, (void *)CFBridgingRetain(card), (__bridge void *)queue);
    return card;
}

_Bool netd_vz_device_attach(void *device, const char *path, _Bool local) {
    if (@available(macOS 27.0, *)) {
        VZCustomVirtioDevice *d = (__bridge id)device;
        if (![d isKindOfClass:[VZCustomVirtioDevice class]]) return false;
        NetdVzCard *card = newCard(path, local, d.deviceQueue);
        card->_device = d;
        d.delegate = card;
        return true;
    }
    return false;
}

static void *create(const char *path, const uint8_t mac[6], bool rings) {
    if (@available(macOS 27.0, *)) {
        // Any higher, and the guest's processors are moved to the slow cores.
        NetdVzCard *card = newCard(path, rings, dispatch_queue_create("netd_vz", dispatch_queue_attr_make_with_qos_class(DISPATCH_QUEUE_SERIAL, QOS_CLASS_DEFAULT, 0)));

        VZCustomVirtioDeviceConfiguration *c = [VZCustomVirtioDeviceConfiguration new];
        uint8_t config[NETD_VZ_CONFIG];
        netd_vz_card_config(mac, config);
        c.deviceID = 1;
        c.PCIClassID = 2; // network, Ethernet
        c.PCISubclassID = 0;
        c.virtioQueueCount = 2;
        c.optionalFeatures.subset0 |= (uint32_t)netd_vz_card_features(rings);
        c.deviceSpecificConfiguration = [[VZVirtioDeviceSpecificConfiguration alloc] initWithConfigurationData:[NSData dataWithBytes:config length:sizeof config]];
        c.provider = [[VZCustomVirtioDeviceDelegateProvider alloc] initWithDeviceQueue:card->_queue delegate:card];
        return (void *)CFBridgingRetain(c);
    }
    return NULL;
}

void *netd_vz_device_create(const char *path, const uint8_t mac[6]) { return create(path, mac, false); }
void *netd_vz_device_create_local(const char *path, const uint8_t mac[6]) { return create(path, mac, true); }

#else // built without the SDK of macOS 27

_Bool netd_vz_device_attach(void *device, const char *path, _Bool local) { return false; }
void *netd_vz_device_create(const char *path, const uint8_t mac[6]) { return NULL; }
void *netd_vz_device_create_local(const char *path, const uint8_t mac[6]) { return NULL; }

#endif
