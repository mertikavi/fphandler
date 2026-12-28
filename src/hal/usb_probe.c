#include "hal/usb_probe.h"

#include <CoreFoundation/CoreFoundation.h>
#include <IOKit/IOCFPlugIn.h>
#include <IOKit/IOKitLib.h>
#include <IOKit/usb/IOUSBLib.h>
#include <stdio.h>
#include <string.h>

const char *fp_usb_vendor_hint(uint16_t vid) {
    switch (vid) {
        case 0x27c6: return "Shenzhen Goodix Technology (Fingerprint)";
        case 0x04f3: return "Elan Microelectronics (Fingerprint/Touch)";
        case 0x06cb: return "Synaptics (Fingerprint/Touch)";
        case 0x138a: return "Validity Sensors / Synaptics (Fingerprint)";
        case 0x1c7a: return "LighTuning / EgisTec (Fingerprint)";
        case 0x2808: return "FocalTech Systems (Fingerprint)";
        case 0x0483: return "STMicroelectronics (Biometric/MCU)";
        case 0x10a5: return "Fingerprint Cards AB (FPC)";
        case 0x298d: return "Chipone / Silead (Fingerprint)";
        case 0x147e: return "Upek / AuthenTec (Fingerprint)";
        default:     return NULL;
    }
}

static bool cf_get_u32(io_registry_entry_t entry, CFStringRef key, uint32_t *out) {
    CFTypeRef val = IORegistryEntryCreateCFProperty(entry, key, kCFAllocatorDefault, 0);
    if (!val) {
        return false;
    }
    bool ok = false;
    if (CFGetTypeID(val) == CFNumberGetTypeID()) {
        ok = CFNumberGetValue((CFNumberRef)val, kCFNumberSInt32Type, out);
    }
    CFRelease(val);
    return ok;
}

static void cf_get_str(io_registry_entry_t entry, CFStringRef key, char *buf, size_t len) {
    buf[0] = '\0';
    CFTypeRef val = IORegistryEntryCreateCFProperty(entry, key, kCFAllocatorDefault, 0);
    if (!val) {
        return;
    }
    if (CFGetTypeID(val) == CFStringGetTypeID()) {
        CFStringGetCString((CFStringRef)val, buf, (CFIndex)len, kCFStringEncodingUTF8);
    }
    CFRelease(val);
}

static void get_parent_port_name(io_registry_entry_t dev, char *buf, size_t len) {
    buf[0] = '\0';
    io_registry_entry_t parent = MACH_PORT_NULL;
    if (IORegistryEntryGetParentEntry(dev, kIOServicePlane, &parent) == KERN_SUCCESS) {
        io_name_t name = {0};
        if (IORegistryEntryGetName(parent, name) == KERN_SUCCESS) {
            snprintf(buf, len, "%s", name);
        }
        IOObjectRelease(parent);
    }
}

static void print_interfaces(io_service_t usb_dev) {
    io_iterator_t child_iter = MACH_PORT_NULL;
    if (IORegistryEntryGetChildIterator(usb_dev, kIOServicePlane, &child_iter) != KERN_SUCCESS) {
        return;
    }

    io_registry_entry_t child = MACH_PORT_NULL;
    while ((child = IOIteratorNext(child_iter)) != MACH_PORT_NULL) {
        if (IOObjectConformsTo(child, "IOUSBHostInterface")) {
            uint32_t if_num = 0, if_class = 0, if_sub = 0, if_proto = 0, num_ep = 0;
            cf_get_u32(child, CFSTR("bInterfaceNumber"), &if_num);
            cf_get_u32(child, CFSTR("bInterfaceClass"), &if_class);
            cf_get_u32(child, CFSTR("bInterfaceSubClass"), &if_sub);
            cf_get_u32(child, CFSTR("bInterfaceProtocol"), &if_proto);
            cf_get_u32(child, CFSTR("bNumEndpoints"), &num_ep);

            printf("      Interface %u: class=0x%02x subclass=0x%02x proto=0x%02x endpoints=%u\n",
                   if_num, if_class, if_sub, if_proto, num_ep);

            IOCFPlugInInterface **plug = NULL;
            SInt32 score = 0;
            if (IOCreatePlugInInterfaceForService(child, kIOUSBInterfaceUserClientTypeID,
                                                  kIOCFPlugInInterfaceID, &plug, &score) == KERN_SUCCESS && plug) {
                IOUSBInterfaceInterface **intf = NULL;
                if ((*plug)->QueryInterface(plug, CFUUIDGetUUIDBytes(kIOUSBInterfaceInterfaceID),
                                            (LPVOID *)&intf) == S_OK && intf) {
                    UInt8 ep_count = 0;
                    if ((*intf)->GetNumEndpoints(intf, &ep_count) == kIOReturnSuccess) {
                        for (UInt8 pipe = 1; pipe <= ep_count; pipe++) {
                            UInt8 dir = 0, num = 0, ttype = 0, interval = 0;
                            UInt16 max_pkt = 0;
                            if ((*intf)->GetPipeProperties(intf, pipe, &dir, &num, &ttype,
                                                           &max_pkt, &interval) == kIOReturnSuccess) {
                                const char *dir_s = (dir == kUSBIn) ? "IN " : (dir == kUSBOut ? "OUT" : "ANY");
                                const char *type_s = "CTRL";
                                if (ttype == kUSBIsoc) type_s = "ISO ";
                                else if (ttype == kUSBBulk) type_s = "BULK";
                                else if (ttype == kUSBInterrupt) type_s = "INTR";
                                uint8_t ep_addr = (uint8_t)(num | ((dir == kUSBIn) ? 0x80 : 0x00));
                                printf("        EP 0x%02x (%s %s) maxPacket=%u interval=%u\n",
                                       ep_addr, dir_s, type_s, max_pkt, interval);
                            }
                        }
                    }
                    (*intf)->Release(intf);
                }
                IODestroyPlugInInterface(plug);
            }
        }
        IOObjectRelease(child);
    }
    IOObjectRelease(child_iter);
}

int fp_usb_probe_all(bool verbose) {
    CFMutableDictionaryRef match = IOServiceMatching("IOUSBHostDevice");
    if (!match) {
        fprintf(stderr, "IOServiceMatching(IOUSBHostDevice) failed\n");
        return -1;
    }

    io_iterator_t iter = MACH_PORT_NULL;
    kern_return_t kr = IOServiceGetMatchingServices(kIOMainPortDefault, match, &iter);
    if (kr != KERN_SUCCESS) {
        fprintf(stderr, "IOServiceGetMatchingServices failed: 0x%x\n", kr);
        return -1;
    }

    printf("USB devices detected via IOKit:\n");
    int total = 0;
    int fp_candidates = 0;

    io_service_t dev = MACH_PORT_NULL;
    while ((dev = IOIteratorNext(iter)) != MACH_PORT_NULL) {
        uint32_t vid = 0, pid = 0, bcd = 0, loc = 0;
        uint32_t dcls = 0, dsub = 0, dproto = 0;
        if (!cf_get_u32(dev, CFSTR("idVendor"), &vid) || !cf_get_u32(dev, CFSTR("idProduct"), &pid)) {
            IOObjectRelease(dev);
            continue;
        }
        total++;

        cf_get_u32(dev, CFSTR("bcdDevice"), &bcd);
        cf_get_u32(dev, CFSTR("locationID"), &loc);
        cf_get_u32(dev, CFSTR("bDeviceClass"), &dcls);
        cf_get_u32(dev, CFSTR("bDeviceSubClass"), &dsub);
        cf_get_u32(dev, CFSTR("bDeviceProtocol"), &dproto);

        char mfg[128], prod[128], ser[128], port_name[128];
        cf_get_str(dev, CFSTR("USB Vendor Name"), mfg, sizeof(mfg));
        cf_get_str(dev, CFSTR("USB Product Name"), prod, sizeof(prod));
        cf_get_str(dev, CFSTR("USB Serial Number"), ser, sizeof(ser));
        get_parent_port_name(dev, port_name, sizeof(port_name));

        const char *hint = fp_usb_vendor_hint((uint16_t)vid);
        bool is_fp = (hint != NULL);
        if (is_fp) {
            fp_candidates++;
        }

        printf("  %s Port=%-6s Loc=0x%08x ID %04x:%04x (bcd=%04x class=%02x/%02x/%02x)\n",
               is_fp ? "[FP MATCH]" : "[USB]     ",
               port_name[0] ? port_name : "?",
               loc, vid, pid, bcd, dcls, dsub, dproto);
        if (mfg[0] || prod[0] || ser[0]) {
            printf("    Strings: vendor='%s' product='%s' serial='%s'\n", mfg, prod, ser);
        }
        if (hint) {
            printf("    Vendor Hint: %s\n", hint);
        }
        if (is_fp || verbose) {
            print_interfaces(dev);
        }

        IOObjectRelease(dev);
    }

    IOObjectRelease(iter);
    printf("\nTotal USB devices: %d | Fingerprint candidates: %d\n", total, fp_candidates);
    return fp_candidates;
}
