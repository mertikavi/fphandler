#ifndef FPHANDLER_HAL_USB_PROBE_H
#define FPHANDLER_HAL_USB_PROBE_H

#include <stdbool.h>
#include <stdint.h>

typedef struct {
    uint16_t vid;
    uint16_t pid;
    uint16_t bcd_device;
    uint8_t bus;
    uint8_t address;
    uint8_t dev_class;
    uint8_t dev_subclass;
    uint8_t dev_protocol;
    bool is_known_fp_vendor;
    const char *vendor_hint;
    char manufacturer[128];
    char product[128];
    char serial[128];
} fp_usb_device_info_t;

/* Enumerate all USB devices and print detailed descriptor info for fingerprint candidates.
 * Returns number of known fingerprint vendor devices found, or -1 on libusb error. */
int fp_usb_probe_all(bool verbose);

/* Lookup a human-readable fingerprint vendor hint for a USB VID, or NULL if unknown. */
const char *fp_usb_vendor_hint(uint16_t vid);

#endif /* FPHANDLER_HAL_USB_PROBE_H */
