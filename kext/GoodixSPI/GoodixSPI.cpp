/* SPDX-License-Identifier: LGPL-2.1-or-later */
#include "GoodixSPI.hpp"

#include <IOKit/IORegistryEntry.h>
#include <IOKit/pwr_mgt/RootDomain.h>
#include <libkern/OSByteOrder.h>

/* Intel LPSS / PXA2xx SSP Register Offsets (Comet Lake-LP / Cannon Lake-LP) */
#define SSP_SSCR0                   0x00u
#define SSP_SSCR1                   0x04u
#define SSP_SSSR                    0x08u
#define SSP_SSDR                    0x10u
#define SSP_SSTO                    0x28u

#define SSCR0_DSS_8BIT              0x07u
#define SSCR0_FRF_MOTOROLA          (0x0u << 4)
#define SSCR0_SSE                   (1u << 7)
#define SSCR0_SCR(x)                (((x) & 0xFFFu) << 8)
#define SSCR0_RIM                   (1u << 22)
#define SSCR0_TUM                   (1u << 23)

#define SSCR1_SPO                   (1u << 3)
#define SSCR1_SPH                   (1u << 4)

#define SSSR_TNF                    (1u << 2)
#define SSSR_RNE                    (1u << 3)
#define SSSR_BSY                    (1u << 4)
#define SSSR_ROR                    (1u << 7)
#define SSSR_TINT                   (1u << 19)
#define SSSR_PINT                   (1u << 18)

#define LPSS_PRIV_OFFSET            0x200u
#define LPSS_PRIV_CLKS              0x00u
#define LPSS_PRIV_RESETS            0x04u
#define LPSS_PRIV_SSP_REG           0x20u
#define LPSS_PRIV_CS_CTRL           0x24u
#define LPSS_PRIV_CLOCK_GATE        0x38u
#define LPSS_PRIV_REMAP_LO          0x40u
#define LPSS_PRIV_REMAP_HI          0x44u
#define LPSS_PRIV_CAPS              0xFCu

#define LPSS_RESETS_FUNC            0x03u
#define LPSS_RESETS_IDMA            0x04u

#define LPSS_CS_SW_MODE             (1u << 0)
#define LPSS_CS_HIGH                (1u << 1)
#define LPSS_CS_SEL_MASK            (3u << 8)

#define LPSS_CLK_GATE_MASK          0x03u
#define LPSS_CLK_GATE_FORCE_OFF     0x02u
#define LPSS_CLK_GATE_FORCE_ON      0x03u

#define LPSS_BASE_CLOCK_HZ          100000000u /* 100 MHz CML-LP GSPI reference clock */

/* Intel CNL-LP / CML-LP GPIO PADCFG0 bits */
#define PADCFG0_GPIOTXSTATE         (1u << 0)
#define PADCFG0_GPIORXSTATE         (1u << 1)
#define PADCFG0_GPIOTXDIS           (1u << 8)
#define PADCFG0_GPIORXDIS           (1u << 9)
#define PADCFG0_PMODE_MASK          (0x7u << 10)

struct CnlPadGroup {
    uint8_t  comm_idx;
    uint16_t pad_base;
    uint16_t pad_count;
    int32_t  gpio_base;
};

/* Verified against VoodooGPIOCannonLakeLP.hpp & Linux pinctrl-cannonlake.c */
static const CnlPadGroup kCnlLpGroups[] = {
    /* Community 0 (BAR 0 -> 0xFD6E0000, pin_base = 0) */
    { 0,   0, 25,   0 }, /* GPP_A */
    { 0,  25, 26,  32 }, /* GPP_B */
    { 0,  51,  8,  64 }, /* GPP_G */
    /* Community 1 (BAR 1 -> 0xFD6D0000, pin_base = 68) */
    { 1,  68, 25,  96 }, /* GPP_D */
    { 1,  93, 24, 128 }, /* GPP_F */
    { 1, 117, 24, 160 }, /* GPP_H */
    { 1, 141, 32, 192 }, /* vGPIO */
    { 1, 173,  8, 224 }, /* vGPIO */
    /* Community 4 (BAR 2 -> 0xFD6A0000, pin_base = 181) */
    { 2, 181, 24, 256 }, /* GPP_C */
    { 2, 205, 24, 288 }, /* GPP_E */
};

static const uint16_t kCnlLpCommPinBase[3] = { 0, 68, 181 };

static IOPMPowerState kPowerStates[2] = {
    { 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0 },
    { 1, kIOPMPowerOn, kIOPMPowerOn, kIOPMPowerOn, 0, 0, 0, 0, 0, 0, 0, 0 }
};

OSDefineMetaClassAndStructors(GoodixSPI, IOService);

bool GoodixSPI::init(OSDictionary *dictionary) {
    if (!IOService::init(dictionary)) {
        return false;
    }
    ioLock_ = IOLockAlloc();
    return (ioLock_ != nullptr);
}

void GoodixSPI::free() {
    if (ioLock_) {
        IOLockFree(ioLock_);
        ioLock_ = nullptr;
    }
    IOService::free();
}

IOService *GoodixSPI::probe(IOService *provider, SInt32 *score) {
    IOPCIDevice *pci = OSDynamicCast(IOPCIDevice, provider);
    if (!pci) {
        return nullptr;
    }
    uint16_t vid = pci->configRead16(kIOPCIConfigVendorID);
    uint16_t did = pci->configRead16(kIOPCIConfigDeviceID);
    if (vid != 0x8086 || did != 0x02ab) {
        return nullptr;
    }
    if (score) {
        *score = 2000;
    }
    return this;
}

bool GoodixSPI::start(IOService *provider) {
    if (!IOService::start(provider)) {
        return false;
    }

    pciDev_ = OSDynamicCast(IOPCIDevice, provider);
    if (!pciDev_) {
        return false;
    }
    pciDev_->retain();

    pciVendor_ = pciDev_->configRead16(kIOPCIConfigVendorID);
    pciDevice_ = pciDev_->configRead16(kIOPCIConfigDeviceID);

    ensurePciAwake();

    IODeviceMemory *bar0 = pciDev_->getDeviceMemoryWithIndex(0);
    if (!bar0) {
        IOLog("GoodixSPI: Failed to get BAR0\n");
        stop(provider);
        return false;
    }
    spiBar0Phys_ = bar0->getPhysicalAddress();
    spiBar0Len_ = (uint32_t)bar0->getLength();

    spiMap_ = pciDev_->mapDeviceMemoryWithIndex(0);
    if (!spiMap_) {
        IOLog("GoodixSPI: Failed to map BAR0\n");
        stop(provider);
        return false;
    }
    spiBase_ = (volatile uint8_t *)spiMap_->getVirtualAddress();

    IOLog("GoodixSPI: Bound to PCI %04x:%04x BAR0=0x%llx len=%u\n",
          pciVendor_, pciDevice_, spiBar0Phys_, spiBar0Len_);

    initLpssController();

    if (discoverAcpiFpnt()) {
        IOLog("GoodixSPI: Found ACPI child '%s' reset_pin=%d irq_pin=%d crs_len=%u\n",
              acpiHid_, resetAcpiPin_, irqAcpiPin_, crsLen_);
    } else {
        IOLog("GoodixSPI: WARNING - ACPI child GXFP51A0 not found under SPI1\n");
    }

    if (mapGpioCommunities()) {
        if (resetAcpiPin_ >= 0) {
            if (resolveCnlLpPin(resetAcpiPin_, &resetPadPhys_, &resetPadReg_)) {
                IOLog("GoodixSPI: Reset pin %d -> PADCFG0 phys=0x%llx val=0x%08x\n",
                      resetAcpiPin_, resetPadPhys_, *resetPadReg_);
            }
        }
        if (irqAcpiPin_ >= 0) {
            if (resolveCnlLpPin(irqAcpiPin_, &irqPadPhys_, &irqPadReg_)) {
                IOLog("GoodixSPI: IRQ pin %d -> PADCFG0 phys=0x%llx val=0x%08x\n",
                      irqAcpiPin_, irqPadPhys_, *irqPadReg_);
            }
        }
    }

    PMinit();
    provider->joinPMtree(this);
    registerPowerDriver(this, kPowerStates, 2);

    /* Publish virtual HID keyboard child so verified root unlocks work on Lock Screen */
    virtualKbd_ = new GoodixVirtualKeyboard();
    if (virtualKbd_) {
        if (virtualKbd_->init() && virtualKbd_->attach(this)) {
            if (!virtualKbd_->start(this)) {
                virtualKbd_->detach(this);
                virtualKbd_->release();
                virtualKbd_ = nullptr;
            } else {
                IOLog("GoodixSPI: Virtual HID keyboard started\n");
            }
        } else {
            virtualKbd_->release();
            virtualKbd_ = nullptr;
        }
    }

    registerService();
    return true;
}

void GoodixSPI::stop(IOService *provider) {
    if (virtualKbd_) {
        virtualKbd_->terminate();
        virtualKbd_->detach(this);
        virtualKbd_->release();
        virtualKbd_ = nullptr;
    }
    PMstop();

    for (int i = 0; i < 3; i++) {
        if (gpioMap_[i]) {
            gpioMap_[i]->release();
            gpioMap_[i] = nullptr;
            gpioBase_[i] = nullptr;
        }
        if (gpioDesc_[i]) {
            gpioDesc_[i]->release();
            gpioDesc_[i] = nullptr;
        }
    }
    resetPadReg_ = nullptr;
    irqPadReg_ = nullptr;

    if (acpiFpnt_) {
        acpiFpnt_->release();
        acpiFpnt_ = nullptr;
    }
    if (spiMap_) {
        spiMap_->release();
        spiMap_ = nullptr;
        spiBase_ = nullptr;
    }
    if (pciDev_) {
        pciDev_->release();
        pciDev_ = nullptr;
    }
    IOService::stop(provider);
}

IOReturn GoodixSPI::setPowerState(unsigned long powerStateOrdinal, IOService *whatDevice) {
    (void)whatDevice;
    if (powerStateOrdinal == 1 && spiBase_ && pciDev_) {
        IOLockLock(ioLock_);
        ensurePciAwake();
        initLpssController();
        uint32_t caps = spiRead32(LPSS_PRIV_OFFSET + LPSS_PRIV_CAPS);
        IOLockUnlock(ioLock_);
        IOLog("GoodixSPI: Re-initialized LPSS GSPI1 after wake (CAPS=0x%08x)\n", caps);
    }
    return kIOPMAckImplied;
}

void GoodixSPI::ensurePciAwake() {
    if (!pciDev_) return;

    /* 1. Force PCI PMCSR back to D0 */
    UInt8 pmOffset = 0;
    if (pciDev_->findPCICapability(kIOPCIPowerManagementCapability, &pmOffset)) {
        uint16_t pmcsr = pciDev_->configRead16((UInt8)(pmOffset + 4));
        if ((pmcsr & 0x3u) != 0) {
            pciDev_->configWrite16((UInt8)(pmOffset + 4), (uint16_t)(pmcsr & ~0x3u));
            IOSleep(10);
        }
    }

    /* 2. Restore 64-bit BAR0 if BIOS cleared it across S3 sleep */
    if (spiBar0Phys_ != 0) {
        uint32_t barLo = pciDev_->configRead32(kIOPCIConfigBaseAddress0);
        uint32_t barHi = pciDev_->configRead32(kIOPCIConfigBaseAddress1);
        uint64_t curBar = ((uint64_t)barHi << 32) | (uint64_t)(barLo & ~0xFu);
        if (curBar != spiBar0Phys_) {
            pciDev_->configWrite32(kIOPCIConfigBaseAddress0, (uint32_t)(spiBar0Phys_ & 0xFFFFFFFFu));
            pciDev_->configWrite32(kIOPCIConfigBaseAddress1, (uint32_t)(spiBar0Phys_ >> 32));
        }
    }

    /* 3. Re-enable PCI Memory Space & Bus Master */
    pciDev_->setMemoryEnable(true);
    pciDev_->setBusMasterEnable(true);
    IODelay(100);
}

void GoodixSPI::lpssUpdatePriv(uint32_t privOff, uint32_t mask, uint32_t val) {
    uint32_t off = LPSS_PRIV_OFFSET + privOff;
    uint32_t orig = spiRead32(off);
    uint32_t next = (orig & ~mask) | (val & mask);
    if (next != orig) {
        spiWrite32(off, next);
    }
}

void GoodixSPI::lpssPokeClockGate() {
    uint32_t off = LPSS_PRIV_OFFSET + LPSS_PRIV_CLOCK_GATE;
    uint32_t orig = spiRead32(off);
    uint32_t on = (orig & ~LPSS_CLK_GATE_MASK) | LPSS_CLK_GATE_FORCE_ON;
    if (on != orig) {
        spiWrite32(off, on);
        (void)spiRead32(off);
        IODelay(2);
        spiWrite32(off, (orig & ~LPSS_CLK_GATE_MASK) | LPSS_CLK_GATE_FORCE_OFF);
        (void)spiRead32(off);
    }
}

void GoodixSPI::initLpssController() {
    /* Deassert functional + DMA + IDMA resets */
    spiWrite32(LPSS_PRIV_OFFSET + LPSS_PRIV_RESETS, LPSS_RESETS_FUNC | LPSS_RESETS_IDMA);
    (void)spiRead32(LPSS_PRIV_OFFSET + LPSS_PRIV_RESETS);
    IODelay(50);

    /* Program BAR0 remap address (required by Intel LPSS) */
    spiWrite32(LPSS_PRIV_OFFSET + LPSS_PRIV_REMAP_LO, (uint32_t)(spiBar0Phys_ & 0xFFFFFFFFu));
    spiWrite32(LPSS_PRIV_OFFSET + LPSS_PRIV_REMAP_HI, (uint32_t)(spiBar0Phys_ >> 32));

    /* Enable 100 MHz functional clock (M=1, N=1, EN=1, UPDATE=1) */
    spiWrite32(LPSS_PRIV_OFFSET + LPSS_PRIV_CLKS, 0x80010003u);
    (void)spiRead32(LPSS_PRIV_OFFSET + LPSS_PRIV_CLKS);
    IODelay(50);

    /* Disable SSP before configuring */
    spiWrite32(SSP_SSCR0, 0);
    spiWrite32(SSP_SSCR1, 0);
    spiWrite32(SSP_SSTO, 0);
    spiWrite32(SSP_SSSR, SSSR_ROR | SSSR_TINT | SSSR_PINT);

    /* Software CS mode on CS0, initially idle LOW (safe for SPI_CS_HIGH) */
    lpssUpdatePriv(LPSS_PRIV_CS_CTRL, LPSS_CS_SEL_MASK | LPSS_CS_SW_MODE | LPSS_CS_HIGH,
                   LPSS_CS_SW_MODE);
    lpssPokeClockGate();
}

void GoodixSPI::lpssSetCsPin(bool pinHigh) {
    /* Select CS0 + SW_MODE + desired output level */
    uint32_t val = LPSS_CS_SW_MODE | (pinHigh ? LPSS_CS_HIGH : 0u);
    lpssUpdatePriv(LPSS_PRIV_CS_CTRL, LPSS_CS_SEL_MASK | LPSS_CS_SW_MODE | LPSS_CS_HIGH, val);
    lpssPokeClockGate();
}

bool GoodixSPI::discoverAcpiFpnt() {
    OSObject *acpiObj = pciDev_->getProperty("acpi-device");
    IOACPIPlatformDevice *spiAcpi = OSDynamicCast(IOACPIPlatformDevice, acpiObj);
    if (!spiAcpi) {
        return false;
    }

    const IORegistryPlane *acpiPlane = IORegistryEntry::getPlane("IOACPIPlane");
    if (!acpiPlane) {
        return false;
    }

    OSIterator *iter = spiAcpi->getChildIterator(acpiPlane);
    if (!iter) {
        return false;
    }

    bool found = false;
    IORegistryEntry *child = nullptr;
    while ((child = OSDynamicCast(IORegistryEntry, iter->getNextObject())) != nullptr) {
        IOACPIPlatformDevice *dev = OSDynamicCast(IOACPIPlatformDevice, child);
        if (!dev) {
            continue;
        }
        OSData *nameData = OSDynamicCast(OSData, dev->getProperty("name"));
        if (nameData && nameData->getLength() > 0) {
            size_t copyLen = nameData->getLength();
            if (copyLen >= sizeof(acpiHid_)) {
                copyLen = sizeof(acpiHid_) - 1;
            }
            memcpy(acpiHid_, nameData->getBytesNoCopy(), copyLen);
            acpiHid_[copyLen] = '\0';
        }
        if (strncmp(acpiHid_, "GXFP", 4) == 0 || strncmp(acpiHid_, "GDIX", 4) == 0) {
            acpiFpnt_ = dev;
            acpiFpnt_->retain();
            found = true;
            break;
        }
    }
    iter->release();

    if (!found || !acpiFpnt_) {
        return false;
    }

    OSObject *crsObj = nullptr;
    if (acpiFpnt_->evaluateObject("_CRS", &crsObj) == kIOReturnSuccess && crsObj) {
        OSData *crsData = OSDynamicCast(OSData, crsObj);
        if (crsData && crsData->getLength() > 0) {
            crsLen_ = crsData->getLength();
            uint32_t copyLen = (crsLen_ > GOODIX_SPI_CRS_DUMP_MAX) ? GOODIX_SPI_CRS_DUMP_MAX : crsLen_;
            memcpy(crsRaw_, crsData->getBytesNoCopy(), copyLen);
            parseCrsDescriptors((const uint8_t *)crsData->getBytesNoCopy(), crsLen_);
        }
        crsObj->release();
    }
    return true;
}

void GoodixSPI::parseCrsDescriptors(const uint8_t *buf, uint32_t len) {
    uint32_t off = 0;
    while (off < len) {
        uint8_t tag = buf[off];
        if ((tag & 0x80u) == 0) {
            /* Small resource item */
            uint32_t itemLen = (uint32_t)(tag & 0x07u) + 1u;
            if ((tag & 0x78u) == 0x78u) {
                break; /* End Tag */
            }
            off += itemLen;
        } else {
            /* Large resource item */
            if (off + 3u > len) {
                break;
            }
            uint16_t payloadLen = (uint16_t)((uint32_t)buf[off + 1u] | ((uint32_t)buf[off + 2u] << 8));
            uint32_t totalLen = 3u + (uint32_t)payloadLen;
            if (off + totalLen > len) {
                break;
            }
            if (tag == 0x8Cu && totalLen >= 25u) {
                /* ACPI GPIO Connection Descriptor (GpioInt=0, GpioIo=1) */
                uint8_t connType = buf[off + 4u];
                uint16_t pinTblOff = (uint16_t)((uint32_t)buf[off + 14u] | ((uint32_t)buf[off + 15u] << 8));
                if (pinTblOff + 2u <= totalLen) {
                    uint16_t pin = (uint16_t)((uint32_t)buf[off + pinTblOff] |
                                              ((uint32_t)buf[off + pinTblOff + 1u] << 8));
                    if (connType == 0 && irqAcpiPin_ < 0) {
                        irqAcpiPin_ = (int32_t)pin;
                    } else if (connType == 1 && resetAcpiPin_ < 0) {
                        resetAcpiPin_ = (int32_t)pin;
                    }
                }
            }
            off += totalLen;
        }
    }
}

bool GoodixSPI::mapGpioCommunities() {
    OSDictionary *match = IOService::nameMatching("INT34BB");
    if (!match) {
        return false;
    }
    IOService *gpioSvc = IOService::copyMatchingService(match);
    match->release();
    if (!gpioSvc) {
        IOLog("GoodixSPI: INT34BB GPIO ACPI device not found\n");
        return false;
    }

    IOACPIPlatformDevice *gpioAcpi = OSDynamicCast(IOACPIPlatformDevice, gpioSvc);
    bool ok = false;
    if (gpioAcpi) {
        uint32_t count = gpioAcpi->getDeviceMemoryCount();
        if (count >= 3) {
            ok = true;
            for (uint32_t i = 0; i < 3; i++) {
                IODeviceMemory *mem = gpioAcpi->getDeviceMemoryWithIndex(i);
                if (!mem) {
                    ok = false;
                    break;
                }
                gpioCommPhys_[i] = mem->getPhysicalAddress();
                gpioCommLen_[i] = (uint32_t)mem->getLength();
                if (gpioCommLen_[i] < 0x1000u) {
                    ok = false;
                    break;
                }
                gpioDesc_[i] = IOMemoryDescriptor::withPhysicalAddress(
                    (IOPhysicalAddress)gpioCommPhys_[i], gpioCommLen_[i], kIODirectionInOut);
                if (!gpioDesc_[i]) {
                    ok = false;
                    break;
                }
                gpioMap_[i] = gpioDesc_[i]->map(kIOMapInhibitCache);
                if (!gpioMap_[i]) {
                    ok = false;
                    break;
                }
                gpioBase_[i] = (volatile uint8_t *)gpioMap_[i]->getVirtualAddress();
                gpioPadbar_[i] = *(volatile uint32_t *)(gpioBase_[i] + 0x0Cu);
                IOLog("GoodixSPI: GPIO comm[%u] phys=0x%llx len=0x%x PADBAR=0x%x\n",
                      i, gpioCommPhys_[i], gpioCommLen_[i], gpioPadbar_[i]);
            }
        }
    }
    gpioSvc->release();
    return ok;
}

bool GoodixSPI::resolveCnlLpPin(int32_t acpiPin, uint64_t *outPhys, volatile uint32_t **outReg) {
    if (acpiPin < 0) {
        return false;
    }
    for (size_t i = 0; i < sizeof(kCnlLpGroups) / sizeof(kCnlLpGroups[0]); i++) {
        const CnlPadGroup &g = kCnlLpGroups[i];
        if (acpiPin >= g.gpio_base && acpiPin < g.gpio_base + (int32_t)g.pad_count) {
            uint32_t padNum = (uint32_t)g.pad_base + (uint32_t)(acpiPin - g.gpio_base);
            uint32_t commIdx = g.comm_idx;
            if (!gpioBase_[commIdx] || gpioPadbar_[commIdx] == 0) {
                return false;
            }
            uint32_t padInComm = padNum - kCnlLpCommPinBase[commIdx];
            uint32_t regOff = gpioPadbar_[commIdx] + padInComm * 16u;
            if (regOff + 4u > gpioCommLen_[commIdx]) {
                return false;
            }
            *outPhys = gpioCommPhys_[commIdx] + regOff;
            *outReg = (volatile uint32_t *)(gpioBase_[commIdx] + regOff);
            return true;
        }
    }
    return false;
}

IOReturn GoodixSPI::getInfo(GoodixSPIInfo *outInfo) {
    if (!outInfo || !spiBase_) {
        return kIOReturnBadArgument;
    }
    IOLockLock(ioLock_);
    memset(outInfo, 0, sizeof(*outInfo));
    outInfo->abi_version = 1;
    outInfo->pci_vendor = pciVendor_;
    outInfo->pci_device = pciDevice_;
    outInfo->spi_bar0_phys = spiBar0Phys_;
    outInfo->spi_bar0_len = spiBar0Len_;
    outInfo->spi_lpss_caps = spiRead32(LPSS_PRIV_OFFSET + LPSS_PRIV_CAPS);
    outInfo->spi_clk_params = spiRead32(LPSS_PRIV_OFFSET + LPSS_PRIV_CLKS);
    outInfo->spi_cs_ctrl = spiRead32(LPSS_PRIV_OFFSET + LPSS_PRIV_CS_CTRL);

    outInfo->reset_acpi_pin = resetAcpiPin_;
    outInfo->irq_acpi_pin = irqAcpiPin_;
    outInfo->reset_padcfg0_phys = resetPadPhys_;
    outInfo->irq_padcfg0_phys = irqPadPhys_;
    if (resetPadReg_) {
        uint32_t v = *resetPadReg_;
        outInfo->reset_padcfg0_val = v;
        outInfo->reset_level = (v & PADCFG0_GPIOTXSTATE) ? 1 : 0;
    }
    if (irqPadReg_) {
        uint32_t v = *irqPadReg_;
        outInfo->irq_padcfg0_val = v;
        outInfo->irq_level = (v & PADCFG0_GPIORXSTATE) ? 1 : 0;
    }
    outInfo->has_acpi_fpnt = (acpiFpnt_ != nullptr) ? 1 : 0;
    outInfo->crs_len = crsLen_;
    uint32_t copyLen = (crsLen_ > GOODIX_SPI_CRS_DUMP_MAX) ? GOODIX_SPI_CRS_DUMP_MAX : crsLen_;
    if (copyLen > 0) {
        memcpy(outInfo->crs_raw, crsRaw_, copyLen);
    }
    memcpy(outInfo->acpi_hid, acpiHid_, sizeof(outInfo->acpi_hid));
    IOLockUnlock(ioLock_);
    return kIOReturnSuccess;
}

IOReturn GoodixSPI::setResetPin(bool high) {
    if (!resetPadReg_) {
        return kIOReturnNotReady;
    }
    IOLockLock(ioLock_);
    uint32_t v = *resetPadReg_;
    /* Ensure GPIO mode (PMODE=0) and TX output enabled (GPIOTXDIS=0) */
    v &= ~(PADCFG0_PMODE_MASK | PADCFG0_GPIOTXDIS);
    if (high) {
        v |= PADCFG0_GPIOTXSTATE;
    } else {
        v &= ~PADCFG0_GPIOTXSTATE;
    }
    *resetPadReg_ = v;
    (void)*resetPadReg_;
    IOLockUnlock(ioLock_);
    return kIOReturnSuccess;
}

IOReturn GoodixSPI::getIrqPin(uint8_t *outLevel) {
    if (!irqPadReg_ || !outLevel) {
        return kIOReturnNotReady;
    }
    uint32_t v = *irqPadReg_;
    *outLevel = (v & PADCFG0_GPIORXSTATE) ? 1 : 0;
    return kIOReturnSuccess;
}

IOReturn GoodixSPI::waitIrqPin(uint32_t timeoutMs, uint8_t targetLevel, uint8_t *outLevel) {
    if (!irqPadReg_ || !outLevel) {
        return kIOReturnNotReady;
    }
    if (timeoutMs > 30000u) {
        timeoutMs = 30000u;
    }
    uint8_t want = targetLevel ? 1 : 0;
    uint32_t elapsed = 0;
    while (true) {
        uint8_t cur = ((*irqPadReg_) & PADCFG0_GPIORXSTATE) ? 1 : 0;
        if (cur == want) {
            *outLevel = cur;
            return kIOReturnSuccess;
        }
        if (elapsed >= timeoutMs) {
            *outLevel = cur;
            return kIOReturnTimeout;
        }
        IOSleep(1);
        elapsed += 1;
    }
}

IOReturn GoodixSPI::setChipSelect(bool high) {
    if (!spiBase_) {
        return kIOReturnNotReady;
    }
    IOLockLock(ioLock_);
    lpssSetCsPin(high);
    IOLockUnlock(ioLock_);
    return kIOReturnSuccess;
}

IOReturn GoodixSPI::spiTransfer(const GoodixSPITransferReq *req, GoodixSPITransferResp *resp) {
    if (!req || !resp || !spiBase_) {
        return kIOReturnBadArgument;
    }
    if (req->length > GOODIX_SPI_MAX_XFER_LEN) {
        return kIOReturnBadArgument;
    }

    uint32_t speed = req->speed_hz ? req->speed_hz : 1000000u;
    if (speed < 100000u) speed = 100000u;
    if (speed > 20000000u) speed = 20000000u;

    uint32_t scr = (LPSS_BASE_CLOCK_HZ + speed - 1u) / speed;
    if (scr > 0) scr -= 1u;
    if (scr > 0xFFFu) scr = 0xFFFu;

    IOLockLock(ioLock_);

    /* Auto-recover if BIOS put SPI1 back into D3hot after sleep */
    if (spiRead32(LPSS_PRIV_OFFSET + LPSS_PRIV_CAPS) == 0xFFFFFFFFu) {
        ensurePciAwake();
        initLpssController();
    }

    /* Force LPSS clock on during transfer */
    lpssUpdatePriv(LPSS_PRIV_CLOCK_GATE, LPSS_CLK_GATE_MASK, LPSS_CLK_GATE_FORCE_ON);

    /* Configure SSP controller for 8-bit Motorola SPI */
    spiWrite32(SSP_SSCR0, 0);
    spiWrite32(SSP_SSSR, SSSR_ROR | SSSR_TINT | SSSR_PINT);

    uint32_t cr1 = 0;
    if (req->spi_mode & 0x02u) cr1 |= SSCR1_SPO; /* CPOL */
    if (req->spi_mode & 0x01u) cr1 |= SSCR1_SPH; /* CPHA */
    spiWrite32(SSP_SSCR1, cr1);

    uint32_t cr0 = SSCR0_DSS_8BIT | SSCR0_FRF_MOTOROLA | SSCR0_SCR(scr) | SSCR0_RIM | SSCR0_TUM;
    spiWrite32(SSP_SSCR0, cr0);
    spiWrite32(SSP_SSCR0, cr0 | SSCR0_SSE);

    /* Drain any stale RX FIFO bytes */
    for (int drain = 0; drain < 64 && (spiRead32(SSP_SSSR) & SSSR_RNE); drain++) {
        (void)spiRead32(SSP_SSDR);
    }

    /* Assert Chip Select: active-HIGH if cs_high != 0, active-LOW otherwise */
    bool activeCsPinHigh = (req->cs_high != 0);
    uint32_t csActiveVal = LPSS_CS_SW_MODE | (activeCsPinHigh ? LPSS_CS_HIGH : 0u);
    lpssUpdatePriv(LPSS_PRIV_CS_CTRL, LPSS_CS_SEL_MASK | LPSS_CS_SW_MODE | LPSS_CS_HIGH, csActiveVal);
    (void)spiRead32(LPSS_PRIV_OFFSET + LPSS_PRIV_CS_CTRL);

    uint32_t preDelay = req->cs_pre_delay_us;
    if (preDelay > 5000u) preDelay = 5000u;
    if (preDelay > 0) {
        IODelay(preDelay);
    }

    uint32_t len = req->length;
    uint32_t txIdx = 0;
    uint32_t rxIdx = 0;
    uint32_t spinGuard = 0;
    const uint32_t kMaxSpins = 2000000u;
    uint32_t status = 0;

    while (txIdx < len || rxIdx < len) {
        bool progressed = false;

        while (txIdx < len && (txIdx - rxIdx) < 32u && (spiRead32(SSP_SSSR) & SSSR_TNF)) {
            spiWrite32(SSP_SSDR, req->tx[txIdx++]);
            progressed = true;
        }
        while (rxIdx < len && (spiRead32(SSP_SSSR) & SSSR_RNE)) {
            resp->rx[rxIdx++] = (uint8_t)(spiRead32(SSP_SSDR) & 0xFFu);
            progressed = true;
        }

        if (progressed) {
            spinGuard = 0;
        } else {
            if (++spinGuard > kMaxSpins) {
                status = 1; /* FIFO timeout */
                break;
            }
            IODelay(1);
        }
    }

    /* Wait until shift register finishes */
    uint32_t bsyGuard = 0;
    while ((spiRead32(SSP_SSSR) & SSSR_BSY) && bsyGuard < 100000u) {
        IODelay(1);
        bsyGuard++;
    }
    while (rxIdx < len && (spiRead32(SSP_SSSR) & SSSR_RNE)) {
        resp->rx[rxIdx++] = (uint8_t)(spiRead32(SSP_SSDR) & 0xFFu);
    }

    resp->length = rxIdx;
    resp->status = status;
    resp->sssr = spiRead32(SSP_SSSR);
    resp->reserved = 0;

    /* Deassert Chip Select unless caller asked to keep asserted */
    if (!req->keep_cs) {
        bool idleCsPinHigh = !activeCsPinHigh;
        uint32_t csIdleVal = LPSS_CS_SW_MODE | (idleCsPinHigh ? LPSS_CS_HIGH : 0u);
        lpssUpdatePriv(LPSS_PRIV_CS_CTRL, LPSS_CS_SEL_MASK | LPSS_CS_SW_MODE | LPSS_CS_HIGH, csIdleVal);
        (void)spiRead32(LPSS_PRIV_OFFSET + LPSS_PRIV_CS_CTRL);
        IODelay(2);
    }

    /* Disable SSP and restore dynamic clock gating */
    spiWrite32(SSP_SSCR0, cr0);
    lpssUpdatePriv(LPSS_PRIV_CLOCK_GATE, LPSS_CLK_GATE_MASK, LPSS_CLK_GATE_FORCE_OFF);

    IOLockUnlock(ioLock_);
    return (status == 0) ? kIOReturnSuccess : kIOReturnTimeout;
}

IOReturn GoodixSPI::sendHidKey(uint8_t modifiers, uint8_t usage) {
    if (!virtualKbd_) {
        return kIOReturnNotReady;
    }
    return virtualKbd_->sendKeyStroke(modifiers, usage);
}

/* ==================== GoodixVirtualKeyboard ==================== */

OSDefineMetaClassAndStructors(GoodixVirtualKeyboard, IOHIDDevice);

static const uint8_t kGoodixBootKbdReportDesc[] = {
    0x05, 0x01,       /* Usage Page (Generic Desktop) */
    0x09, 0x06,       /* Usage (Keyboard) */
    0xA1, 0x01,       /* Collection (Application) */
    0x05, 0x07,       /*   Usage Page (Keyboard/Keypad) */
    0x19, 0xE0,       /*   Usage Minimum (224 - Left Control) */
    0x29, 0xE7,       /*   Usage Maximum (231 - Right GUI) */
    0x15, 0x00,       /*   Logical Minimum (0) */
    0x25, 0x01,       /*   Logical Maximum (1) */
    0x75, 0x01,       /*   Report Size (1) */
    0x95, 0x08,       /*   Report Count (8) */
    0x81, 0x02,       /*   Input (Data, Variable, Absolute) - Modifiers */
    0x95, 0x01,       /*   Report Count (1) */
    0x75, 0x08,       /*   Report Size (8) */
    0x81, 0x01,       /*   Input (Constant) - Reserved */
    0x95, 0x06,       /*   Report Count (6) */
    0x75, 0x08,       /*   Report Size (8) */
    0x15, 0x00,       /*   Logical Minimum (0) */
    0x25, 0x65,       /*   Logical Maximum (101) */
    0x05, 0x07,       /*   Usage Page (Keyboard/Keypad) */
    0x19, 0x00,       /*   Usage Minimum (0) */
    0x29, 0x65,       /*   Usage Maximum (101) */
    0x81, 0x00,       /*   Input (Data, Array) - 6 keycodes */
    0xC0              /* End Collection */
};

bool GoodixVirtualKeyboard::handleStart(IOService *provider) {
    if (!IOHIDDevice::handleStart(provider)) {
        return false;
    }
    setProperty("HIDDefaultBehavior", kOSBooleanTrue);
    return true;
}

IOReturn GoodixVirtualKeyboard::newReportDescriptor(IOMemoryDescriptor **descriptor) const {
    if (!descriptor) {
        return kIOReturnBadArgument;
    }
    IOBufferMemoryDescriptor *md = IOBufferMemoryDescriptor::withBytes(
        kGoodixBootKbdReportDesc, sizeof(kGoodixBootKbdReportDesc), kIODirectionNone);
    if (!md) {
        return kIOReturnNoMemory;
    }
    *descriptor = md;
    return kIOReturnSuccess;
}

OSString *GoodixVirtualKeyboard::newTransportString() const {
    return OSString::withCString("Virtual");
}

OSString *GoodixVirtualKeyboard::newManufacturerString() const {
    return OSString::withCString("fphandler");
}

OSString *GoodixVirtualKeyboard::newProductString() const {
    return OSString::withCString("Goodix Fingerprint HID Helper");
}

OSNumber *GoodixVirtualKeyboard::newVendorIDNumber() const {
    return OSNumber::withNumber(0x27C6u, 32);
}

OSNumber *GoodixVirtualKeyboard::newProductIDNumber() const {
    return OSNumber::withNumber(0x51A0u, 32);
}

OSNumber *GoodixVirtualKeyboard::newPrimaryUsagePageNumber() const {
    return OSNumber::withNumber(0x01u, 32);
}

OSNumber *GoodixVirtualKeyboard::newPrimaryUsageNumber() const {
    return OSNumber::withNumber(0x06u, 32);
}

IOReturn GoodixVirtualKeyboard::postReport(uint8_t modifiers, uint8_t usage) {
    uint8_t report[8] = { modifiers, 0, usage, 0, 0, 0, 0, 0 };
    IOBufferMemoryDescriptor *md = IOBufferMemoryDescriptor::withBytes(
        report, sizeof(report), kIODirectionOut);
    if (!md) {
        return kIOReturnNoMemory;
    }
    IOReturn kr = handleReport(md, kIOHIDReportTypeInput);
    md->release();
    return kr;
}

IOReturn GoodixVirtualKeyboard::sendKeyStroke(uint8_t modifiers, uint8_t usage) {
    IOReturn kr = postReport(modifiers, usage);
    if (kr != kIOReturnSuccess) {
        return kr;
    }
    IOSleep(10);
    return postReport(0, 0);
}

/* ==================== GoodixSPIUserClient ==================== */

OSDefineMetaClassAndStructors(GoodixSPIUserClient, IOUserClient);

const IOExternalMethodDispatch GoodixSPIUserClient::sMethods[kGoodixSPIMethodCount] = {
    /* 0: GetInfo */
    { (IOExternalMethodAction)&GoodixSPIUserClient::sGetInfo, 0, 0, 0, sizeof(GoodixSPIInfo) },
    /* 1: SetReset(uint64_t high) */
    { (IOExternalMethodAction)&GoodixSPIUserClient::sSetReset, 1, 0, 0, 0 },
    /* 2: GetIrq() -> uint64_t level */
    { (IOExternalMethodAction)&GoodixSPIUserClient::sGetIrq, 0, 0, 1, 0 },
    /* 3: SpiTransfer(req -> resp) */
    { (IOExternalMethodAction)&GoodixSPIUserClient::sSpiTransfer, 0, sizeof(GoodixSPITransferReq), 0, sizeof(GoodixSPITransferResp) },
    /* 4: WaitIrq(timeoutMs, targetLevel) -> level */
    { (IOExternalMethodAction)&GoodixSPIUserClient::sWaitIrq, 2, 0, 1, 0 },
    /* 5: SetCs(uint64_t high) */
    { (IOExternalMethodAction)&GoodixSPIUserClient::sSetCs, 1, 0, 0, 0 },
    /* 6: SendHidKey(modifiers, usage) */
    { (IOExternalMethodAction)&GoodixSPIUserClient::sSendHidKey, 2, 0, 0, 0 },
};

bool GoodixSPIUserClient::initWithTask(task_t owningTask, void *securityToken, UInt32 type,
                                       OSDictionary *properties) {
    if (!IOUserClient::initWithTask(owningTask, securityToken, type, properties)) {
        return false;
    }
    task_ = owningTask;
    return true;
}

bool GoodixSPIUserClient::start(IOService *provider) {
    if (!IOUserClient::start(provider)) {
        return false;
    }
    owner_ = OSDynamicCast(GoodixSPI, provider);
    if (!owner_) {
        return false;
    }
    return true;
}

void GoodixSPIUserClient::stop(IOService *provider) {
    owner_ = nullptr;
    IOUserClient::stop(provider);
}

IOReturn GoodixSPIUserClient::clientClose() {
    terminate();
    return kIOReturnSuccess;
}

IOReturn GoodixSPIUserClient::externalMethod(uint32_t selector, IOExternalMethodArguments *args,
                                             IOExternalMethodDispatch *dispatch, OSObject *target,
                                             void *reference) {
    if (selector >= kGoodixSPIMethodCount) {
        return kIOReturnUnsupported;
    }
    /* Require administrator privilege for all raw SPI/GPIO operations */
    if (selector != kGoodixSPIMethodGetInfo &&
        clientHasPrivilege(task_, kIOClientPrivilegeAdministrator) != kIOReturnSuccess) {
        return kIOReturnNotPrivileged;
    }
    dispatch = const_cast<IOExternalMethodDispatch *>(&sMethods[selector]);
    target = this;
    return IOUserClient::externalMethod(selector, args, dispatch, target, reference);
}

IOReturn GoodixSPIUserClient::sGetInfo(GoodixSPIUserClient *target, void *ref, IOExternalMethodArguments *args) {
    (void)ref;
    if (!target || !target->owner_ || !args->structureOutput) {
        return kIOReturnBadArgument;
    }
    return target->owner_->getInfo((GoodixSPIInfo *)args->structureOutput);
}

IOReturn GoodixSPIUserClient::sSetReset(GoodixSPIUserClient *target, void *ref, IOExternalMethodArguments *args) {
    (void)ref;
    if (!target || !target->owner_) {
        return kIOReturnBadArgument;
    }
    return target->owner_->setResetPin(args->scalarInput[0] != 0);
}

IOReturn GoodixSPIUserClient::sGetIrq(GoodixSPIUserClient *target, void *ref, IOExternalMethodArguments *args) {
    (void)ref;
    if (!target || !target->owner_) {
        return kIOReturnBadArgument;
    }
    uint8_t level = 0;
    IOReturn kr = target->owner_->getIrqPin(&level);
    args->scalarOutput[0] = level;
    return kr;
}

IOReturn GoodixSPIUserClient::sSpiTransfer(GoodixSPIUserClient *target, void *ref, IOExternalMethodArguments *args) {
    (void)ref;
    if (!target || !target->owner_ || !args->structureInput || !args->structureOutput) {
        return kIOReturnBadArgument;
    }
    return target->owner_->spiTransfer((const GoodixSPITransferReq *)args->structureInput,
                                       (GoodixSPITransferResp *)args->structureOutput);
}

IOReturn GoodixSPIUserClient::sWaitIrq(GoodixSPIUserClient *target, void *ref, IOExternalMethodArguments *args) {
    (void)ref;
    if (!target || !target->owner_) {
        return kIOReturnBadArgument;
    }
    uint8_t level = 0;
    IOReturn kr = target->owner_->waitIrqPin((uint32_t)args->scalarInput[0],
                                             (uint8_t)args->scalarInput[1], &level);
    args->scalarOutput[0] = level;
    return kr;
}

IOReturn GoodixSPIUserClient::sSetCs(GoodixSPIUserClient *target, void *ref, IOExternalMethodArguments *args) {
    (void)ref;
    if (!target || !target->owner_) {
        return kIOReturnBadArgument;
    }
    return target->owner_->setChipSelect(args->scalarInput[0] != 0);
}

IOReturn GoodixSPIUserClient::sSendHidKey(GoodixSPIUserClient *target, void *ref, IOExternalMethodArguments *args) {
    (void)ref;
    if (!target || !target->owner_) {
        return kIOReturnBadArgument;
    }
    return target->owner_->sendHidKey((uint8_t)(args->scalarInput[0] & 0xFFu),
                                      (uint8_t)(args->scalarInput[1] & 0xFFu));
}
