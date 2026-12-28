/* SPDX-License-Identifier: LGPL-2.1-or-later */
#ifndef GOODIX_SPI_HPP
#define GOODIX_SPI_HPP

#include <IOKit/IOLib.h>
#include <IOKit/IOLocks.h>
#include <IOKit/IOMemoryDescriptor.h>
#include <IOKit/IOBufferMemoryDescriptor.h>
#include <IOKit/IOService.h>
#include <IOKit/IOUserClient.h>
#include <IOKit/acpi/IOACPIPlatformDevice.h>
#include <IOKit/hid/IOHIDDevice.h>
#include <IOKit/pci/IOPCIDevice.h>

#include "GoodixSPIShared.h"

class GoodixVirtualKeyboard : public IOHIDDevice {
    OSDeclareDefaultStructors(GoodixVirtualKeyboard);

public:
    bool handleStart(IOService *provider) override;
    IOReturn newReportDescriptor(IOMemoryDescriptor **descriptor) const override;
    OSString *newTransportString() const override;
    OSString *newManufacturerString() const override;
    OSString *newProductString() const override;
    OSNumber *newVendorIDNumber() const override;
    OSNumber *newProductIDNumber() const override;
    OSNumber *newPrimaryUsagePageNumber() const override;
    OSNumber *newPrimaryUsageNumber() const override;

    IOReturn sendKeyStroke(uint8_t modifiers, uint8_t usage);

private:
    IOReturn postReport(uint8_t modifiers, uint8_t usage);
};

class GoodixSPI : public IOService {
    OSDeclareDefaultStructors(GoodixSPI);

public:
    bool init(OSDictionary *dictionary = nullptr) override;
    IOService *probe(IOService *provider, SInt32 *score) override;
    bool start(IOService *provider) override;
    void stop(IOService *provider) override;
    void free() override;

    IOReturn setPowerState(unsigned long powerStateOrdinal, IOService *whatDevice) override;

    IOReturn getInfo(GoodixSPIInfo *outInfo);
    IOReturn setResetPin(bool high);
    IOReturn getIrqPin(uint8_t *outLevel);
    IOReturn waitIrqPin(uint32_t timeoutMs, uint8_t targetLevel, uint8_t *outLevel);
    IOReturn setChipSelect(bool high);
    IOReturn spiTransfer(const GoodixSPITransferReq *req, GoodixSPITransferResp *resp);
    IOReturn sendHidKey(uint8_t modifiers, uint8_t usage);

private:
    GoodixVirtualKeyboard *virtualKbd_ = nullptr;
    IOPCIDevice *pciDev_ = nullptr;
    IOMemoryMap *spiMap_ = nullptr;
    volatile uint8_t *spiBase_ = nullptr;
    uint64_t spiBar0Phys_ = 0;
    uint32_t spiBar0Len_ = 0;
    uint16_t pciVendor_ = 0;
    uint16_t pciDevice_ = 0;

    IOACPIPlatformDevice *acpiFpnt_ = nullptr;
    char acpiHid_[32] = {0};
    uint8_t crsRaw_[GOODIX_SPI_CRS_DUMP_MAX] = {0};
    uint32_t crsLen_ = 0;

    int32_t resetAcpiPin_ = -1;
    int32_t irqAcpiPin_ = -1;

    uint64_t gpioCommPhys_[3] = {0, 0, 0};
    uint32_t gpioCommLen_[3] = {0, 0, 0};
    IOMemoryDescriptor *gpioDesc_[3] = {nullptr, nullptr, nullptr};
    IOMemoryMap *gpioMap_[3] = {nullptr, nullptr, nullptr};
    volatile uint8_t *gpioBase_[3] = {nullptr, nullptr, nullptr};
    uint32_t gpioPadbar_[3] = {0, 0, 0};

    uint64_t resetPadPhys_ = 0;
    uint64_t irqPadPhys_ = 0;
    volatile uint32_t *resetPadReg_ = nullptr;
    volatile uint32_t *irqPadReg_ = nullptr;

    IOLock *ioLock_ = nullptr;

    inline uint32_t spiRead32(uint32_t off) const {
        return *(volatile uint32_t *)(spiBase_ + off);
    }
    inline void spiWrite32(uint32_t off, uint32_t val) const {
        *(volatile uint32_t *)(spiBase_ + off) = val;
    }

    void ensurePciAwake();
    void initLpssController();
    void lpssUpdatePriv(uint32_t privOff, uint32_t mask, uint32_t val);
    void lpssPokeClockGate();
    void lpssSetCsPin(bool pinHigh);

    bool discoverAcpiFpnt();
    void parseCrsDescriptors(const uint8_t *buf, uint32_t len);
    bool mapGpioCommunities();
    bool resolveCnlLpPin(int32_t acpiPin, uint64_t *outPhys, volatile uint32_t **outReg);
};

class GoodixSPIUserClient : public IOUserClient {
    OSDeclareDefaultStructors(GoodixSPIUserClient);

public:
    bool initWithTask(task_t owningTask, void *securityToken, UInt32 type,
                      OSDictionary *properties) override;
    bool start(IOService *provider) override;
    void stop(IOService *provider) override;
    IOReturn clientClose() override;
    IOReturn externalMethod(uint32_t selector, IOExternalMethodArguments *args,
                            IOExternalMethodDispatch *dispatch, OSObject *target,
                            void *reference) override;

private:
    GoodixSPI *owner_ = nullptr;
    task_t task_ = nullptr;

    static const IOExternalMethodDispatch sMethods[kGoodixSPIMethodCount];

    static IOReturn sGetInfo(GoodixSPIUserClient *target, void *ref, IOExternalMethodArguments *args);
    static IOReturn sSetReset(GoodixSPIUserClient *target, void *ref, IOExternalMethodArguments *args);
    static IOReturn sGetIrq(GoodixSPIUserClient *target, void *ref, IOExternalMethodArguments *args);
    static IOReturn sSpiTransfer(GoodixSPIUserClient *target, void *ref, IOExternalMethodArguments *args);
    static IOReturn sWaitIrq(GoodixSPIUserClient *target, void *ref, IOExternalMethodArguments *args);
    static IOReturn sSetCs(GoodixSPIUserClient *target, void *ref, IOExternalMethodArguments *args);
    static IOReturn sSendHidKey(GoodixSPIUserClient *target, void *ref, IOExternalMethodArguments *args);
};

#endif /* GOODIX_SPI_HPP */
