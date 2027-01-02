// SPDX-License-Identifier: MIT
// Which parts of the RP2040 keep their clock while both processors sleep. The RP2350 has other bits: not built there.
#include "hardware/structs/clocks.h"
#include "hardware/structs/scb.h"
#include "cyw/host.h"

// What a wake-up and the return from it need: the clocks and their sources, the busses, the memory, the pins (the signal of
// the chip is an interrupt of a pin), the timer for time limits, the watchdog. And the USB, whose serial port would be gone
// without it. Left out, and so without a clock while asleep: the flash (XIP) and the ROM, PIO and DMA, UART, SPI, I2C, PWM,
// ADC, RTC and JTAG
enum {
    STAY0 = CLOCKS_SLEEP_EN0_CLK_SYS_CLOCKS_BITS | CLOCKS_SLEEP_EN0_CLK_SYS_BUSCTRL_BITS | CLOCKS_SLEEP_EN0_CLK_SYS_BUSFABRIC_BITS |
            CLOCKS_SLEEP_EN0_CLK_SYS_IO_BITS | CLOCKS_SLEEP_EN0_CLK_SYS_VREG_AND_CHIP_RESET_BITS | CLOCKS_SLEEP_EN0_CLK_SYS_PADS_BITS |
            CLOCKS_SLEEP_EN0_CLK_SYS_PLL_SYS_BITS | CLOCKS_SLEEP_EN0_CLK_SYS_PLL_USB_BITS | CLOCKS_SLEEP_EN0_CLK_SYS_PSM_BITS |
            CLOCKS_SLEEP_EN0_CLK_SYS_RESETS_BITS | CLOCKS_SLEEP_EN0_CLK_SYS_ROSC_BITS | CLOCKS_SLEEP_EN0_CLK_SYS_SIO_BITS |
            CLOCKS_SLEEP_EN0_CLK_SYS_SRAM0_BITS | CLOCKS_SLEEP_EN0_CLK_SYS_SRAM1_BITS | CLOCKS_SLEEP_EN0_CLK_SYS_SRAM2_BITS |
            CLOCKS_SLEEP_EN0_CLK_SYS_SRAM3_BITS,
    STAY1 = CLOCKS_SLEEP_EN1_CLK_SYS_SRAM4_BITS | CLOCKS_SLEEP_EN1_CLK_SYS_SRAM5_BITS | CLOCKS_SLEEP_EN1_CLK_SYS_SYSCFG_BITS |
            CLOCKS_SLEEP_EN1_CLK_SYS_SYSINFO_BITS | CLOCKS_SLEEP_EN1_CLK_SYS_TBMAN_BITS | CLOCKS_SLEEP_EN1_CLK_SYS_TIMER_BITS |
            CLOCKS_SLEEP_EN1_CLK_SYS_USBCTRL_BITS | CLOCKS_SLEEP_EN1_CLK_USB_USBCTRL_BITS | CLOCKS_SLEEP_EN1_CLK_SYS_WATCHDOG_BITS |
            CLOCKS_SLEEP_EN1_CLK_SYS_XOSC_BITS,
};

// The RP2040 only takes clocks away while both processors sleep deeply and no transfer of the DMA runs. So a transfer on
// the bus to the chip is never cut, and the second processor, which waits in the ROM with SLEEPDEEP set until a program
// starts it, does not stand in the way
void cyw_idle_clocks(uint32_t keep0, uint32_t keep1) {
    clocks_hw->sleep_en0 = STAY0 | keep0;
    clocks_hw->sleep_en1 = STAY1 | keep1;
    if (~(STAY0 | keep0) || ~(STAY1 | keep1) & CLOCKS_SLEEP_EN1_BITS)
        hw_set_bits(&scb_hw->scr, M0PLUS_SCR_SLEEPDEEP_BITS);
    else
        hw_clear_bits(&scb_hw->scr, M0PLUS_SCR_SLEEPDEEP_BITS);
}
