// SPDX-License-Identifier: MIT
#include "cyw_power.h"
#include "vendor_tables.h"

#define PH ((uint32_t)cyw_phy)

// Places in the structures of the ROM functions, `phy` and the one it points to
enum { PHY_SHARED = 0x38, PHY_LCN = 0x40, PHY_DSSS_MORE = 0x74, PHY_HOLDS_POWER = 0xf0, PHY_ZERO = 0x37e, PHY_BEND = 0x380, PHY_SLOPE = 0x382 };
enum { LCN_FIRST_DSSS_STEP = 0x406, LCN_FIRST_STEP = 0x408, LCN_AVERAGE = 0x434, LCN_DETECT_AT = 0x4bd, LCN_IQ_WAY = 0x4be, LCN_IQ_LEVEL = 0x4bf };
// As the vendor firmware has them. Without DETECT_AT the detector looks before the transmitter is on and always reads the same;
// without IQ_LEVEL the calibration of I/Q and carrier finds nothing, and without IQ_WAY something else each time
enum { AVERAGE = 1, DETECT_AT = 200, IQ_WAY = 7, IQ_LEVEL = 0x92 };
enum { WARMER = 20 };  // degrees, the limit of the vendor firmware
enum { MAC_HANDLE = 0x10, FIRST_STEP = 66, RATES = sizeof cyw_tx_most, RATES_AT = 0x340 };

static int warm, most_now;  // degrees at the last calibration

#define AT(type, base, offset) (*(type *)((uint8_t *)(base) + (offset)))

static void no_mac(void) {  // the ROM reaches the MAC through two structures of the vendor firmware: only its address is used
    static uint32_t mac[35];
    static uint32_t *handle = mac;
    mac[34] = MAC_BASE;
    AT(uint32_t, AT(uint32_t, cyw_phy, PHY_SHARED), MAC_HANDLE) = (uint32_t)&handle;
}

void cyw_power_most(int quarter_dbm) {
    most_now = quarter_dbm;
    uint32_t less[RATES], most = 0;
    for (uint32_t i = 0; i < RATES; i++)
        if (cyw_tx_most[i] > most)
            most = cyw_tx_most[i];
    if (quarter_dbm < (int)most)
        most = quarter_dbm < 0 ? 0 : quarter_dbm;
    for (uint32_t i = 0; i < RATES; i++)
        less[i] = cyw_tx_most[i] < most ? most - cyw_tx_most[i] : 0;
    uint32_t table[5] = {(uint32_t)less, RATES, PHY_TAB_POWER, RATES_AT, 32};
    CYW_ROM(ROM_TABLE_WRITE, PH, table);
    phy_m(PHY_TX_TARGET, PHY_TX_TARGET_POWER_M, most);
}

void cyw_power_start(int quarter_dbm) {
    most_now = quarter_dbm, warm = cyw_radio_temperature();
    uint8_t *lcn = (uint8_t *)AT(uint32_t, cyw_phy, PHY_LCN);
    no_mac();
    AT(int8_t, cyw_phy, PHY_DSSS_MORE) = CYW_DSSS_MORE;
    AT(uint8_t, cyw_phy, PHY_HOLDS_POWER) = 1;
    AT(int16_t, cyw_phy, PHY_SLOPE) = CYW_DETECTOR_SLOPE;
    AT(int16_t, cyw_phy, PHY_ZERO) = CYW_DETECTOR_ZERO;
    AT(int16_t, cyw_phy, PHY_BEND) = CYW_DETECTOR_BEND;
    AT(uint8_t, lcn, LCN_FIRST_STEP) = AT(uint16_t, lcn, LCN_FIRST_DSSS_STEP) = FIRST_STEP;
    AT(uint16_t, lcn, LCN_AVERAGE) = AVERAGE;
    AT(uint8_t, lcn, LCN_DETECT_AT) = DETECT_AT;
    AT(uint8_t, lcn, LCN_IQ_WAY) = IQ_WAY;
    AT(uint8_t, lcn, LCN_IQ_LEVEL) = IQ_LEVEL;
    CYW_ROM(ROM_TX_GAIN_TABLE, PH, (uint32_t)cyw_tx_gains);
    CYW_ROM(ROM_TX_IQ_CAL, PH);
    CYW_ROM(ROM_TX_POWER_START, PH);
    CYW_ROM(ROM_TX_POWER_CURVE, PH, 0);  // the detector's table also holds what the test tones left
    cyw_power_most(quarter_dbm);
    cyw_radio_receive(true);
}

bool cyw_power_keep(void) {
    int moved = cyw_radio_temperature() - warm;
    if (moved > -WARMER && moved < WARMER)
        return false;
    cyw_radio_dc_calibration();
    cyw_power_start(most_now);
    return true;
}

int cyw_power_read(void) {
    return phy_r(PHY_TX_DETECTED) & PHY_TX_DETECTED_POWER_M;
}
