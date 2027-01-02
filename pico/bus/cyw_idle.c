// SPDX-License-Identifier: MIT
// Where the Pico sleeps while the library waits, and the count of it. The same for cyw_host and cyw_wifi.
#include "pico/time.h"
#include "cyw/host.h"
#include "private.h"

static uint64_t asleep_us;
static uint32_t wakes;
uint32_t cyw_bus_transfers;

// No wake-up can get lost between the caller's look at its flag and the sleep: the sleep is WFE, and the interrupt that sets
// the flag also sets the event of the processor (__sev()), which stays set until a WFE takes it. So if the interrupt comes
// after the look, the WFE returns at once and the caller looks again. The SDK's alarm ends the sleep in time the same way.
// An event left over from something else only costs one more round of the caller's loop.
bool cyw_idle_until(uint64_t until_us) {
    uint64_t from = time_us_64();
    bool late = best_effort_wfe_or_timeout(from_us_since_boot(until_us));
    asleep_us += time_us_64() - from;
    wakes++;
    return late;
}

cyw_activity_t cyw_activity(void) {
    return (cyw_activity_t){asleep_us, wakes, cyw_bus_transfers};
}
