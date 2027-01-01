// SPDX-License-Identifier: MIT
// Checks what the application gives to the calls of cyw_mqtt.h, before it goes to the chip.
#pragma once
#include "mqtt_options.h"
#include "mqtt_record.h"

int mqtt_topic_check(const char *topic);    // 0, EINVAL or EMSGSIZE
int mqtt_filter_check(const char *filter);  // the same

// The setup for the chip and where its texts are. client_id is for options without one; options may be NULL.
// Returns 0, EINVAL or EMSGSIZE
int mqtt_options_check(const mqtt_options_t *options, const char *client_id, mqtt_setup_t *setup,
                       const void *texts[MQTT_TEXTS]);
