#pragma once

#include <stdint.h>
#include <stdbool.h>

void ws_client_init(void);
/* Call every main-loop iteration. Manages the connection state machine,
 * reconnect backoff and keepalive pings. lwIP calls are bracketed
 * internally with cyw43_arch_lwip_begin/end. */
void ws_client_poll(void);
bool ws_client_connected(void);
/* Peek and retire queued HID reports from the main loop. The queue is read
 * under the same lwIP lock as the callback producer. Retire only after USB
 * accepts the report so a busy endpoint cannot lose state. */
void ws_client_report_lock(void);
void ws_client_report_unlock(void);
bool ws_client_peek_report(uint8_t *modifier, uint8_t keys[6]);
void ws_client_report_submitted(void);
