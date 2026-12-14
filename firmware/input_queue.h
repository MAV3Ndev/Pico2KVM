#pragma once

#include <stdbool.h>
#include <stdint.h>
#include <string.h>
#if defined(__arm__) || defined(__thumb__)
#define INPUT_QUEUE_BARRIER() __asm volatile("dmb" ::: "memory")
#else
#include <stdatomic.h>
#define INPUT_QUEUE_BARRIER() atomic_signal_fence(memory_order_seq_cst)
#endif

#ifndef WS_RING_CAP
#define WS_RING_CAP 16
#endif

typedef struct {
  uint8_t modifier;
  uint8_t keys[6];
} input_report_t;

typedef struct {
  input_report_t reports[WS_RING_CAP];
  volatile uint8_t head;
  volatile uint8_t tail;
} input_queue_t;

typedef struct {
  uint32_t last_input_ms;
  bool active;
} input_lease_t;

static inline bool input_lease_update(input_lease_t *lease, uint32_t now_ms,
                                     uint32_t timeout_ms) {
  if (lease->active && (int32_t)(now_ms - lease->last_input_ms) >=
                           (int32_t)timeout_ms) {
    lease->active = false;
    return true;
  }
  return false;
}

static inline void input_queue_init(input_queue_t *queue) {
  memset(queue, 0, sizeof(*queue));
}

static inline bool input_queue_push(input_queue_t *queue, uint8_t modifier,
                                    const uint8_t keys[6]) {
  uint8_t next = (uint8_t)((queue->head + 1) % WS_RING_CAP);
  if (next == queue->tail) {
    /* Lost ordering makes queued reports unsafe: discard them and prioritize
     * a neutral report, dropping the current state until the next heartbeat. */
    queue->tail = queue->head;
    modifier = 0;
    static const uint8_t zeros[6] = {0};
    keys = zeros;
    next = (uint8_t)((queue->head + 1) % WS_RING_CAP);
  }
  queue->reports[queue->head].modifier = modifier;
  memcpy(queue->reports[queue->head].keys, keys, 6);
  INPUT_QUEUE_BARRIER();
  queue->head = next;
  return true;
}

static inline void input_queue_release(input_queue_t *queue) {
  static const uint8_t zeros[6] = {0};
  queue->tail = queue->head;
  (void)input_queue_push(queue, 0, zeros);
}

static inline bool input_queue_peek(const input_queue_t *queue,
                                    uint8_t *modifier, uint8_t keys[6]) {
  if (queue->tail == queue->head) return false;
  *modifier = queue->reports[queue->tail].modifier;
  memcpy(keys, queue->reports[queue->tail].keys, 6);
  INPUT_QUEUE_BARRIER();
  return true;
}

static inline void input_queue_drop(input_queue_t *queue) {
  if (queue->tail != queue->head)
    queue->tail = (uint8_t)((queue->tail + 1) % WS_RING_CAP);
}

static inline bool input_queue_pop(input_queue_t *queue, uint8_t *modifier,
                                   uint8_t keys[6]) {
  if (!input_queue_peek(queue, modifier, keys)) return false;
  input_queue_drop(queue);
  return true;
}
