#include "input_queue.h"
#include <assert.h>
#include <stdio.h>

static bool is_neutral(uint8_t modifier, const uint8_t keys[6]) {
  if (modifier) return false;
  for (unsigned i = 0; i < 6; ++i)
    if (keys[i]) return false;
  return true;
}

int main(void) {
  input_queue_t queue;
  input_queue_init(&queue);
  const uint8_t held[6] = {4, 0, 0, 0, 0, 0};
  uint8_t modifier = 0, keys[6] = {0};

  /* Saturation fail-safe: overflow clears queued states and queues neutral. */
  assert(input_queue_push(&queue, 0, held));
  for (unsigned i = 0; i < WS_RING_CAP - 2; ++i)
    assert(input_queue_push(&queue, 0, held));
  assert(input_queue_push(&queue, 0, held));
  assert(input_queue_pop(&queue, &modifier, keys));
  assert(is_neutral(modifier, keys));
  assert(!input_queue_pop(&queue, &modifier, keys));

  /* Explicit reset discards stale state and produces a final neutral report. */
  assert(input_queue_push(&queue, 0, held));
  input_queue_release(&queue);
  assert(input_queue_pop(&queue, &modifier, keys));
  assert(is_neutral(modifier, keys));
  assert(!input_queue_pop(&queue, &modifier, keys));

  /* Ring wraps repeatedly without changing order or losing a release. */
  for (unsigned cycle = 0; cycle < WS_RING_CAP * 4; ++cycle) {
    assert(input_queue_push(&queue, 2, held));
    assert(input_queue_pop(&queue, &modifier, keys));
    assert(modifier == 2 && keys[0] == 4);
  }
  input_queue_release(&queue);
  assert(input_queue_pop(&queue, &modifier, keys));
  assert(is_neutral(modifier, keys));

  /* A held report renews an input lease every 250ms without timing out. */
  input_lease_t lease = {.last_input_ms = 1000u, .active = true};
  for (uint32_t now = 1250u; now <= 3000u; now += 250u) {
    lease.last_input_ms = now;
    assert(!input_lease_update(&lease, now + 10u, 1500u));
  }
  assert(!input_lease_update(&lease, 4499u, 1500u));

  /* A stalled sender expires the lease and emits neutral as the final HID state. */
  assert(input_queue_push(&queue, 0, held));
  assert(input_lease_update(&lease, 4500u, 1500u));
  input_queue_release(&queue);
  assert(input_queue_pop(&queue, &modifier, keys));
  assert(is_neutral(modifier, keys));
  assert(!input_queue_pop(&queue, &modifier, keys));

  /* Lease timeout comparison remains correct across the millisecond wrap. */
  lease.last_input_ms = UINT32_MAX - 500u;
  lease.active = true;
  assert(!input_lease_update(&lease, 800u, 1500u));
  assert(input_lease_update(&lease, 1000u, 1500u));
  assert(!lease.active);

  puts("PASS: saturation, reset, wraparound, continuous lease, timeout release, and neutral HID state");
  return 0;
}
