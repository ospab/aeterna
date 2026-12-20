/* SPDX-License-Identifier: AGPL-3.0-only */
#include <poll.h>
#include <stdio.h>
#include <stdlib.h>
#include <unistd.h>
#include <uv.h>

static uv_loop_t loop;
static uv_timer_t lone_timer;
static uv_timer_t send_timer;
static uv_timer_t watchdog;
static uv_poll_t reader;
static int descriptors[2];
static int received;
static unsigned int closed;
static uint64_t started;
static int timer_fired;

static void check(int ok, const char* message) {
  if (!ok) {
    fprintf(stderr, "libuv-smoke: %s\n", message);
    exit(1);
  }
}

static void on_close(uv_handle_t* handle) {
  (void) handle;
  closed++;
}

static void on_timeout(uv_timer_t* timer) {
  (void) timer;
  check(0, "readiness watchdog expired");
}

static void on_lone_timer(uv_timer_t* timer) {
  check(uv_now(timer->loop) - started >= 25, "timer-only wait returned early");
  timer_fired++;
}

static void on_send(uv_timer_t* timer) {
  check(uv_now(timer->loop) - started >= 25, "timer fired before its deadline");
  check(write(descriptors[1], "U", 1) == 1, "pipe write failed");
  uv_close((uv_handle_t*) timer, on_close);
}

static void on_read(uv_poll_t* handle, int status, int events) {
  char byte;

  check(status == 0 && (events & UV_READABLE), "unexpected readiness event");
  check(read(descriptors[0], &byte, 1) == 1 && byte == 'U', "unexpected pipe data");
  received++;
  uv_close((uv_handle_t*) handle, on_close);
  uv_close((uv_handle_t*) &watchdog, on_close);
}

int main(void) {
  struct pollfd read_fd;

  check(uv_loop_init(&loop) == 0, "loop init failed");
  check(uv_timer_init(&loop, &lone_timer) == 0, "timer-only init failed");
  started = uv_now(&loop);
  check(uv_timer_start(&lone_timer, on_lone_timer, 25, 0) == 0, "timer-only start failed");
  check(uv_run(&loop, UV_RUN_ONCE) == 0 && timer_fired == 1, "timer-only wait failed");
  uv_close((uv_handle_t*) &lone_timer, on_close);
  check(uv_run(&loop, UV_RUN_DEFAULT) == 0 && closed == 1, "timer-only close failed");

  check(pipe(descriptors) == 0, "pipe creation failed");
  read_fd = (struct pollfd) { .fd = descriptors[0], .events = POLLIN };
  check(poll(&read_fd, 1, 0) == 0, "empty pipe already ready");
  check(uv_poll_init(&loop, &reader, descriptors[0]) == 0, "poll init failed");
  check(uv_poll_start(&reader, UV_READABLE, on_read) == 0, "poll start failed");
  check(uv_timer_init(&loop, &send_timer) == 0, "send timer init failed");
  check(uv_timer_init(&loop, &watchdog) == 0, "watchdog init failed");
  started = uv_now(&loop);
  check(uv_timer_start(&send_timer, on_send, 25, 0) == 0, "send timer start failed");
  check(uv_timer_start(&watchdog, on_timeout, 3000, 0) == 0, "watchdog start failed");
  check(uv_loop_close(&loop) == UV_EBUSY, "active loop closed");
  check(uv_run(&loop, UV_RUN_NOWAIT) != 0 && received == 0, "nonblocking run lost active work");
  check(uv_run(&loop, UV_RUN_DEFAULT) == 0, "loop did not drain");
  check(received == 1 && closed == 4, "callbacks did not complete");
  check(uv_loop_close(&loop) == 0, "drained loop close failed");
  check(close(descriptors[0]) == 0 && close(descriptors[1]) == 0, "pipe close failed");
  printf("libuv-smoke %s: timer, pipe readiness, close OK\n", uv_version_string());
  return 0;
}
