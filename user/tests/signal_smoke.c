#define _POSIX_C_SOURCE 200809L

#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <unistd.h>

static volatile sig_atomic_t deliveries;
static volatile sig_atomic_t handler_failed;
static sigset_t extra_mask;

static void handle_signal(int signo)
{
    sigset_t mask;

    if (signo != SIGUSR1 ||
        sigprocmask(SIG_BLOCK, NULL, &mask) == -1 ||
        sigismember(&mask, SIGUSR1) != 1 ||
        sigprocmask(SIG_BLOCK, &extra_mask, NULL) == -1)
        handler_failed = 1;
    ++deliveries;
}

static int fail(const char *check)
{
    fprintf(stderr, "signal_smoke: FAIL: %s\n", check);
    return EXIT_FAILURE;
}

static int mask_matches(const sigset_t *expected)
{
    sigset_t actual;

    return sigprocmask(SIG_BLOCK, NULL, &actual) == 0 &&
           sigismember(&actual, SIGUSR1) == sigismember(expected, SIGUSR1) &&
           sigismember(&actual, SIGUSR2) == sigismember(expected, SIGUSR2) &&
           sigismember(&actual, SIGTERM) == sigismember(expected, SIGTERM);
}

int main(void)
{
    struct sigaction action = {0};
    sigset_t baseline, blocked, previous, pending;

    /* A nonempty baseline also detects a return path that clears the mask. */
    if (sigemptyset(&baseline) == -1 ||
        sigaddset(&baseline, SIGTERM) == -1 ||
        sigprocmask(SIG_SETMASK, &baseline, NULL) == -1)
        return fail("set baseline mask");

    action.sa_handler = handle_signal;
    if (sigemptyset(&action.sa_mask) == -1 ||
        sigemptyset(&extra_mask) == -1 ||
        sigaddset(&extra_mask, SIGUSR2) == -1 ||
        sigaction(SIGUSR1, &action, NULL) == -1)
        return fail("install SIGUSR1 handler");

    if (kill(getpid(), 0) != 0 || deliveries != 0)
        return fail("kill(getpid(), 0)");

    /* Report the stage even when a stub terminates the process in raise(). */
    fputs("signal_smoke: testing self raise\n", stderr);
    if (raise(SIGUSR1) != 0 || deliveries != 1 || handler_failed)
        return fail("self raise must run the handler before returning");
    if (!mask_matches(&baseline))
        return fail("mask after self raise");

    if (sigemptyset(&blocked) == -1 ||
        sigaddset(&blocked, SIGUSR1) == -1 ||
        sigprocmask(SIG_BLOCK, &blocked, &previous) == -1 ||
        sigismember(&previous, SIGUSR1) != 0 ||
        sigismember(&previous, SIGUSR2) != 0 ||
        sigismember(&previous, SIGTERM) != 1)
        return fail("block SIGUSR1 and read previous mask");

    if (raise(SIGUSR1) != 0 || deliveries != 1)
        return fail("blocked SIGUSR1 must not run the handler");
    if (sigpending(&pending) == -1 || sigismember(&pending, SIGUSR1) != 1)
        return fail("blocked SIGUSR1 must be pending");

    if (sigprocmask(SIG_SETMASK, &previous, NULL) == -1 ||
        deliveries != 2 || handler_failed)
        return fail("pending SIGUSR1 must run on unblocking");
    if (!mask_matches(&baseline))
        return fail("mask after deferred delivery");
    if (sigpending(&pending) == -1 || sigismember(&pending, SIGUSR1) != 0)
        return fail("delivered SIGUSR1 must leave the pending set");

    puts("signal_smoke: PASS");
    return EXIT_SUCCESS;
}
