/* SPDX-License-Identifier: AGPL-3.0-only */
/* Ordinary password callback tests; the account syscall is replaced only here. */
#define _GNU_SOURCE
#include <assert.h>
#define oos_syscall5 real_oos_syscall5
#include <oos/sys.h>
#undef oos_syscall5

static unsigned verifications;
static long oos_syscall5(long, long, long, long, long, long);
#define main unused_daemon_entrypoint
#include "../server.c"
#undef main

static long oos_syscall5(long nr, long op, long req, long length, long out, long out_cap)
{
    static const char fixture[] = "test-password";
    assert(nr == OOS_SYS_ACCOUNT && op == VERIFY_OWN_PASSWORD && out == 0 && out_cap == 0);
    ++verifications;
    return length == (long)sizeof fixture - 1 && memcmp((const char *)req, fixture, (size_t)length) == 0 ? 0 : -2;
}

int main(void)
{
    struct settings s = {.user = "test-account"};
    struct connection c = {.settings = &s};
    assert(authenticate_password(NULL, s.user, "test-password", &c) == SSH_AUTH_DENIED);
    assert(!c.authenticated && verifications == 0);
    s.password_authentication = true;
    assert(authenticate_password(NULL, "other-account", "test-password", &c) == SSH_AUTH_DENIED);
    assert(authenticate_password(NULL, s.user, "", &c) == SSH_AUTH_DENIED);
    char oversized[MAX_PASSWORD + 2];
    memset(oversized, 'a', sizeof oversized - 1);
    oversized[sizeof oversized - 1] = '\0';
    assert(authenticate_password(NULL, s.user, oversized, &c) == SSH_AUTH_DENIED);
    assert(authenticate_password(NULL, s.user, "test-password", &c) == SSH_AUTH_DENIED);
    assert(!c.authenticated && verifications == 0);

    c = (struct connection){.settings = &s};
    assert(authenticate_password(NULL, s.user, "wrong", &c) == SSH_AUTH_DENIED);
    assert(!c.authenticated && verifications == 1);
    assert(authenticate_password(NULL, s.user, "test-password", &c) == SSH_AUTH_SUCCESS);
    assert(c.authenticated && verifications == 2);

    c = (struct connection){.settings = &s};
    oversized[MAX_PASSWORD] = '\0';
    assert(authenticate_password(NULL, s.user, oversized, &c) == SSH_AUTH_DENIED);
    assert(!c.authenticated && verifications == 3); /* At the limit: reaches the verifier. */
    puts("SSH password callback checks passed");
}
