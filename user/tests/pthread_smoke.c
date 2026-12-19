/* SPDX-License-Identifier: AGPL-3.0-only */
#define _POSIX_C_SOURCE 200809L
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <time.h>

enum { WORKERS = 2, ITERATIONS = 1000, BARRIER_ROUNDS = 8, TLS_INITIAL = 17 };

static pthread_mutex_t mutex = PTHREAD_MUTEX_INITIALIZER;
static pthread_cond_t changed = PTHREAD_COND_INITIALIZER;
static pthread_barrier_t barrier;
static struct timespec deadline;
static int ready, start, counter;
static int serial_count[BARRIER_ROUNDS];
static _Thread_local volatile int tls_value = TLS_INITIAL;

static void check(const char *operation, int error)
{
    if (error) {
        fprintf(stderr, "pthread_smoke: FAIL %s (%d)\n", operation, error);
        exit(EXIT_FAILURE);
    }
}

static void *worker(void *arg)
{
    const int value = *(const int *)arg;
    check("worker TLS initial value", tls_value != TLS_INITIAL);
    tls_value = value;

    check("worker mutex lock", pthread_mutex_lock(&mutex));
    ++ready;
    check("ready broadcast", pthread_cond_broadcast(&changed));
    while (!start)
        check("worker cond wait", pthread_cond_timedwait(&changed, &mutex, &deadline));
    check("worker mutex unlock", pthread_mutex_unlock(&mutex));

    for (int i = 0; i < ITERATIONS; ++i) {
        check("counter mutex lock", pthread_mutex_lock(&mutex));
        ++counter;
        check("counter mutex unlock", pthread_mutex_unlock(&mutex));
    }

    for (int round = 0; round < BARRIER_ROUNDS; ++round) {
        int status = pthread_barrier_wait(&barrier);
        if (status == PTHREAD_BARRIER_SERIAL_THREAD) {
            check("barrier count mutex lock", pthread_mutex_lock(&mutex));
            ++serial_count[round];
            check("barrier count mutex unlock", pthread_mutex_unlock(&mutex));
        } else {
            check("pthread_barrier_wait", status);
        }
    }

    check("worker TLS after synchronization", tls_value != value);
    return arg;
}

int main(void)
{
    pthread_t threads[WORKERS];
    int values[WORKERS] = { 41, 82 };

    check("main TLS initial value", tls_value != TLS_INITIAL);
    tls_value = 99;
    check("clock_gettime", clock_gettime(CLOCK_REALTIME, &deadline));
    deadline.tv_sec += 5;
    check("pthread_barrier_init", pthread_barrier_init(&barrier, NULL, WORKERS));

    check("main mutex lock", pthread_mutex_lock(&mutex));
    for (int i = 0; i < WORKERS; ++i)
        check("pthread_create", pthread_create(&threads[i], NULL, worker, &values[i]));

    while (ready != WORKERS)
        check("main cond wait", pthread_cond_timedwait(&changed, &mutex, &deadline));
    start = 1;
    check("start broadcast", pthread_cond_broadcast(&changed));
    check("main mutex unlock", pthread_mutex_unlock(&mutex));

    for (int i = 0; i < WORKERS; ++i) {
        void *result = NULL;
        check("pthread_join", pthread_join(threads[i], &result));
        check("join result", result != &values[i]);
    }

    check("pthread_barrier_destroy", pthread_barrier_destroy(&barrier));
    for (int round = 0; round < BARRIER_ROUNDS; ++round) {
        if (serial_count[round] != 1) {
            fprintf(stderr, "pthread_smoke: FAIL barrier round %d had %d serial returns\n",
                    round + 1, serial_count[round]);
            return EXIT_FAILURE;
        }
    }

    check("final mutex lock", pthread_mutex_lock(&mutex));
    check("shared counter", counter != WORKERS * ITERATIONS);
    check("final mutex unlock", pthread_mutex_unlock(&mutex));
    check("main TLS after join", tls_value != 99);
    puts("pthread_smoke: PASS");
    return EXIT_SUCCESS;
}
