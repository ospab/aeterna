/* SPDX-License-Identifier: AGPL-3.0-only */
/* Optional native test driver. Not installed by the port. */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <spawn.h>
#include <stdio.h>
#include <string.h>
#include <sys/wait.h>
#include <unistd.h>

static int run(const char *worker, const char *name, const char *mode,
               const char *source, int want_code, const char *want_out)
{
    int input[2], output[2];
    if (pipe2(input, O_CLOEXEC) || pipe2(output, O_CLOEXEC)) return 1;
    posix_spawn_file_actions_t actions;
    if (posix_spawn_file_actions_init(&actions) ||
        posix_spawn_file_actions_adddup2(&actions, input[0], STDIN_FILENO) ||
        posix_spawn_file_actions_adddup2(&actions, output[1], STDOUT_FILENO)) return 1;
    char *args[] = { (char *)worker, (char *)mode, NULL };
    char *env[] = { NULL };
    pid_t pid;
    int err = posix_spawn(&pid, worker, &actions, NULL, args, env);
    posix_spawn_file_actions_destroy(&actions);
    if (err) { fprintf(stderr, "%s: spawn error %d\n", name, err); return 1; }
    close(input[0]);
    close(output[1]);
    size_t written = 0, need = strlen(source);
    while (written < need) {
        ssize_t n = write(input[1], source + written, need - written);
        if (n < 0 && errno == EINTR) continue;
        if (n <= 0) break;
        written += (size_t)n;
    }
    close(input[1]);
    char buf[16385], more[512];
    size_t got = 0;
    for (;;) {
        ssize_t n = read(output[0], more, sizeof more);
        if (n < 0 && errno == EINTR) continue;
        if (n <= 0) break;
        if (got + (size_t)n < sizeof buf) memcpy(buf + got, more, (size_t)n);
        got += (size_t)n;
    }
    close(output[0]);
    int status;
    if (waitpid(pid, &status, 0) != pid || !WIFEXITED(status)) {
        fprintf(stderr, "%s: wait or child failure\n", name);
        return 1;
    }
    int code = WEXITSTATUS(status);
    if (written != need || code != want_code || got != strlen(want_out) || memcmp(buf, want_out, got)) {
        fprintf(stderr, "%s: FAIL (status %d/%d, out %zu/%zu, wrote %zu/%zu)\n",
                name, code, want_code, got, strlen(want_out), written, need);
        return 1;
    }
    printf("%s: PASS\n", name);
    return 0;
}

int main(int argc, char **argv)
{
    const char *worker = argc > 1 ? argv[1] : "/usr/bin/surf-js";
    int fail = 0;
    fail |= run(worker, "classic", NULL, "Array.from({length:4},(_,i)=>i*i).join(',')", 0, "0,1,4,9");
    fail |= run(worker, "module", "--module", "export const x=6; globalThis.__surfResult=String(x*7);", 0, "42");
    fail |= run(worker, "no module loader", "--module", "import 'os'; globalThis.__surfResult='bad';", 2, "");
    fail |= run(worker, "fixture static dependency", "--fixture-graph",
                "import {renderCount} from './counter.js'; globalThis.__surfResult=renderCount('click');",
                0, "Imported click handled: 32");
    fail |= run(worker, "fixture blocks URL", "--fixture-graph",
                "import 'https://other.invalid/counter.js';", 2, "");
    fail |= run(worker, "fixture blocks alias", "--fixture-graph", "import './sub/../counter.js';", 2, "");
    fail |= run(worker, "fixture blocks OS module", "--fixture-graph", "import 'os';", 2, "");
    fail |= run(worker, "fixture blocks traversal", "--fixture-graph", "import '../counter.js';", 2, "");
    fail |= run(worker, "fixture blocks dynamic await", "--fixture-graph",
                "const dep=await import('./counter.js'); globalThis.__surfResult=dep.renderCount('click');", 2, "");
    fail |= run(worker, "Vite exact view module", "--vite-fixture",
                "import {mount} from './view.js';"
                "globalThis.document={createElement(tag){return {tag,onclick:null,"
                "addEventListener(type,f){if(type==='click')this.onclick=f}}}};"
                "const root={replaceChildren(...args){this.children=args}};"
                "mount(root,'Checked-in view');"
                "const [h,b]=root.children;b.onclick();b.onclick();"
                "globalThis.__surfResult=h.tag+':'+h.textContent+'/'+b.tag+':'+b.textContent;",
                0, "h1:Checked-in view/button:Count: 2");
    fail |= run(worker, "Vite denies other fixture graph", "--vite-fixture", "import './counter.js';", 2, "");
    fail |= run(worker, "other fixture denies Vite graph", "--fixture-graph", "import './view.js';", 2, "");
    fail |= run(worker, "Vite denies external module", "--vite-fixture", "import 'https://other.invalid/view.js';", 2, "");
    fail |= run(worker, "no async job pump", "--module", "await 0; globalThis.__surfResult='bad';", 2, "");
    fail |= run(worker, "no host bindings", NULL,
                "[typeof std,typeof os,typeof fetch,typeof require,typeof Worker].join(',')",
                0, "undefined,undefined,undefined,undefined,undefined");
    fail |= run(worker, "syntax", NULL, "function {", 2, "");
    fail |= run(worker, "deadline", NULL, "for(;;){}", 2, "");
    fail |= run(worker, "heap budget", NULL, "'a'.repeat(16000000)", 2, "");
    fail |= run(worker, "output bound", NULL, "'x'.repeat(16385)", 3, "");
    static char oversized[65538];
    memset(oversized, ' ', sizeof oversized - 1);
    fail |= run(worker, "input bound", NULL, oversized, 3, "");
    if (!fail) puts("SURF-JS-SMOKE PASS");
    return fail;
}
