/* SPDX-License-Identifier: AGPL-3.0-only */
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <ctype.h>
#include <errno.h>
#include <fcntl.h>
#include <libssh/callbacks.h>
#include <libssh/server.h>
#include <oos/spawn.h>
#include <oos/sys.h>
#include <poll.h>
#include <signal.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

enum { BUFFER_SIZE = 4096, LOGIN_TIMEOUT = 30, FINISH_TIMEOUT = 5 };
enum { VERIFY_OWN_PASSWORD = 10, MAX_PASSWORD = 256, MAX_PASSWORD_ATTEMPTS = 3 };
enum { TTY_SET_FG = 3, TTY_INTERRUPT = 4, TTY_SET_SIZE = 7 };

struct settings {
    char user[33];
    char home[64];
    char directory[96];
    char host_key[256];
    char authorized_key[256];
    char address[INET_ADDRSTRLEN];
    int port;
    ssh_key allowed;
    bool password_authentication;
};

struct buffer {
    unsigned char data[BUFFER_SIZE];
    size_t start;
    size_t end;
    bool after_cr;
};

struct connection {
    const struct settings *settings;
    struct ssh_channel_callbacks_struct callbacks;
    ssh_channel channel;
    pid_t child;
    int input, output, error, tty;
    int columns, rows;
    bool authenticated, pty;
    unsigned password_attempts;
};

static void close_fd(int *fd)
{
    if (*fd >= 0) close(*fd);
    *fd = -1;
}

static time_t monotonic_now(void)
{
    struct timespec time = {0};
    clock_gettime(CLOCK_MONOTONIC, &time);
    return time.tv_sec;
}

static int settings_init(struct settings *s)
{
    long length = oos_syscall5(OOS_SYS_ACCOUNT, 9, 0, 0,
                               (long)s->user, sizeof s->user - 1);
    if (length <= 0 || length >= (long)sizeof s->user) {
        fputs("Start aeterna-sshd from an ordinary logged-in session.\n", stderr);
        return -1;
    }
    s->user[length] = '\0';
    snprintf(s->home, sizeof s->home, "/home/%s", s->user);
    snprintf(s->directory, sizeof s->directory, "%s/.config/aeterna-sshd", s->home);
    snprintf(s->host_key, sizeof s->host_key, "%s/host_key", s->directory);
    snprintf(s->authorized_key, sizeof s->authorized_key, "%s/authorized_key", s->directory);
    strcpy(s->address, "127.0.0.1");
    s->port = 2222;
    return 0;
}

static int parse_address(struct settings *s, const char *value)
{
    struct in_addr address;
    if (strlen(value) >= sizeof s->address || inet_pton(AF_INET, value, &address) != 1)
        return -1;
    strcpy(s->address, value);
    return 0;
}

static int parse_port(struct settings *s, const char *value)
{
    if (*value == '\0' || value[strspn(value, "0123456789")] != '\0') return -1;
    unsigned long port = strtoul(value, NULL, 10);
    if (port == 0 || port > 65535) return -1;
    s->port = (int)port;
    return 0;
}

static int key_path(const struct settings *s, char *out, size_t size, const char *value)
{
    if (*value == '\0') return -1;
    const char *base = s->directory;
    if (strncmp(value, "~/", 2) == 0) {
        base = s->home;
        value += 2;
    }
    int written = *value == '/' ? snprintf(out, size, "%s", value)
                               : snprintf(out, size, "%s/%s", base, value);
    size_t home_length = strlen(s->home);
    if (written <= 0 || (size_t)written >= size ||
        strncmp(out, s->home, home_length) != 0 || out[home_length] != '/')
        return -1;
    for (const char *part = out + home_length + 1; ; ) {
        size_t length = strcspn(part, "/");
        if (length == 0 || (length == 1 && part[0] == '.') ||
            (length == 2 && memcmp(part, "..", 2) == 0)) return -1;
        if (part[length] == '\0') return 0;
        part += length + 1;
    }
}

static char *trim(char *value)
{
    while (isspace((unsigned char)*value)) ++value;
    size_t length = strlen(value);
    while (length > 0 && isspace((unsigned char)value[length - 1])) value[--length] = '\0';
    return value;
}

static int load_config(struct settings *s)
{
    char path[128];
    snprintf(path, sizeof path, "%s/config", s->directory);
    FILE *file = fopen(path, "r");
    if (file == NULL) {
        if (errno == ENOENT) return 0;
        perror(path);
        return -1;
    }
    char line[512];
    unsigned number = 0;
    unsigned seen = 0;
    int result = 0;
    while (fgets(line, sizeof line, file) != NULL) {
        ++number;
        if (strlen(line) == sizeof line - 1 && line[sizeof line - 2] != '\n')
            goto invalid;
        char *name = trim(line);
        char *value = strchr(name, '=');
        int valid = -1;
        unsigned setting = 0;
        if (*name == '\0' || *name == '#') continue;
        if (value != NULL) {
            *value++ = '\0';
            name = trim(name);
            value = trim(value);
            if (strcmp(name, "address") == 0) {
                setting = 1;
                valid = parse_address(s, value);
            } else if (strcmp(name, "port") == 0) {
                setting = 2;
                valid = parse_port(s, value);
            } else if (strcmp(name, "host_key") == 0) {
                setting = 4;
                valid = key_path(s, s->host_key, sizeof s->host_key, value);
            } else if (strcmp(name, "authorized_key") == 0) {
                setting = 8;
                valid = key_path(s, s->authorized_key, sizeof s->authorized_key, value);
            } else if (strcmp(name, "password_authentication") == 0) {
                setting = 16;
                if (strcmp(value, "yes") == 0 || strcmp(value, "no") == 0) {
                    s->password_authentication = strcmp(value, "yes") == 0;
                    valid = 0;
                }
            }
        }
        if (valid == 0 && (seen & setting) == 0) {
            seen |= setting;
            continue;
        }
invalid:
        fprintf(stderr, "%s:%u: invalid, unknown or duplicate setting\n", path, number);
        result = -1;
        break;
    }
    if (ferror(file)) {
        perror(path);
        result = -1;
    }
    fclose(file);
    return result;
}

static int print_fingerprint(ssh_key key)
{
    unsigned char *hash = NULL;
    size_t length = 0;
    if (ssh_get_publickey_hash(key, SSH_PUBLICKEY_HASH_SHA256, &hash, &length) != SSH_OK)
        return -1;
    char *fingerprint = ssh_get_fingerprint_hash(SSH_PUBLICKEY_HASH_SHA256, hash, length);
    ssh_clean_pubkey_hash(&hash);
    if (fingerprint == NULL) return -1;
    printf("Host key fingerprint: %s\n", fingerprint);
    ssh_string_free_char(fingerprint);
    return 0;
}

static int generate_host_key(const struct settings *s)
{
    if (mkdir(s->directory, 0700) < 0 && errno != EEXIST) {
        perror(s->directory);
        return 1;
    }
    ssh_key key = NULL;
    char *encoded = NULL;
    int result = 1;
    if (ssh_pki_generate_key(SSH_KEYTYPE_ED25519, NULL, &key) != SSH_OK ||
        ssh_pki_export_privkey_base64(key, NULL, NULL, NULL, &encoded) != SSH_OK) {
        fputs("Cannot generate an SSH host key.\n", stderr);
        goto done;
    }
    int fd = open(s->host_key, O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC, 0600);
    if (fd < 0) {
        perror(s->host_key);
        goto done;
    }
    size_t length = strlen(encoded);
    size_t offset = 0;
    while (offset < length) {
        ssize_t count = write(fd, encoded + offset, length - offset);
        if (count < 0 && errno == EINTR) continue;
        if (count <= 0) break;
        offset += (size_t)count;
    }
    int closed = close(fd);
    if (offset != length || closed < 0) {
        fputs("Cannot write the SSH host key.\n", stderr);
        unlink(s->host_key);
        goto done;
    }
    result = print_fingerprint(key) < 0;
done:
    if (encoded != NULL) {
        explicit_bzero(encoded, strlen(encoded));
        ssh_string_free_char(encoded);
    }
    ssh_key_free(key);
    return result;
}

static int set_nonblocking(int fd)
{
    int flags = fcntl(fd, F_GETFL);
    return flags < 0 ? -1 : fcntl(fd, F_SETFL, flags | O_NONBLOCK);
}

static void set_window(struct connection *c, int columns, int rows)
{
    c->columns = columns > 0 && columns <= 4096 ? columns : 80;
    c->rows = rows > 0 && rows <= 4096 ? rows : 25;
    if (c->tty >= 0)
        oos_syscall4(OOS_SYS_TTY_CTL, c->tty, TTY_SET_SIZE, c->columns, c->rows);
}

static int spawn_shell(struct connection *c, const char *command)
{
    int stdin_pipe[2] = {-1, -1}, stdout_pipe[2] = {-1, -1}, stderr_pipe[2] = {-1, -1};
    int slave = -1;
    int error = EIO;
    if (c->pty) {
        unsigned fds[3];
        if (oos_syscall1(OOS_SYS_PTY_CREATE, (long)fds) < 0) return -1;
        slave = (int)fds[0];
        stdout_pipe[0] = (int)fds[1];
        stdin_pipe[1] = (int)fds[2];
    } else if (pipe2(stdin_pipe, O_CLOEXEC) < 0 ||
               pipe2(stdout_pipe, O_CLOEXEC) < 0 ||
               pipe2(stderr_pipe, O_CLOEXEC) < 0) {
        goto done;
    }
    if (set_nonblocking(stdin_pipe[1]) < 0 || set_nonblocking(stdout_pipe[0]) < 0 ||
        (stderr_pipe[0] >= 0 && set_nonblocking(stderr_pipe[0]) < 0)) goto done;

    char env_home[80], env_pwd[80], env_user[48];
    snprintf(env_home, sizeof env_home, "HOME=%s", c->settings->home);
    snprintf(env_pwd, sizeof env_pwd, "PWD=%s", c->settings->home);
    snprintf(env_user, sizeof env_user, "USER=%s", c->settings->user);
    char *const env[] = {env_home, env_pwd, env_user,
                         "PATH=/bin:/usr/bin", "TERM=xterm", NULL};
    char *const argv[] = {"/bin/sh", command ? "-c" : NULL, (char *)command, NULL};
    int inputs[] = {stdin_pipe[0], stdout_pipe[1], stderr_pipe[1]};
    posix_spawn_file_actions_t actions;
    error = posix_spawn_file_actions_init(&actions);
    if (error != 0) goto done;
    for (int target = 0; target < 3 && error == 0; ++target)
        error = posix_spawn_file_actions_adddup2(&actions, c->pty ? slave : inputs[target], target);
    if (error == 0) error = posix_spawn_file_actions_addclosefrom_np(&actions, 3);
    if (error == 0) error = posix_spawn(&c->child, "/bin/sh", &actions, NULL, argv, env);
    posix_spawn_file_actions_destroy(&actions);
    if (error == 0) {
        c->tty = slave;
        c->input = stdin_pipe[1];
        c->output = stdout_pipe[0];
        c->error = stderr_pipe[0];
        slave = stdin_pipe[1] = stdout_pipe[0] = stderr_pipe[0] = -1;
        if (c->pty) {
            set_window(c, c->columns, c->rows);
            if (command != NULL) {
                unsigned child = (unsigned)c->child;
                oos_syscall4(OOS_SYS_TTY_CTL, c->tty, TTY_SET_FG, (long)&child, 1);
            }
        }
    }
done:
    close_fd(&slave);
    for (int i = 0; i < 2; ++i) {
        close_fd(&stdin_pipe[i]);
        close_fd(&stdout_pipe[i]);
        close_fd(&stderr_pipe[i]);
    }
    return error == 0 ? 0 : -1;
}

static int authenticate(ssh_session session, const char *user, ssh_key key,
                        char signature, void *data)
{
    (void)session;
    struct connection *c = data;
    if (user == NULL || key == NULL || c->settings->allowed == NULL ||
        strcmp(user, c->settings->user) != 0 ||
        ssh_key_cmp(key, c->settings->allowed, SSH_KEY_CMP_PUBLIC) != 0)
        return SSH_AUTH_DENIED;
    if (signature == SSH_PUBLICKEY_STATE_VALID) {
        c->authenticated = true;
        return SSH_AUTH_SUCCESS;
    }
    /* A key probe receives PK_OK. Only a valid signature authenticates. */
    return signature == SSH_PUBLICKEY_STATE_NONE ? SSH_AUTH_SUCCESS : SSH_AUTH_DENIED;
}

static int authenticate_password(ssh_session session, const char *user,
                                 const char *password, void *data)
{
    (void)session;
    struct connection *c = data;
    if (!c->settings->password_authentication || c->password_attempts >= MAX_PASSWORD_ATTEMPTS)
        return SSH_AUTH_DENIED;
    ++c->password_attempts;
    if (user == NULL || password == NULL || strcmp(user, c->settings->user) != 0)
        return SSH_AUTH_DENIED;
    size_t length = strnlen(password, MAX_PASSWORD + 1);
    if (length == 0 || length > MAX_PASSWORD ||
        oos_syscall5(OOS_SYS_ACCOUNT, VERIFY_OWN_PASSWORD, (long)password, length, 0, 0) != 0)
        return SSH_AUTH_DENIED;
    c->authenticated = true;
    return SSH_AUTH_SUCCESS;
}

static int request_pty(ssh_session session, ssh_channel channel, const char *term,
                       int columns, int rows, int width, int height, void *data)
{
    (void)session; (void)channel; (void)term; (void)width; (void)height;
    struct connection *c = data;
    if (c->child > 0 || c->pty) return -1;
    c->pty = true;
    set_window(c, columns, rows);
    return 0;
}

static int change_window(ssh_session session, ssh_channel channel, int columns,
                         int rows, int width, int height, void *data)
{
    (void)session; (void)channel; (void)width; (void)height;
    struct connection *c = data;
    if (!c->pty) return -1;
    set_window(c, columns, rows);
    return 0;
}

static int request_command(ssh_session session, ssh_channel channel, const char *command, void *data)
{
    (void)session; (void)channel;
    struct connection *c = data;
    if (!c->authenticated || c->child > 0 || command == NULL ||
        strlen(command) > BUFFER_SIZE) return 1;
    return spawn_shell(c, command) == 0 ? 0 : 1;
}

static int request_shell(ssh_session session, ssh_channel channel, void *data)
{
    (void)session; (void)channel;
    struct connection *c = data;
    if (!c->authenticated || c->child > 0) return 1;
    return spawn_shell(c, NULL) == 0 ? 0 : 1;
}

static ssh_channel open_session(ssh_session session, void *data)
{
    struct connection *c = data;
    if (!c->authenticated || c->channel != NULL) return NULL;
    ssh_channel channel = ssh_channel_new(session);
    if (channel == NULL) return NULL;
    if (ssh_set_channel_callbacks(channel, &c->callbacks) != SSH_OK) {
        ssh_channel_free(channel);
        return NULL;
    }
    c->channel = channel;
    return channel;
}

static int relay_input(struct connection *c, struct buffer *buffer)
{
    if (c->input < 0) return 0;
    if (buffer->start == buffer->end) {
        int count = ssh_channel_read_nonblocking(c->channel, buffer->data, sizeof buffer->data, 0);
        if (count == SSH_EOF || (count == 0 && ssh_channel_is_eof(c->channel))) {
            close_fd(&c->input);
            return 0;
        }
        if (count == SSH_ERROR) return -1;
        if (count <= 0) return 0;
        buffer->start = 0;
        buffer->end = (size_t)count;
    }
    unsigned char *next = buffer->data + buffer->start;
    size_t remaining = buffer->end - buffer->start;
    if (c->tty >= 0) {
        unsigned char *interrupt = memchr(next, '\003', remaining);
        if (interrupt == next) {
            if (oos_syscall4(OOS_SYS_TTY_CTL, c->tty, TTY_INTERRUPT, 0, 0) > 0) {
                ++buffer->start;
                return 0;
            }
            remaining = 1;
        } else if (interrupt != NULL) {
            remaining = (size_t)(interrupt - next);
        }
    }
    ssize_t count = write(c->input, next, remaining);
    if (count > 0) buffer->start += (size_t)count;
    if (count < 0 && errno == EPIPE) close_fd(&c->input);
    else if (count < 0 && errno != EAGAIN && errno != EINTR) return -1;
    return 0;
}

static int relay_output(ssh_channel channel, int *fd, struct buffer *buffer,
                        bool error, bool terminal)
{
    if (buffer->start == buffer->end && *fd >= 0) {
        size_t capacity = terminal ? BUFFER_SIZE / 2 : BUFFER_SIZE;
        unsigned char *source = buffer->data + (BUFFER_SIZE - capacity);
        ssize_t count = read(*fd, source, capacity);
        if (count == 0) close_fd(fd);
        if (count < 0 && errno != EAGAIN && errno != EINTR) return -1;
        if (count > 0) {
            buffer->start = 0;
            buffer->end = terminal ? 0 : (size_t)count;
            /* The private terminal transports bytes without POSIX ONLCR.
             * Read into the second half to leave space for CR before LF. */
            for (ssize_t i = 0; terminal && i < count; ++i) {
                unsigned char byte = source[i];
                if (byte == '\n' && !buffer->after_cr)
                    buffer->data[buffer->end++] = '\r';
                buffer->data[buffer->end++] = byte;
                buffer->after_cr = byte == '\r';
            }
        }
    }
    if (buffer->start == buffer->end) return 0;
    const void *next = buffer->data + buffer->start;
    size_t remaining = buffer->end - buffer->start;
    int count = error ? ssh_channel_write_stderr(channel, next, remaining)
                      : ssh_channel_write(channel, next, remaining);
    if (count > 0) buffer->start += (size_t)count;
    return count == SSH_ERROR ? -1 : 0;
}

static void serve_session(ssh_session session, const struct settings *s)
{
    struct connection c = {.settings = s, .callbacks = {
        .channel_pty_request_function = request_pty,
        .channel_pty_window_change_function = change_window,
        .channel_shell_request_function = request_shell,
        .channel_exec_request_function = request_command,
    }, .input = -1, .output = -1, .error = -1, .tty = -1};
    c.callbacks.userdata = &c;
    ssh_callbacks_init(&c.callbacks);
    struct ssh_server_callbacks_struct callbacks = {
        .userdata = &c,
        .auth_pubkey_function = authenticate,
        .auth_password_function = authenticate_password,
        .channel_open_request_session_function = open_session,
    };
    ssh_callbacks_init(&callbacks);
    ssh_set_auth_methods(session, (s->allowed ? SSH_AUTH_METHOD_PUBLICKEY : 0) |
                                  (s->password_authentication ? SSH_AUTH_METHOD_PASSWORD : 0));
    if (ssh_set_server_callbacks(session, &callbacks) != SSH_OK) goto disconnect;

    time_t deadline = monotonic_now() + LOGIN_TIMEOUT;
    ssh_set_blocking(session, 0);
    for (;;) {
        int result = ssh_handle_key_exchange(session);
        if (result == SSH_OK) break;
        if (result != SSH_AGAIN || monotonic_now() >= deadline) goto disconnect;
        struct pollfd fd = { .fd = ssh_get_fd(session), .events = POLLIN };
        if (ssh_get_poll_flags(session) & SSH_WRITE_PENDING) fd.events |= POLLOUT;
        if (poll(&fd, 1, 100) < 0 && errno != EINTR) goto disconnect;
    }

    ssh_event event = ssh_event_new();
    if (event == NULL) goto disconnect;
    if (ssh_event_add_session(event, session) != SSH_OK) {
        ssh_event_free(event);
        goto disconnect;
    }
    struct buffer input = {0}, output = {0}, error = {0};
    bool reaped = false;
    int status = 0;
    while (ssh_is_connected(session) && ssh_event_dopoll(event, 10) != SSH_ERROR) {
        if (c.child == 0) {
            if (monotonic_now() >= deadline) break;
            continue;
        }
        if (!ssh_channel_is_open(c.channel)) break;
        if (!reaped && waitpid(c.child, &status, WNOHANG) == c.child) {
            reaped = true;
            deadline = monotonic_now() + FINISH_TIMEOUT;
            close_fd(&c.input);
            close_fd(&c.tty);
        }
        if (relay_input(&c, &input) < 0 ||
            relay_output(c.channel, &c.output, &output, false, c.pty) < 0 ||
            relay_output(c.channel, &c.error, &error, true, false) < 0) break;
        if (reaped && c.output < 0 && c.error < 0 &&
            output.start == output.end && error.start == error.end) {
            int code = WIFEXITED(status) ? WEXITSTATUS(status) : 128 + WTERMSIG(status);
            ssh_channel_request_send_exit_status(c.channel, code);
            ssh_channel_send_eof(c.channel);
            ssh_channel_close(c.channel);
            ssh_blocking_flush(session, 1500);
            break;
        }
        if (reaped && monotonic_now() >= deadline) break;
    }
    close_fd(&c.input);
    close_fd(&c.output);
    close_fd(&c.error);
    close_fd(&c.tty);
    if (c.child > 0 && !reaped) {
        kill(c.child, SIGKILL);
        waitpid(c.child, NULL, 0);
    }
    ssh_event_remove_session(event, session);
    ssh_event_free(event);
    if (c.channel != NULL) ssh_channel_free(c.channel);
disconnect:
    ssh_disconnect(session);
    ssh_free(session);
}

static int listen_for_clients(struct settings *s)
{
    if (s->password_authentication &&
        oos_syscall5(OOS_SYS_ACCOUNT, VERIFY_OWN_PASSWORD, 0, 0, 0, 0) != 0) {
        fputs("Password authentication requires a supported kernel and a local account password.\n", stderr);
        return 1;
    }
    struct stat key_stat;
    bool key_optional = s->password_authentication && stat(s->authorized_key, &key_stat) < 0 && errno == ENOENT;
    if (!key_optional && ssh_pki_import_pubkey_file(s->authorized_key, &s->allowed) != SSH_OK) {
        fprintf(stderr, "Cannot read an SSH public key from %s\n", s->authorized_key);
        return 1;
    }
    ssh_key host = NULL;
    if (ssh_pki_import_privkey_file(s->host_key, NULL, NULL, NULL, &host) != SSH_OK) {
        fprintf(stderr, "Cannot read %s. Run aeterna-sshd --keygen.\n", s->host_key);
        return 1;
    }
    ssh_bind listener = ssh_bind_new();
    bool process_config = false;
    int result = 1;
    if (listener == NULL || print_fingerprint(host) < 0 ||
        ssh_bind_options_set(listener, SSH_BIND_OPTIONS_PROCESS_CONFIG, &process_config) != SSH_OK ||
        ssh_bind_options_set(listener, SSH_BIND_OPTIONS_BINDADDR, s->address) != SSH_OK ||
        ssh_bind_options_set(listener, SSH_BIND_OPTIONS_BINDPORT, &s->port) != SSH_OK ||
        ssh_bind_options_set(listener, SSH_BIND_OPTIONS_IMPORT_KEY, host) != SSH_OK) {
        fputs("Cannot configure the SSH listener.\n", stderr);
        goto done;
    }
    host = NULL; /* libssh owns the imported key after a successful call. */
    if (ssh_bind_listen(listener) != SSH_OK) {
        fprintf(stderr, "Cannot listen: %s\n", ssh_get_error(listener));
        goto done;
    }
    printf("Listening on %s:%d for %s\n", s->address, s->port, s->user);
    fflush(stdout);
    for (;;) {
        ssh_session session = ssh_new();
        if (session == NULL) break;
        if (ssh_bind_accept(listener, session) != SSH_OK) {
            fprintf(stderr, "SSH accept failed: %s\n", ssh_get_error(listener));
            ssh_free(session);
            break;
        }
        serve_session(session, s);
    }
done:
    ssh_bind_free(listener);
    ssh_key_free(host);
    return result;
}

int main(int argc, char **argv)
{
    if (argc == 2 && strcmp(argv[1], "--help") == 0) {
        puts("aeterna-sshd --keygen\naeterna-sshd [IPv4-address [port]]\n"
             "Configuration: ~/.config/aeterna-sshd/config");
        return 0;
    }
    bool keygen = argc == 2 && strcmp(argv[1], "--keygen") == 0;
    struct settings s = {0};
    if (settings_init(&s) < 0 || load_config(&s) < 0) return 1;
    if (!keygen && (argc > 3 || (argc > 1 && parse_address(&s, argv[1]) < 0) ||
                    (argc > 2 && parse_port(&s, argv[2]) < 0))) {
        fputs("Invalid address or port. See aeterna-sshd --help.\n", stderr);
        return 2;
    }
    if (ssh_init() != SSH_OK) return 1;
    int result = keygen ? generate_host_key(&s) : listen_for_clients(&s);
    ssh_key_free(s.allowed);
    ssh_finalize();
    return result;
}
