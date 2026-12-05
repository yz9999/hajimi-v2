#define _GNU_SOURCE
#include <assert.h>
#include <linux/if_tun.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <unistd.h>

int main(void) {
    /* 1. Verify Linux TUNSETIFF constant in daemon/crates/hajimi-daemon/src/platform/linux.rs */
    assert((unsigned long)TUNSETIFF == 0x400454caUL);
    assert(IFF_TUN == 0x0001);
    assert(IFF_NO_PI == 0x1000);

    /* 2. Verify Unix Domain Socket SO_PEERCRED + SCM_RIGHTS FD passing */
    int sv[2];
    assert(socketpair(AF_UNIX, SOCK_STREAM, 0, sv) == 0);

    struct ucred cred;
    socklen_t cred_len = sizeof(cred);
    assert(getsockopt(sv[0], SOL_SOCKET, SO_PEERCRED, &cred, &cred_len) == 0);
    assert((pid_t)cred.pid == getpid());

    int pipe_fds[2];
    assert(pipe(pipe_fds) == 0);
    const char* token = "HAJIMI_TUN_FD_OK";
    assert(write(pipe_fds[1], token, strlen(token)) == (ssize_t)strlen(token));

    char payload[4] = {'O', 'K', '!', '\0'};
    struct iovec iov = { .iov_base = payload, .iov_len = sizeof(payload) };
    union {
        char buf[CMSG_SPACE(sizeof(int))];
        struct cmsghdr align;
    } u;
    memset(&u, 0, sizeof(u));

    struct msghdr msg;
    memset(&msg, 0, sizeof(msg));
    msg.msg_iov = &iov;
    msg.msg_iovlen = 1;
    msg.msg_control = u.buf;
    msg.msg_controllen = sizeof(u.buf);

    struct cmsghdr* cmsg = CMSG_FIRSTHDR(&msg);
    cmsg->cmsg_level = SOL_SOCKET;
    cmsg->cmsg_type = SCM_RIGHTS;
    cmsg->cmsg_len = CMSG_LEN(sizeof(int));
    memcpy(CMSG_DATA(cmsg), &pipe_fds[0], sizeof(int));

    assert(sendmsg(sv[0], &msg, 0) == (ssize_t)sizeof(payload));
    close(pipe_fds[0]);

    char recv_payload[4] = {0};
    struct iovec riov = { .iov_base = recv_payload, .iov_len = sizeof(recv_payload) };
    memset(&u, 0, sizeof(u));
    memset(&msg, 0, sizeof(msg));
    msg.msg_iov = &riov;
    msg.msg_iovlen = 1;
    msg.msg_control = u.buf;
    msg.msg_controllen = sizeof(u.buf);

    assert(recvmsg(sv[1], &msg, 0) == (ssize_t)sizeof(recv_payload));
    struct cmsghdr* rcmsg = CMSG_FIRSTHDR(&msg);
    assert(rcmsg != NULL && rcmsg->cmsg_type == SCM_RIGHTS);
    int received_fd = -1;
    memcpy(&received_fd, CMSG_DATA(rcmsg), sizeof(int));
    assert(received_fd >= 0);

    char verify_buf[32] = {0};
    assert(read(received_fd, verify_buf, strlen(token)) == (ssize_t)strlen(token));
    assert(strcmp(verify_buf, token) == 0);

    close(received_fd);
    close(pipe_fds[1]);
    close(sv[0]);
    close(sv[1]);

    printf("[PASS] Linux TUNSETIFF (0x400454ca), SO_PEERCRED, and SCM_RIGHTS FD passing verified.\n");
    return 0;
}
