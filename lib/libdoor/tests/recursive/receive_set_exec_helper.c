/* SPDX-License-Identifier: BSD-2-Clause */
#include <sys/types.h>
#include <door.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <stdlib.h>
#include <unistd.h>
int
main(int argc, char **argv)
{
    char *end;
    long value;
    door_received_t request;
    door_receive_set_source_t source;
    if (argc != 2) return (1);
    errno = 0; value = strtol(argv[1], &end, 10);
    if (errno != 0 || *argv[1] == '\0' || *end != '\0' || value < 0 || value > INT_MAX)
        return (2);
    int fd = (int)value;
    if (fcntl(fd, F_GETFD) == -1) return (3);
    if (door_receive_set_wait(fd, NULL, 0, &request, &source, DOOR_RECEIVE_NONBLOCK) != -1 || errno != EBADF)
        return (4);
    if (source.drss_cookie != 0 || request.dr_reply_fd != -1) return (5);
    return (close(fd) == 0 ? 0 : 6);
}
