/* SPDX-License-Identifier: GPL-3.0-or-later
 * Private environment for the existing, pinned NTFS codec. All device I/O
 * and clocks belong to the active Common V2 lease. No process logging.
 */
#pragma once
#include <errno.h>
#include <time.h>
#include <stdlib.h>
/* NTFS uses its UTF-8 path. Process locale conversion is unavailable. */
#undef MB_CUR_MAX
#include <stdarg.h>
#include <stdint.h>
#include <sys/types.h>
#include "logging.h"
extern int ifs_ntfs_errno;
#undef errno
#define errno ifs_ntfs_errno
#define ntfs_log_redirect(...) ((void)sizeof(ntfs_log_redirect(__VA_ARGS__)))
struct timespec ifs_ntfs_now(void);
#define clock_gettime(clock_id, result) ((void)(*(result) = ifs_ntfs_now()))
