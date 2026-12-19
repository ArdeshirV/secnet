#ifndef SECNET_FRAME_INTERNAL_H
#define SECNET_FRAME_INTERNAL_H

#include <stdint.h>

/* Hard ceiling independent of configurable max_message_size. */
#define SECNET_FRAME_MAX_PAYLOAD_HARD (64u * 1024u * 1024u)

#endif
