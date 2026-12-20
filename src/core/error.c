#include "secnet/secnet.h"

const char *secnet_version(void) { return SECNET_VERSION_STRING; }

uint32_t secnet_abi_version(void) { return SECNET_ABI_VERSION; }

const char *secnet_status_string(secnet_status_t status) {
    switch (status) {
    case SECNET_OK: return "ok";
    case SECNET_ERR_INVALID_ARGUMENT: return "invalid argument";
    case SECNET_ERR_NOMEM: return "out of memory";
    case SECNET_ERR_INVALID_STATE: return "invalid state";
    case SECNET_ERR_NOT_FOUND: return "not found";
    case SECNET_ERR_TIMEOUT: return "timeout";
    case SECNET_ERR_CANCELLED: return "cancelled";
    case SECNET_ERR_AGAIN: return "try again";
    case SECNET_ERR_IO: return "io error";
    case SECNET_ERR_LIMIT: return "limit exceeded";
    case SECNET_ERR_AUTH: return "authentication failed";
    case SECNET_ERR_UNSUPPORTED: return "unsupported";
    case SECNET_ERR_INTERNAL: return "internal error";
    case SECNET_ERR_EXISTS: return "already exists";
    case SECNET_ERR_INTEGRITY: return "integrity check failed";
    }
    return "unknown error";
}
