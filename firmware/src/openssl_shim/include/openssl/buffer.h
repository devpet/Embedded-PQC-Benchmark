#ifndef OPENSSL_BUFFER_H
#define OPENSSL_BUFFER_H
#include <stddef.h>
#include <openssl/types.h>
struct buf_mem_st {
    size_t length;
    char *data;
    size_t max;
    unsigned long flags;
};
#endif
