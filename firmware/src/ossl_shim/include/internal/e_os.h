#ifndef OSSL_INTERNAL_E_OS_H
#define OSSL_INTERNAL_E_OS_H

#include <openssl/e_os2.h>
#include <strings.h>

#ifndef OPENSSL_strcasecmp
#define OPENSSL_strcasecmp strcasecmp
#endif
#ifndef OPENSSL_strncasecmp
#define OPENSSL_strncasecmp strncasecmp
#endif

static ossl_inline void OPENSSL_die(const char *msg, const char *file, int line)
{
    (void)msg;
    (void)file;
    (void)line;
}

#endif /* OSSL_INTERNAL_E_OS_H */
