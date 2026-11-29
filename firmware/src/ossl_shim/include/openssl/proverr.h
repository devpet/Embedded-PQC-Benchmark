#ifndef OPENSSL_PROVERR_H
#define OPENSSL_PROVERR_H

#define ERR_LIB_CRYPTO 15
#define ERR_LIB_PROV   57

#define ERR_R_INTERNAL_ERROR          1
#define ERR_R_PASSED_INVALID_ARGUMENT 2
#define PROV_R_INVALID_KEY            158

#define ERR_raise(lib, reason) \
    do { (void)(lib); (void)(reason); } while (0)

#define ERR_raise_data(lib, reason, ...) \
    do { (void)(lib); (void)(reason); } while (0)

#endif /* OPENSSL_PROVERR_H */
