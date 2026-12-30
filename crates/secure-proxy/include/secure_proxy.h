#ifndef SECURE_PROXY_H
#define SECURE_PROXY_H
#include <stddef.h>
#ifdef __cplusplus
extern "C" {
#endif

typedef struct SecureProxy SecureProxy;

/* Returns NULL on failure and writes the reason to `error`. */
SecureProxy *secure_proxy_start(const char *config_json, char *error, size_t error_len);
/* The port being listened on, or -1 for NULL. */
int secure_proxy_port(const SecureProxy *proxy);
/* Closes every connection and frees `proxy`. Call once. */
void secure_proxy_stop(SecureProxy *proxy);

#ifdef __cplusplus
}
#endif
#endif
