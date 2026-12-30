#pragma once
// ---------------------------------------------------------------------------
// SslDyn.h -- OpenSSL, loaded at RUN time (Linux build).
//
// WHY: `classify` is the only verb that needs TLS. Linking libssl/libcrypto made
// every verb refuse to start on a machine without the exact OpenSSL soname the
// build host had (and dragged zlib/brotli/zstd in behind libcrypto). Loading it
// with dlopen on first use keeps the binary dependency-free: every other verb
// runs anywhere, and `classify` says plainly when no OpenSSL is installed.
//
// Only the calls JevClient.h makes are bound. Their signatures are identical in
// OpenSSL 1.1.x and 3.x; the two macros JevClient used
// (SSL_CTX_set_min_proto_version, SSL_set_tlsext_host_name) are spelled here as
// the ctrl calls they expand to.
// ---------------------------------------------------------------------------
#include <dlfcn.h>
#include <mutex>
#include <string>
#include <type_traits>

typedef struct ssl_st SSL;
typedef struct ssl_ctx_st SSL_CTX;
typedef struct ssl_method_st SSL_METHOD;
typedef struct ossl_init_settings_st OPENSSL_INIT_SETTINGS;

namespace ssldyn {

constexpr int  kTLS1_2_VERSION = 0x0303;
constexpr int  kSSL_VERIFY_PEER = 0x01;
constexpr int  kSSL_CTRL_SET_TLSEXT_HOSTNAME = 55;
constexpr int  kSSL_CTRL_SET_MIN_PROTO_VERSION = 123;
constexpr long kTLSEXT_NAMETYPE_host_name = 0;
constexpr unsigned long long kOPENSSL_INIT_LOAD_CRYPTO_STRINGS = 0x00000002ull;
constexpr unsigned long long kOPENSSL_INIT_LOAD_SSL_STRINGS = 0x00200000ull;

struct Api {
    int (*OPENSSL_init_ssl)(unsigned long long, const OPENSSL_INIT_SETTINGS*);
    const SSL_METHOD* (*TLS_client_method)(void);
    SSL_CTX* (*SSL_CTX_new)(const SSL_METHOD*);
    long (*SSL_CTX_ctrl)(SSL_CTX*, int, long, void*);
    void (*SSL_CTX_set_verify)(SSL_CTX*, int, int (*)(int, void*));
    int (*SSL_CTX_set_default_verify_paths)(SSL_CTX*);
    void (*SSL_CTX_free)(SSL_CTX*);
    SSL* (*SSL_new)(SSL_CTX*);
    int (*SSL_set_fd)(SSL*, int);
    long (*SSL_ctrl)(SSL*, int, long, void*);
    int (*SSL_set1_host)(SSL*, const char*);
    int (*SSL_connect)(SSL*);
    int (*SSL_write)(SSL*, const void*, int);
    int (*SSL_read)(SSL*, void*, int);
    int (*SSL_shutdown)(SSL*);
    void (*SSL_free)(SSL*);
    unsigned long (*ERR_get_error)(void);
    void (*ERR_error_string_n)(unsigned long, char*, size_t);
};

// Loads libssl once. False (with a reason) when no usable OpenSSL is installed.
inline const Api* Load(std::string& why) {
    static Api api{};
    static bool ok = false;
    static std::string err;
    static std::once_flag once;
    std::call_once(once, [] {
        void* h = nullptr;
        for (const char* n : { "libssl.so.3", "libssl.so.1.1", "libssl.so" })
            if ((h = dlopen(n, RTLD_NOW | RTLD_LOCAL))) break;
        if (!h) { err = "OpenSSL (libssl.so.3 or libssl.so.1.1) is not installed; `classify` needs it for HTTPS"; return; }
        bool all = true;
        auto bind = [&](auto& fn, const char* name) {
            fn = reinterpret_cast<std::remove_reference_t<decltype(fn)>>(dlsym(h, name));
            if (!fn) { all = false; if (err.empty()) err = std::string("OpenSSL is missing symbol ") + name; }
        };
#define RM_SSL_BIND(f) bind(api.f, #f)
        RM_SSL_BIND(OPENSSL_init_ssl); RM_SSL_BIND(TLS_client_method); RM_SSL_BIND(SSL_CTX_new);
        RM_SSL_BIND(SSL_CTX_ctrl); RM_SSL_BIND(SSL_CTX_set_verify); RM_SSL_BIND(SSL_CTX_set_default_verify_paths);
        RM_SSL_BIND(SSL_CTX_free); RM_SSL_BIND(SSL_new); RM_SSL_BIND(SSL_set_fd); RM_SSL_BIND(SSL_ctrl);
        RM_SSL_BIND(SSL_set1_host); RM_SSL_BIND(SSL_connect); RM_SSL_BIND(SSL_write); RM_SSL_BIND(SSL_read);
        RM_SSL_BIND(SSL_shutdown); RM_SSL_BIND(SSL_free); RM_SSL_BIND(ERR_get_error); RM_SSL_BIND(ERR_error_string_n);
#undef RM_SSL_BIND
        ok = all;
    });
    if (!ok) { why = err; return nullptr; }
    return &api;
}

} // namespace ssldyn
