/* Benchmark khóa công khai bằng OpenSSL (C native): ECDSA P-256, Ed25519, X25519, ECDH P-256.
 * Đây là các phép toán thực dùng trong bắt tay: ký/xác minh bản tin, xác minh chứng thư, trao đổi khóa. */
#include <openssl/evp.h>
#include "bench_common.h"

static unsigned char msg[128];
static EVP_PKEY *ec_key, *ed_key, *x_a, *x_b, *p_a, *p_b;
static unsigned char sig_ec[128], sig_ed[64];
static size_t sig_ec_len, sig_ed_len;

static EVP_PKEY *gen(const char *name, const char *curve) {
  EVP_PKEY_CTX *c = EVP_PKEY_CTX_new_from_name(NULL, name, NULL);
  EVP_PKEY *k = NULL;
  EVP_PKEY_keygen_init(c);
  if (curve) {
    OSSL_PARAM p[2] = {OSSL_PARAM_construct_utf8_string("group", (char *)curve, 0), OSSL_PARAM_construct_end()};
    EVP_PKEY_CTX_set_params(c, p);
  }
  EVP_PKEY_keygen(c, &k);
  EVP_PKEY_CTX_free(c);
  return k;
}
static void sign(EVP_PKEY *k, const char *md, unsigned char *sig, size_t *len) {
  EVP_MD_CTX *m = EVP_MD_CTX_new();
  *len = 128;
  EVP_DigestSignInit_ex(m, NULL, md, NULL, NULL, k, NULL);
  EVP_DigestSign(m, sig, len, msg, sizeof msg);
  EVP_MD_CTX_free(m);
}
static int verify(EVP_PKEY *k, const char *md, const unsigned char *sig, size_t len) {
  EVP_MD_CTX *m = EVP_MD_CTX_new();
  EVP_DigestVerifyInit_ex(m, NULL, md, NULL, NULL, k, NULL);
  int r = EVP_DigestVerify(m, sig, len, msg, sizeof msg);
  EVP_MD_CTX_free(m);
  return r;
}
static void derive(EVP_PKEY *a, EVP_PKEY *b) {
  unsigned char out[64];
  size_t l = sizeof out;
  EVP_PKEY_CTX *c = EVP_PKEY_CTX_new_from_pkey(NULL, a, NULL);
  EVP_PKEY_derive_init(c);
  EVP_PKEY_derive_set_peer(c, b);
  EVP_PKEY_derive(c, out, &l);
  EVP_PKEY_CTX_free(c);
}
static void f_ecdsa_sign(void *a) { (void)a; size_t l; unsigned char s[128]; sign(ec_key, "SHA256", s, &l); }
static void f_ecdsa_verify(void *a) { (void)a; if (verify(ec_key, "SHA256", sig_ec, sig_ec_len) != 1) abort(); }
static void f_ed_sign(void *a) { (void)a; size_t l; unsigned char s[128]; sign(ed_key, NULL, s, &l); }
static void f_ed_verify(void *a) { (void)a; if (verify(ed_key, NULL, sig_ed, sig_ed_len) != 1) abort(); }
static void f_x_keygen(void *a) { (void)a; EVP_PKEY *k = gen("X25519", NULL); EVP_PKEY_free(k); }
static void f_x_derive(void *a) { (void)a; derive(x_a, x_b); }
static void f_p_derive(void *a) { (void)a; derive(p_a, p_b); }
static void f_p_keygen(void *a) { (void)a; EVP_PKEY *k = gen("EC", "P-256"); EVP_PKEY_free(k); }

static void row(const char *op, void (*fn)(void *)) {
  double med, mn;
  measure(fn, NULL, &med, &mn);
  printf("openssl,%s,%.1f,%.1f,%.1f\n", op, med, mn, 1e9 / med);
  fflush(stdout);
}

int main(void) {
  for (int i = 0; i < (int)sizeof msg; i++) msg[i] = (unsigned char)i;
  ec_key = gen("EC", "P-256"); ed_key = gen("ED25519", NULL);
  x_a = gen("X25519", NULL); x_b = gen("X25519", NULL);
  p_a = gen("EC", "P-256"); p_b = gen("EC", "P-256");
  sign(ec_key, "SHA256", sig_ec, &sig_ec_len);
  sign(ed_key, NULL, sig_ed, &sig_ed_len);
  printf("impl,op,median_ns,min_ns,ops_per_s\n");
  row("ecdsa-p256-sign", f_ecdsa_sign);
  row("ecdsa-p256-verify", f_ecdsa_verify);
  row("ed25519-sign", f_ed_sign);
  row("ed25519-verify", f_ed_verify);
  row("x25519-keygen", f_x_keygen);
  row("x25519-derive", f_x_derive);
  row("ecdh-p256-keygen", f_p_keygen);
  row("ecdh-p256-derive", f_p_derive);
  return 0;
}