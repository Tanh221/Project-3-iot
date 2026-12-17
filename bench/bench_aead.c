/* Benchmark AEAD bằng C native: ASCON-AEAD128 (bản tham chiếu ascon-c), AES-128-GCM và
 * ChaCha20-Poly1305 (OpenSSL EVP). Mỗi gói đều khởi tạo khóa/nonce lại (API không giữ trạng thái,
 * giống kênh trong Python), AAD 11 byte như header gói của dự án.
 * Dùng:  ./bench_ascon_ref | ./bench_ascon_opt64     (in CSV ra stdout)
 */
#include <openssl/evp.h>
#include "bench_common.h"
#include "crypto_aead.h" /* từ ascon-c */

#ifndef ASCON_IMPL
#define ASCON_IMPL "ascon-c"
#endif
#define MAXLEN 4096
#define ADLEN 11

static unsigned char key[32], nonce[16], ad[ADLEN], pt[MAXLEN], ct[MAXLEN + 16], out[MAXLEN + 16];
static size_t cur_len;
static EVP_CIPHER *aes, *chacha;
static EVP_CIPHER_CTX *ctx;

/* ---- ASCON ---- */
static void ascon_enc(void *a) {
  (void)a;
  unsigned long long clen;
  crypto_aead_encrypt(ct, &clen, pt, cur_len, ad, ADLEN, NULL, nonce, key);
}
static void ascon_dec(void *a) {
  (void)a;
  unsigned long long mlen;
  crypto_aead_decrypt(out, &mlen, NULL, ct, cur_len + 16, ad, ADLEN, nonce, key);
}

/* ---- OpenSSL ---- */
static void ossl_enc(EVP_CIPHER *c) {
  int l;
  EVP_EncryptInit_ex(ctx, c, NULL, key, nonce);
  EVP_EncryptUpdate(ctx, NULL, &l, ad, ADLEN);
  EVP_EncryptUpdate(ctx, ct, &l, pt, (int)cur_len);
  EVP_EncryptFinal_ex(ctx, ct + cur_len, &l);
  EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_AEAD_GET_TAG, 16, ct + cur_len);
}
static void ossl_dec(EVP_CIPHER *c) {
  int l;
  EVP_DecryptInit_ex(ctx, c, NULL, key, nonce);
  EVP_DecryptUpdate(ctx, NULL, &l, ad, ADLEN);
  EVP_DecryptUpdate(ctx, out, &l, ct, (int)cur_len);
  EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_AEAD_SET_TAG, 16, ct + cur_len);
  EVP_DecryptFinal_ex(ctx, out + cur_len, &l);
}
static void aes_enc(void *a) { (void)a; ossl_enc(aes); }
static void aes_dec(void *a) { (void)a; ossl_dec(aes); }
static void cha_enc(void *a) { (void)a; ossl_enc(chacha); }
static void cha_dec(void *a) { (void)a; ossl_dec(chacha); }

static void row(const char *impl, const char *alg, const char *op, size_t n, void (*fn)(void *)) {
  double med, mn;
  measure(fn, NULL, &med, &mn);
  printf("%s,%s,%s,%zu,%.1f,%.1f,%.2f\n", impl, alg, op, n, med, mn, n / med * 1000.0);
  fflush(stdout);
}

int main(void) {
  for (int i = 0; i < 32; i++) key[i] = (unsigned char)i;
  for (int i = 0; i < 16; i++) nonce[i] = (unsigned char)(0x10 + i);
  for (int i = 0; i < ADLEN; i++) ad[i] = (unsigned char)(0xA0 + i);
  for (int i = 0; i < MAXLEN; i++) pt[i] = (unsigned char)(i * 7 + 3);
  aes = EVP_CIPHER_fetch(NULL, "AES-128-GCM", NULL);
  chacha = EVP_CIPHER_fetch(NULL, "ChaCha20-Poly1305", NULL);
  ctx = EVP_CIPHER_CTX_new();
  if (!aes || !chacha || !ctx) { fprintf(stderr, "OpenSSL không khởi tạo được cipher\n"); return 1; }

  const size_t sizes[] = {16, 64, 256, 1024, 4096};
  printf("impl,alg,op,size_bytes,median_ns,min_ns,MBps\n");
  for (size_t s = 0; s < sizeof sizes / sizeof *sizes; s++) {
    cur_len = sizes[s];
    /* tự kiểm tra: mã hóa rồi giải mã phải ra đúng bản rõ */
    struct { const char *impl, *alg; void (*enc)(void *), (*dec)(void *); } algs[] = {
        {ASCON_IMPL, "ascon-aead128", ascon_enc, ascon_dec},
        {"openssl", "aes128-gcm", aes_enc, aes_dec},
        {"openssl", "chacha20-poly1305", cha_enc, cha_dec},
    };
    for (size_t a = 0; a < 3; a++) {
      memset(out, 0, sizeof out);
      algs[a].enc(NULL);
      algs[a].dec(NULL);
      if (memcmp(out, pt, cur_len) != 0) { fprintf(stderr, "LỖI: %s giải mã sai\n", algs[a].alg); return 1; }
      row(algs[a].impl, algs[a].alg, "encrypt", cur_len, algs[a].enc);
      algs[a].enc(NULL); /* ct hợp lệ cho bước giải mã */
      row(algs[a].impl, algs[a].alg, "decrypt", cur_len, algs[a].dec);
    }
  }
  return 0;
}