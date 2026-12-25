/* Checks the hashes and the signature code against published vectors, then
 * against cases produced by tools/make_vectors.py (stdin, one per line:
 * public key, message or "-", signature, expected result). */
#include "ed25519.h"
#include "sha2.h"
#include <stdio.h>
#include <string.h>

static int bad = 0, n_fixed = 0;

static int unhex(const char *h, uint8_t *o) {
    int n = 0; unsigned v;
    while (sscanf(h, "%2x", &v) == 1) { o[n++] = (uint8_t)v; h += 2; }
    return n;
}
static void expect(const char *name, const uint8_t *got, const char *hex) {
    uint8_t want[64]; int n = unhex(hex, want);
    n_fixed++;
    if (memcmp(got, want, (size_t)n)) { bad++; printf("FAIL %s\n", name); }
}
static void rfc(const char *pk, const char *msg, const char *sig) {
    uint8_t p[32], m[64], s[64]; int ml = unhex(msg, m);
    unhex(pk, p); unhex(sig, s);
    n_fixed++;
    if (ed25519_verify(s, m, (size_t)ml, p) != 1) { bad++; printf("FAIL RFC 8032 %s\n", pk); }
}

int main(void) {
    uint8_t d[64]; sha256_ctx a; sha512_ctx b;
    sha256("abc", 3, d);
    expect("sha256 abc", d, "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");
    sha256("", 0, d);
    expect("sha256 empty", d, "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855");
    sha256_init(&a);
    for (int i = 0; i < 1000000; i++) sha256_update(&a, "a", 1);
    sha256_final(&a, d);
    expect("sha256 million a", d, "cdc76e5c9914fb9281a1c7e284d73e67f1809a48a497200e046d39ccc7112cd0");
    sha512_init(&b); sha512_update(&b, "abc", 3); sha512_final(&b, d);
    expect("sha512 abc", d, "ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a2192992a274fc1a836ba3c23a3feebbd454d4423643ce80e2a9ac94fa54ca49f");
    sha512_init(&b); sha512_final(&b, d);
    expect("sha512 empty", d, "cf83e1357eefb8bdf1542850d66d8007d620e4050b5715dc83f4a921d36ce9ce47d0d13c5d85f2b0ff8318d2877eec2f63b931bd47417a81a538327af927da3e");

    rfc("d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a", "",
        "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e065224901555fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b");
    rfc("3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c", "72",
        "92a009a9f0d4cab8720e820b5f642540a2b27b5416503f8fb3762223ebdb69da085ac1e43e15996e458f3613d0f11d8c387b2eaeb4302aeeb00d291612bb0c00");
    rfc("fc51cd8e6218a1a38da47ed00230f0580816ed13ba3303ac5deb911548908025", "af82",
        "6291d657deec24024827e69c3abe01a30ce548a284743a445e3680d7db5ac3ac18ff9b538d16f290ae67f760984dc6594a7c15e9716ed28dc027beceea1ec40a");

    static char pk[80], msg[600], sig[140]; int want, good = 0, total = 0;
    while (scanf("%79s %599s %139s %d", pk, msg, sig, &want) == 4) {
        uint8_t p[32], m[300], s[64]; int ml = msg[0] == '-' ? 0 : unhex(msg, m);
        unhex(pk, p); unhex(sig, s);
        total++;
        if (ed25519_verify(s, m, (size_t)ml, p) == want) good++; else bad++;
    }
    printf("%d published vectors, %d/%d generated cases agree, %d failures\n", n_fixed, good, total, bad);
    return bad || total == 0;
}
