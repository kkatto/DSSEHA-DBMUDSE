#ifndef CRYPTO_UTILS_H
#define CRYPTO_UTILS_H

#include "DSSE_Types.h"
#include <openssl/evp.h>
#include <openssl/hmac.h>
#include <openssl/aes.h>
#include <openssl/rand.h>
#include <openssl/ec.h>
#include <openssl/obj_mac.h>
#include <openssl/bn.h>
#include <cstring>
#include <memory>

class CryptoUtils {
public:
    // 使用 thread_local 避免多线程竞争（如果开了 OpenMP）
    // 但为了简单，这里假设单线程或外部同步。
    static EC_GROUP* group;
    static BN_CTX* ctx;

    static void Init() {
        if (!group) {
            group = EC_GROUP_new_by_curve_name(NID_X9_62_prime256v1); 
            ctx = BN_CTX_new();
        }
    }
    static void Cleanup() {
        if (group) EC_GROUP_free(group);
        if (ctx) BN_CTX_free(ctx);
    }
    static Block GenKey() {
        Block k; RAND_bytes(k.data, 16); return k;
    }
    static Block PRF(const Block& key, const void* data, size_t len) {
        Block out;
        unsigned char full_hash[32];
        unsigned int outLen;
        HMAC(EVP_sha256(), key.data, 16, (const unsigned char*)data, len, full_hash, &outLen);
        std::memcpy(out.data, full_hash, 16); 
        return out;
    }
    static void HashToBigNum(const Block& key, const std::string& data, BIGNUM* bn) {
        unsigned char full_hash[32];
        unsigned int outLen;
        HMAC(EVP_sha256(), key.data, 16, (const unsigned char*)data.c_str(), data.length(), full_hash, &outLen);
        BN_bin2bn(full_hash, 32, bn);
        BIGNUM* order = BN_new();
        EC_GROUP_get_order(group, order, ctx);
        BN_nnmod(bn, bn, order, ctx); // bn mod order
        BN_free(order);
    }
    static Block G(const Block& key, const DocID& d) {
        return PRF(key, d.c_str(), d.size());
    }
    static Block encrypt_aes(const Block& key, const DocID& d) {
        Block out;
        unsigned char plaintext[16] = {0};
        size_t len = d.size() > 16 ? 16 : d.size();
        std::memcpy(plaintext, d.data(), len);
        AES_KEY enc_key;
        AES_set_encrypt_key(key.data, 128, &enc_key);
        AES_encrypt(plaintext, out.data, &enc_key);
        return out;
    }
    static DocID decrypt_aes(const Block& key, const Block& ciphertext) {
        unsigned char plaintext[16] = {0};
        AES_KEY dec_key;
        AES_set_decrypt_key(key.data, 128, &dec_key);
        AES_decrypt(ciphertext.data, plaintext, &dec_key);
        std::string s((char*)plaintext, 16);
        return s.c_str(); 
    }
    
    // --- ECC Math Helpers ---
    
    // Helper: string -> BIGNUM
    static BIGNUM* str2bn(const EcScalarStr& s) {
        BIGNUM* bn = BN_new();
        BN_bin2bn((unsigned char*)s.data(), s.size(), bn);
        return bn;
    }
    // Helper: BIGNUM -> string
    static EcScalarStr bn2str(const BIGNUM* bn) {
        unsigned char buf[32];
        int len = BN_bn2binpad(bn, buf, 32);
        return std::string((char*)buf, len);
    }
    // Helper: EC_POINT -> string
    static EcPointStr point2str(const EC_POINT* p) {
        unsigned char buf[65];
        size_t len = EC_POINT_point2oct(group, p, POINT_CONVERSION_COMPRESSED, buf, 65, ctx);
        return std::string((char*)buf, len);
    }
    // Helper: string -> EC_POINT
    static EC_POINT* str2point(const EcPointStr& s) {
        EC_POINT* p = EC_POINT_new(group);
        EC_POINT_oct2point(group, p, (unsigned char*)s.data(), s.size(), ctx);
        return p;
    }

    static EcScalarStr ScalarMul(const EcScalarStr& a_str, const EcScalarStr& b_str) {
        BIGNUM *a = str2bn(a_str);
        BIGNUM *b = str2bn(b_str);
        BIGNUM *r = BN_new();
        BIGNUM *order = BN_new();
        
        EC_GROUP_get_order(group, order, ctx);
        BN_mod_mul(r, a, b, order, ctx);
        
        EcScalarStr res = bn2str(r);
        BN_free(a); BN_free(b); BN_free(r); BN_free(order);
        return res;
    }

    static EcScalarStr ScalarInv(const EcScalarStr& a_str) {
        BIGNUM *a = str2bn(a_str);
        BIGNUM *r = BN_new();
        BIGNUM *order = BN_new();
        
        EC_GROUP_get_order(group, order, ctx);
        BN_mod_inverse(r, a, order, ctx);
        
        EcScalarStr res = bn2str(r);
        BN_free(a); BN_free(r); BN_free(order);
        return res;
    }

    static EcScalarStr PRF_F_ToScalar(const Block& key, const std::string& input) {
        BIGNUM* r = BN_new();
        HashToBigNum(key, input, r);
        EcScalarStr res = bn2str(r);
        BN_free(r);
        return res;
    }

    // g^exp
    static EcPointStr GeneratorPow(const EcScalarStr& exp_str) {
        BIGNUM *exp = str2bn(exp_str);
        EC_POINT *res = EC_POINT_new(group);
        
        EC_POINT_mul(group, res, exp, NULL, NULL, ctx);
        
        EcPointStr resStr = point2str(res);
        BN_free(exp); EC_POINT_free(res);
        return resStr;
    }

    // point^exp (Scalar Multiplication in ECC)
    static EcPointStr PointMul(const EcPointStr& point_str, const EcScalarStr& scalar_str) {
        EC_POINT *P = str2point(point_str);
        BIGNUM *s = str2bn(scalar_str);
        EC_POINT *res = EC_POINT_new(group);
        
        // res = P * s
        EC_POINT_mul(group, res, NULL, P, s, ctx);
        
        EcPointStr resStr = point2str(res);
        EC_POINT_free(P); EC_POINT_free(res); BN_free(s);
        return resStr;
    }
};

EC_GROUP* CryptoUtils::group = nullptr;
BN_CTX* CryptoUtils::ctx = nullptr;

#endif // CRYPTO_UTILS_H