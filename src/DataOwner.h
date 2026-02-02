#ifndef DATA_OWNER_H
#define DATA_OWNER_H

#include "DSSE_Types.h"
#include "CryptoUtils.h"
#include <vector>
#include <map>

class DataOwner {
private:
    Block K1, K2, K3;

public:
    DataOwner() { CryptoUtils::Init(); }

    // Alg 1: Setup
    EDB Setup() {
        K1 = CryptoUtils::GenKey();
        K2 = CryptoUtils::GenKey();
        K3 = CryptoUtils::GenKey();
        return EDB();
    }

    // Alg 2: Update (Add/Delete)
    void Update(const std::map<DocID, std::vector<KeywordType>>& DOC, EDB& server_edb, bool is_add) {
        std::string suffix = is_add ? "|1" : "|0";
        for (const auto& docEntry : DOC) {
            DocID d_prime = docEntry.first + suffix; 
            
            EcScalarStr Kd = CryptoUtils::PRF_F_ToScalar(K1, d_prime);
            
            Block TildeKd_Block; 
            EcScalarStr TildeKd_Scalar = CryptoUtils::PRF_F_ToScalar(K2, d_prime);
            std::memcpy(TildeKd_Block.data, TildeKd_Scalar.data(), 16);

            Block Kd_enc = CryptoUtils::G(K3, d_prime);

            for (const auto& w : docEntry.second) {
                // X_{w,d'}
                Block Kd_Block; std::memcpy(Kd_Block.data, Kd.data(), 16);
                EcScalarStr val1 = CryptoUtils::PRF_F_ToScalar(TildeKd_Block, d_prime);
                EcScalarStr val2 = CryptoUtils::PRF_F_ToScalar(Kd_Block, w);
                EcScalarStr exp = CryptoUtils::ScalarMul(val1, val2);
                EcPointStr X_wd = CryptoUtils::GeneratorPow(exp);

                // Y_{w,d'}
                Block Y_wd = CryptoUtils::encrypt_aes(Kd_enc, d_prime);
                server_edb.XSet[X_wd] = Y_wd;
            }
        }
    }

    // Alg 3: Enroll
    std::pair<UserKeys, UserState> Enroll() {
        UserKeys UK;
        UK.Ku = CryptoUtils::GenKey();
        UK.TildeKu = CryptoUtils::GenKey();
        UserState ST;
        ST.aid = ""; 
        return {UK, ST};
    }

    // Alg 4: OnlineAuth
    OnlineAuthTransfer OnlineAuth(const std::vector<DocID>& IND_Primes, const UserKeys& UK) {
        OnlineAuthTransfer msg;
        for (const auto& d_prime : IND_Primes) {
            EcScalarStr Kd = CryptoUtils::PRF_F_ToScalar(K1, d_prime);
            EcScalarStr TildeKd = CryptoUtils::PRF_F_ToScalar(K2, d_prime);
            Block Kd_enc = CryptoUtils::G(K3, d_prime);

            EcScalarStr uid = CryptoUtils::PRF_F_ToScalar(UK.TildeKu, d_prime);

            Block TildeKd_Block; std::memcpy(TildeKd_Block.data, TildeKd.data(), 16);
            EcScalarStr term1 = CryptoUtils::PRF_F_ToScalar(TildeKd_Block, d_prime);
            
            EcScalarStr term2_base = CryptoUtils::PRF_F_ToScalar(UK.Ku, d_prime);
            EcScalarStr term2_inv = CryptoUtils::ScalarInv(term2_base);
            
            EcScalarStr U_ud = CryptoUtils::ScalarMul(term1, term2_inv);

            msg.TmpArr[uid] = U_ud;
            msg.TmpKey.push_back({d_prime, Kd, Kd_enc});
        }
        return msg;
    }
};

#endif // DATA_OWNER_H