#ifndef DATA_USER_H
#define DATA_USER_H

#include "DSSE_Types.h"
#include "CryptoUtils.h"
#include <set>

class DataUser {
private:
    UserKeys UK;
    UserState ST;
    std::string my_userID; 

public:
    DataUser(std::string uid, UserKeys uk, UserState st) 
        : UK(uk), ST(st), my_userID(uid) 
    { 
        CryptoUtils::Init(); 
    }
    
    // 获取当前 Aid (Alg 5 用)
    std::string GetAid() const { return ST.aid; }

    // Alg 4 Receive
    void ReceiveOnlineAuthKeys(const std::vector<DocKeyEntry>& TmpKey) {
        ST.DocKey.insert(ST.DocKey.end(), TmpKey.begin(), TmpKey.end());
    }

    // =========================================================
    // Algorithm 5: OfflineAuth (Sender / Data User A)
    // =========================================================
    // 输入: IND (要授权的文档ID列表), uB (接收者ID字符串)
    // 输出: 发给 B 的包, 发给 Server 的包
    std::pair<OfflineAuthTransfer, OfflineAuthServerUpdate> 
    OfflineAuth_Sender(const std::vector<DocID>& IND, const std::string& uB_id) {
        
        OfflineAuthTransfer msg_to_B;
        OfflineAuthServerUpdate msg_to_Server;

        // Line 5: aid <- F(TildeKu_A, uB)
        msg_to_B.aid = CryptoUtils::PRF_F_ToScalar(UK.TildeKu, uB_id);
        msg_to_Server.aid = msg_to_B.aid;

        // Line 6: alpha <- F(Ku_A, uB)^-1
        EcScalarStr val = CryptoUtils::PRF_F_ToScalar(UK.Ku, uB_id);
        msg_to_Server.alpha = CryptoUtils::ScalarInv(val);
        
        // Line 19: aid_A (User A's current aid)
        msg_to_Server.aid_A = ST.aid;

        // Line 7: For d in IND
        for (const auto& d : IND) {
            EcScalarStr uid;
            EcPointStr offtok;

            // Line 8: If UsrAuth_A[d] == NULL
            if (ST.UsrAuth.find(d) == ST.UsrAuth.end()) {
                // Line 9: uid <- F(TildeKu_A, d)
                uid = CryptoUtils::PRF_F_ToScalar(UK.TildeKu, d);

                // Line 10: offtok <- g^(F(Ku_A, d) * F(Ku_A, uB))
                EcScalarStr exp1 = CryptoUtils::PRF_F_ToScalar(UK.Ku, d);
                EcScalarStr exp2 = CryptoUtils::PRF_F_ToScalar(UK.Ku, uB_id); // Recompute F(Ku, uB)
                EcScalarStr total_exp = CryptoUtils::ScalarMul(exp1, exp2);
                
                offtok = CryptoUtils::GeneratorPow(total_exp);
            } else {
                // Line 12: (uid, offtok) <- UsrAuth[d]
                auto entry = ST.UsrAuth[d];
                uid = entry.uid;
                EcPointStr offtok_old = entry.offtok;

                // Line 13: offtok <- offtok_old ^ F(Ku_A, uB)
                EcScalarStr exp = CryptoUtils::PRF_F_ToScalar(UK.Ku, uB_id);
                offtok = CryptoUtils::PointMul(offtok_old, exp);
            }

            // Line 15: TmpUsrAuth[d] <- (uid, offtok)
            msg_to_B.TmpUsrAuth[d] = {uid, offtok};

            // Line 16: Retrieve key from DocKey_A
            for (const auto& k : ST.DocKey) {
                if (k.id == d) {
                    msg_to_B.TmpKey.push_back(k);
                    break;
                }
            }
        }
        
        return {msg_to_B, msg_to_Server};
    }

    // =========================================================
    // Algorithm 5: OfflineAuth (Receiver / Data User B)
    // =========================================================
    void OfflineAuth_Receiver(const OfflineAuthTransfer& msg) {
        // Line 23: UsrAuth_B' <- UsrAuth_B U TmpUsrAuth
        for (const auto& pair : msg.TmpUsrAuth) {
            ST.UsrAuth[pair.first] = pair.second;
        }
        // Line 24: DocKey_B' <- DocKey_B U TmpKey
        ST.DocKey.insert(ST.DocKey.end(), msg.TmpKey.begin(), msg.TmpKey.end());
        // Line 25: aid_B <- aid
        ST.aid = msg.aid;
    }

    // =========================================================
    // Algorithm 6: Search
    // =========================================================
    std::pair<std::vector<std::pair<EcScalarStr, EcPointStr>>, EcScalarStr> Search_GenToken(const KeywordType& w) {
        std::vector<std::pair<EcScalarStr, EcPointStr>> Token;

        for (const auto& entry : ST.DocKey) {
            DocID d_prime = entry.id;
            Block Kd_Block; std::memcpy(Kd_Block.data, entry.Kd.data(), 16);
            
            EcScalarStr uid;
            EcPointStr stk_d;

            if (ST.UsrAuth.find(d_prime) == ST.UsrAuth.end()) {
                // Line 7
                uid = CryptoUtils::PRF_F_ToScalar(UK.TildeKu, d_prime);
                // Line 8
                EcScalarStr val1 = CryptoUtils::PRF_F_ToScalar(Kd_Block, w);
                EcScalarStr val2 = CryptoUtils::PRF_F_ToScalar(UK.Ku, d_prime);
                EcScalarStr exp = CryptoUtils::ScalarMul(val1, val2);
                stk_d = CryptoUtils::GeneratorPow(exp);
            } else {
                // Line 10
                uid = ST.UsrAuth[d_prime].uid;
                EcPointStr offtok = ST.UsrAuth[d_prime].offtok;
                // Line 11
                EcScalarStr exp = CryptoUtils::PRF_F_ToScalar(Kd_Block, w);
                stk_d = CryptoUtils::PointMul(offtok, exp);
            }
            Token.push_back({uid, stk_d});
        }
        return {Token, ST.aid};
    }

    std::vector<DocID> Search_Decrypt(const std::vector<Block>& TmpRes) {
        std::set<std::string> added_docs;
        std::set<std::string> deleted_docs;

        for (const auto& cipher : TmpRes) {
            for (const auto& keyEntry : ST.DocKey) {
                DocID recovered = CryptoUtils::decrypt_aes(keyEntry.Kd_enc, cipher);
                if (recovered == keyEntry.id) {
                    if (recovered.length() > 2) {
                        std::string op = recovered.substr(recovered.length() - 2);
                        std::string real_id = recovered.substr(0, recovered.length() - 2);
                        if (op == "|1") added_docs.insert(real_id);
                        else if (op == "|0") deleted_docs.insert(real_id);
                    }
                    break; 
                }
            }
        }

        std::vector<DocID> final_res;
        for (const auto& d : added_docs) {
            if (deleted_docs.find(d) == deleted_docs.end()) {
                final_res.push_back(d);
            }
        }
        return final_res;
    }
};

#endif // DATA_USER_H