#ifndef SERVER_H
#define SERVER_H

#include "DSSE_Types.h"
#include "CryptoUtils.h"

class Server {
private:
    EDB edb;
public:
    Server() { CryptoUtils::Init(); }
    EDB& GetEDB() { return edb; }

    // Alg 4 Update
    void UpdateUSet(const std::map<EcScalarStr, EcScalarStr>& TmpArr) {
        for (const auto& pair : TmpArr) {
            edb.USet[pair.first] = pair.second;
        }
    }

    // =========================================================
    // Algorithm 5: OfflineAuth (Server Side)
    // =========================================================
    void OfflineAuth_Update(const OfflineAuthServerUpdate& msg) {
        EcScalarStr aid = msg.aid;
        EcScalarStr alpha = msg.alpha;
        EcScalarStr aid_A = msg.aid_A;

        // Line 30: If ASet[aid] == NULL
        if (edb.ASet.find(aid) == edb.ASet.end()) {
            // Line 31-32: Init dList, Set ASet[aid] <- (alpha, dList)
            edb.ASet[aid] = {alpha, {}}; 
        }

        // Line 34: If aid_A != NULL
        if (!aid_A.empty()) { 
            // 确保 aid_A 存在
            if (edb.ASet.find(aid_A) != edb.ASet.end()) {
                auto& entryA = edb.ASet[aid_A];
                
                // Line 36: dList_A <- dList_A U {aid}
                entryA.dList.push_back(aid);
                
                // Line 38-40: Update Alpha Logic
                // Note: The paper says "Update (alpha, dList) <- ASet[aid]; alpha <- alpha * alpha_A"
                // This means the new user's alpha accumulates the delegator's alpha.
                
                EcScalarStr alpha_A = entryA.alpha;
                EcScalarStr alpha_current = edb.ASet[aid].alpha;
                EcScalarStr alpha_new = CryptoUtils::ScalarMul(alpha_current, alpha_A);
                
                edb.ASet[aid].alpha = alpha_new;
            }
        }
        // Line 42: EDB' updated implicitly
    }

    // Alg 6: Search
    std::vector<Block> Search(const std::vector<std::pair<EcScalarStr, EcPointStr>>& Token, const EcScalarStr& aid) {
        std::vector<Block> TmpRes;
        for (const auto& pair : Token) {
            EcScalarStr uid = pair.first;
            EcPointStr stk_d = pair.second;

            if (edb.USet.find(uid) == edb.USet.end()) continue;
            EcScalarStr U_val = edb.USet[uid];
            EcPointStr x = CryptoUtils::PointMul(stk_d, U_val);

            if (!aid.empty()) {
                if (edb.ASet.find(aid) != edb.ASet.end()) {
                    EcScalarStr alpha = edb.ASet[aid].alpha;
                    x = CryptoUtils::PointMul(x, alpha);
                }
            }
            if (edb.XSet.find(x) != edb.XSet.end()) {
                TmpRes.push_back(edb.XSet[x]);
            }
        }
        return TmpRes;
    }
};
#endif // SERVER_H