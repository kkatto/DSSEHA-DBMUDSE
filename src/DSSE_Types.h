#ifndef DSSE_TYPES_H
#define DSSE_TYPES_H

#include <vector>
#include <string>
#include <map>
#include <unordered_map>
#include <cstring>
#include <array>
#include <functional> 

// ---------------------- 基础类型 ----------------------

struct Block {
    unsigned char data[16];
    bool operator==(const Block& other) const { return std::memcmp(data, other.data, 16) == 0; }
    bool operator<(const Block& other) const { return std::memcmp(data, other.data, 16) < 0; }
};

namespace std {
    template<> struct hash<Block> {
        size_t operator()(const Block& k) const {
            size_t h = 0;
            for (int i = 0; i < 16; ++i) h ^= std::hash<unsigned char>{}(k.data[i]);
            return h;
        }
    };
}

using KeywordType = std::string;
using DocID = std::string;
using EcPointStr = std::string; 
using EcScalarStr = std::string; 

// ---------------------- 论文数据结构 ----------------------

struct EDB {
    std::unordered_map<EcPointStr, Block> XSet; 
    std::unordered_map<EcScalarStr, EcScalarStr> USet;
    struct AuthData {
        EcScalarStr alpha;
        std::vector<EcScalarStr> dList; // 记录下游的 aid 列表
    };
    std::unordered_map<EcScalarStr, AuthData> ASet;
};

struct UserKeys {
    Block Ku;
    Block TildeKu;
};

struct DocKeyEntry {
    DocID id; 
    EcScalarStr Kd; 
    Block Kd_enc;
};

struct UserState {
    struct AuthToken {
        EcScalarStr uid;
        EcPointStr offtok;
    };
    // Alg 5: UsrAuth 存储授权令牌
    std::map<DocID, AuthToken> UsrAuth;
    std::vector<DocKeyEntry> DocKey;
    EcScalarStr aid;
};

// Alg 4: OnlineAuth 传输包
struct OnlineAuthTransfer {
    std::vector<DocKeyEntry> TmpKey;
    std::map<EcScalarStr, EcScalarStr> TmpArr;
};

// Alg 5: OfflineAuth 传输包 (User A -> User B)
struct OfflineAuthTransfer {
    std::map<DocID, UserState::AuthToken> TmpUsrAuth;
    std::vector<DocKeyEntry> TmpKey;
    EcScalarStr aid;
};

// Alg 5: OfflineAuth Server Update 包 (User A -> Server)
struct OfflineAuthServerUpdate {
    EcScalarStr aid;     // 新用户的 aid
    EcScalarStr alpha;   // 授权因子
    EcScalarStr aid_A;   // 授权者(A)的 aid
};

#endif // DSSE_TYPES_H