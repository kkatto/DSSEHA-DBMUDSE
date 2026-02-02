#include <iostream>
#include <vector>
#include <string>
#include <chrono>
#include <numeric>
#include <algorithm>
#include <iomanip>
#include <map>

#include "DSSE_Types.h"
#include "CryptoUtils.h"
#include "DataOwner.h"
#include "DataUser.h"
#include "Server.h"

using namespace std;
using namespace std::chrono;

// 防止编译器优化
template <typename T>
void touch(const T& val) {
    volatile size_t sink = val.size();
    (void)sink;
}

// ---------------------------------------------------------
// 测试 1: 单关键字搜索性能
// ---------------------------------------------------------
double benchmark_search(DataUser& user, Server& server, const string& keyword) {
    int repeats = 10; 
    int warmup = 1;
    
    // 预热
    for(int i=0; i<warmup; ++i) {
        auto token_pair = user.Search_GenToken(keyword);
        auto results_enc = server.Search(token_pair.first, token_pair.second);
        user.Search_Decrypt(results_enc);
    }

    vector<double> times;
    times.reserve(repeats);

    for(int i=0; i<repeats; ++i) {
        auto start = high_resolution_clock::now();
        
        // 1. 生成令牌 (需要遍历所有 d|1 和 d|0 的 key)
        auto token_pair = user.Search_GenToken(keyword);
        
        // 2. 服务端搜索
        auto results_enc = server.Search(token_pair.first, token_pair.second);
        
        // 3. 客户端解密并过滤 (Added - Deleted)
        auto final_res = user.Search_Decrypt(results_enc);
        
        auto end = high_resolution_clock::now();
        
        //cout << "Res Size : " << final_res.size() << endl;
        touch(final_res); 

        double ms = duration<double, milli>(end - start).count();
        times.push_back(ms);
    }

    sort(times.begin(), times.end());
    int trim = repeats / 10; 
    double sum = 0;
    int count = 0;
    for(size_t i = trim; i < times.size() - trim; ++i) {
        sum += times[i];
        count++;
    }
    return (count > 0) ? (sum / count) : 0.0;
}

// ---------------------------------------------------------
// 测试 2: 批量添加/删除性能
// ---------------------------------------------------------
void run_update_benchmark(int size, DataOwner& owner, Server& server, const string& kw) {
    // 准备数据
    map<string, vector<string>> batch_data;
    for(int i=0; i<size; ++i) {
        string doc_id = "doc_" + to_string(i);
        batch_data[doc_id] = {kw};
    }

    // --- 测试添加 (Add) ---
    auto start_add = high_resolution_clock::now();
    
    // Update(true) -> d|1
    owner.Update(batch_data, server.GetEDB(), true);
    
    auto end_add = high_resolution_clock::now();
    double add_time_ms = duration<double, milli>(end_add - start_add).count();

    // --- 测试删除 (Delete) ---
    // Update(false) -> d|0
    auto start_del = high_resolution_clock::now();
    
    owner.Update(batch_data, server.GetEDB(), false);
    
    auto end_del = high_resolution_clock::now();
    double del_time_ms = duration<double, milli>(end_del - start_del).count();

    cout << size << "," << add_time_ms << "," << del_time_ms << endl;
}

int main(int argc, char *argv[]) {
    CryptoUtils::Init();

    if (argc < 2) {
        cout << "Usage: ./dsseha_benchmark [mode]" << endl;
        cout << "Modes: search_time | update_time" << endl;
        return -1;
    }

    string mode = argv[1];
    string KW_COMMON = "common_kw"; 

    // --------------------------------------------------------------------------
    // 模式 1: 单关键字搜索时间 (不同数据量)
    // --------------------------------------------------------------------------
    if (mode == "search_time") {
        vector<int> dataset_sizes = {100, 1000, 10000, 100000, 300000, 500000}; 
        
        cout << ">>> [DSSEHA] Single Keyword Search Time (Worst Case: 100% Match)" << endl;
        cout << "Dataset_Size,Avg_Search_Time_ms" << endl;

        for (int size : dataset_sizes) {
            Server server;
            DataOwner owner;
            server.GetEDB() = owner.Setup(); 
            auto user_creds = owner.Enroll();
            DataUser user("UserA", user_creds.first, user_creds.second);

            // 1. 构建初始数据库 (Add 操作)
            map<string, vector<string>> DOC;
            vector<string> authorized_ids;
            
            for(int i=0; i<size; ++i) {
                string doc_id = "doc_" + to_string(i);
                DOC[doc_id] = {KW_COMMON};
                
                // 为了能搜索到，用户必须拥有 "d|1" 的密钥
                authorized_ids.push_back(doc_id + "|1");
            }
            
            // 执行添加
            owner.Update(DOC, server.GetEDB(), true);
            
            // 执行授权 (必须授权给 d|1 才能搜索到添加的内容)
            auto auth_msg = owner.OnlineAuth(authorized_ids, user_creds.first);
            user.ReceiveOnlineAuthKeys(auth_msg.TmpKey);
            server.UpdateUSet(auth_msg.TmpArr);

            // 2. 测试搜索
            double t = benchmark_search(user, server, KW_COMMON);
            cout << size << "," << t << endl;
        }
    }
    // --------------------------------------------------------------------------
    // 模式 2: 添加/删除操作耗时 (10k - 300k)
    // --------------------------------------------------------------------------
    else if (mode == "update_time") {
        vector<int> op_counts = {10, 100, 1000, 10000, 100000};

        cout << ">>> [DSSEHA] Batch Update Time (Add / Delete)" << endl;
        cout << "Op_Count,Add_Time_ms,Del_Time_ms" << endl;

        for (int count : op_counts) {
            Server server;
            DataOwner owner;
            server.GetEDB() = owner.Setup();
            
            // 执行测试
            run_update_benchmark(count, owner, server, "update_kw");
        }
    }

    CryptoUtils::Cleanup();
    return 0;
}